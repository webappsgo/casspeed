package server

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"html/template"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/store"
)

var adminSecurityTokensTemplate = template.Must(template.New("admin-security-tokens").Parse(`<section class="section-card" aria-labelledby="admin-token-list-title">{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .OneTimeToken}}<div role="alert" aria-labelledby="admin-token-once-title"><h3 id="admin-token-once-title">{{.YourToken}}</h3><p>{{.OneTimeNotice}}</p><div class="copy-block"><code id="one-time-token" class="copy-value">{{.OneTimeToken}}</code><button class="btn btn-secondary copy-btn" type="button" data-copy="one-time-token" data-copy-success="{{.CopySuccess}}" data-copy-failure="{{.CopyFailure}}">{{.CopyButton}}</button><span class="copy-feedback" aria-live="polite"></span></div></div>{{end}}<h2 id="admin-token-list-title">{{.ListTitle}}</h2>{{if .Items}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{.NameLabel}}</th><th scope="col">{{.PrefixLabel}}</th><th scope="col">{{.ScopeLabel}}</th><th scope="col">{{.ExpiryLabel}}</th><th scope="col">{{.LastUsedLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Items}}<tr><td>{{.Name}}</td><td><code>{{.Masked}}</code></td><td>{{.Scope}}</td><td>{{.Expiry}}</td><td>{{.LastUsed}}</td><td><details><summary class="btn btn-secondary">{{$.RotateButton}}</summary><form class="stack" method="post" action="{{$.Path}}/{{.ID}}/rotate"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><p>{{$.RotateConfirm}}</p><button class="btn btn-secondary" type="submit" data-loading-text="{{$.Loading}}">{{$.RotateButton}}</button></form></details><details><summary class="btn btn-danger">{{$.RevokeButton}}</summary><form class="stack" method="post" action="{{$.Path}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><p>{{$.RevokeConfirm}}</p><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.RevokeButton}}</button></form></details></td></tr>{{end}}</tbody></table></div>{{else}}<p class="empty-state">{{.Empty}}</p>{{end}}</section>`))

var (
	errAdminSecurityTokenAuth     = errors.New("admin token page authentication required")
	errAdminSecurityTokenStore    = errors.New("admin token store unavailable")
	errAdminSecurityTokenRotate   = errors.New("admin token rotation failed")
	errAdminSecurityTokenInvalid  = errors.New("admin token request invalid")
	errAdminSecurityTokenNotFound = errors.New("admin token not found")
)

const adminTokenDeliveryCookie = "admin_token_delivery"

type adminSecurityTokenItem struct {
	ID, Name, Masked, Scope, Expiry, LastUsed string
}

type adminSecurityTokensPageData struct {
	Title, Description, Status, OneTimeNotice, OneTimeToken, YourToken          string
	NameLabel, ScopeLabel, ExpiryLabel                                          string
	ListTitle, PrefixLabel, LastUsedLabel, ActionsLabel                         string
	RotateButton, RevokeButton, RotateConfirm, RevokeConfirm, Empty, Path, CSRF string
	CopyButton, CopySuccess, CopyFailure                                        string
	Loading                                                                     string
	Items                                                                       []adminSecurityTokenItem
}

func (s *Server) handleAdminSecurityTokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	catalog := serverAdminCatalog(r)
	if s.Store == nil {
		http.Error(w, catalog.T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, catalog.T("auth.pages.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	data := adminSecurityTokensPageData{
		Title: catalog.T("admin.security_tokens.title", nil), Description: catalog.T("admin.security_tokens.description", nil), Loading: catalog.T("common.loading", nil),
		OneTimeNotice: catalog.T("admin.security_tokens.one_time_notice", nil), YourToken: catalog.T("admin.security_tokens.your_token", nil),
		NameLabel: catalog.T("admin.security_tokens.name", nil), ScopeLabel: catalog.T("admin.security_tokens.scope", nil), ExpiryLabel: catalog.T("admin.security_tokens.expiry", nil),
		ListTitle: catalog.T("admin.security_tokens.list_title", nil), PrefixLabel: catalog.T("admin.security_tokens.prefix", nil), LastUsedLabel: catalog.T("admin.security_tokens.last_used", nil),
		ActionsLabel: catalog.T("admin.security_tokens.actions", nil), RotateButton: catalog.T("admin.security_tokens.rotate", nil), RevokeButton: catalog.T("admin.security_tokens.revoke", nil),
		RotateConfirm: catalog.T("admin.security_tokens.rotate_confirm", nil), RevokeConfirm: catalog.T("admin.security_tokens.revoke_confirm", nil),
		Empty: catalog.T("admin.security_tokens.empty", nil), Path: adminSecurityTokenPagePathForRequest(r.URL.Path),
		CopyButton: catalog.T("common.copy", nil), CopySuccess: catalog.T("common.copied", nil), CopyFailure: catalog.T("common.copy_failed", nil),
	}
	if r.Method == http.MethodGet {
		if cookie, err := r.Cookie(adminTokenDeliveryCookie); err == nil && cookie.Value != "" {
			if adminID, ok := adminIDFromRequest(r); ok {
				data.OneTimeToken = consumeUserTokenView(cookie.Value, "admin:"+strconv.Itoa(adminID), time.Now())
			}
			http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: "", Path: r.URL.Path, MaxAge: -1, Expires: time.Unix(1, 0), HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		}
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("auth.pages.invalid_request", nil), http.StatusForbidden)
			return
		}
		var err error
		secret, status, mutateErr := s.mutateAdminSecurityToken(r)
		data.Status, err = status, mutateErr
		if err != nil {
			data.Status = catalog.T(adminSecurityTokenErrorKey(err), nil)
		} else {
			pagePath := adminSecurityTokenPagePath(r.URL.Path)
			if secret != "" {
				adminID, _ := adminIDFromRequest(r)
				tokenID := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
				if len(tokenID) >= 2 {
					storeUserTokenView(tokenID[len(tokenID)-2], "admin:"+strconv.Itoa(adminID), secret, time.Now())
					http.SetCookie(w, &http.Cookie{Name: adminTokenDeliveryCookie, Value: tokenID[len(tokenID)-2], Path: pagePath, MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
				}
			}
			http.Redirect(w, r, pagePath, http.StatusSeeOther)
			return
		}
	}
	data.CSRF = s.issuePreferenceCSRF(w, r)
	items, err := s.listAdminSecurityTokenItems(r)
	if err != nil {
		http.Error(w, catalog.T("admin.security_tokens.store_error", nil), http.StatusServiceUnavailable)
		return
	}
	data.Items = items
	var content strings.Builder
	if err := adminSecurityTokensTemplate.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("admin.security_tokens.store_error", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content.String())
}

func adminSecurityTokenPagePath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return path
	}
	return "/" + strings.Join(parts[:len(parts)-2], "/")
}

func adminSecurityTokenPagePathForRequest(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) < 2 {
		return path
	}
	action := parts[len(parts)-1]
	if action != "revoke" && action != "rotate" {
		return path
	}
	return adminSecurityTokenPagePath(path)
}

func (s *Server) mutateAdminSecurityToken(r *http.Request) (string, string, error) {
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		return "", "", errAdminSecurityTokenAuth
	}
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		return "", "", errAdminSecurityTokenStore
	}
	pathParts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(pathParts) < 2 {
		return "", "", errAdminSecurityTokenInvalid
	}
	id, action := pathParts[len(pathParts)-2], pathParts[len(pathParts)-1]
	if (action != "revoke" && action != "rotate") || strings.TrimSpace(id) != id || id == "" {
		return "", "", errAdminSecurityTokenInvalid
	}
	loginID := strconv.Itoa(adminID)
	token, err := tokenStore.GetOwnedAPIToken(r.Context(), id)
	if err != nil {
		return "", "", errAdminSecurityTokenStore
	}
	if token == nil || token.OwnerType != "admin" || token.OwnerID != loginID {
		return "", "", errAdminSecurityTokenNotFound
	}
	if action == "revoke" {
		deleted, deleteErr := tokenStore.DeleteOwnedAPIToken(r.Context(), "admin", loginID, id)
		if deleteErr != nil || !deleted {
			return "", "", errAdminSecurityTokenStore
		}
		s.auditNetworkSecurity(r, "security.token_revoked", map[string]any{"token_id": maskedAPITokenID(id), "owner_type": "admin", "owner_id": loginID, "revoked_by": loginID})
		return "", serverAdminCatalog(r).T("admin.security_tokens.revoked", nil), nil
	}
	secret, err := rotateTokenSecret("adm_")
	if err != nil {
		return "", "", errAdminSecurityTokenRotate
	}
	digest := sha256.Sum256([]byte(secret))
	rotatedAt := time.Now().UTC()
	expiresAt := s.rotatedTokenExpiry(token.Name, token.ExpiresAt, rotatedAt)
	updated, err := tokenStore.RotateOwnedAPIToken(r.Context(), "admin", loginID, id, hex.EncodeToString(digest[:]), secret[:8], secret[len(secret)-4:], expiresAt, rotatedAt)
	if err != nil || !updated {
		return "", "", errAdminSecurityTokenStore
	}
	s.auditNetworkSecurity(r, "security.token_rotated", map[string]any{"token_id": maskedAPITokenID(id), "owner_type": "admin", "owner_id": loginID, "rotated_by": loginID})
	s.notifyAdminTokenRotation(r, "admin")
	return secret, serverAdminCatalog(r).T("admin.security_tokens.rotated", nil), nil
}

func (s *Server) listAdminSecurityTokenItems(r *http.Request) ([]adminSecurityTokenItem, error) {
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		return nil, errAdminSecurityTokenStore
	}
	tokens, err := tokenStore.ListOwnedAPITokens(r.Context())
	if err != nil {
		return nil, errAdminSecurityTokenStore
	}
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		return nil, errAdminSecurityTokenAuth
	}
	result := make([]adminSecurityTokenItem, 0)
	ownerID := strconv.Itoa(adminID)
	for _, token := range tokens {
		if token != nil && token.OwnerType == "admin" && token.OwnerID == ownerID {
			prefix := token.TokenPrefix
			if len(prefix) > 4 {
				prefix = prefix[:4]
			}
			masked := prefix + strings.Repeat("•", 28) + token.TokenLast4
			result = append(result, adminSecurityTokenItem{ID: token.ID, Name: token.Name, Masked: masked, Scope: token.Scope, Expiry: formatAdminTokenTime(r, token.ExpiresAt, serverAdminCatalog(r).T("admin.security_tokens.never", nil)), LastUsed: formatAdminLastUsed(r, token.LastUsed, serverAdminCatalog(r).T("admin.security_tokens.never", nil))})
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result, nil
}

func adminIDFromRequest(r *http.Request) (int, bool) {
	if id, ok := admin.AdminIDFromContext(r.Context()); ok {
		return id, true
	}
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || !strings.HasPrefix(identity.Owner, "admin:") {
		return 0, false
	}
	id, err := strconv.Atoi(strings.TrimPrefix(identity.Owner, "admin:"))
	if err != nil || id < 1 {
		return 0, false
	}
	return id, true
}

func formatAdminTokenTime(r *http.Request, value *time.Time, never string) string {
	if value == nil {
		return never
	}
	return formatRequestTime(r, *value)
}

func formatAdminLastUsed(r *http.Request, value time.Time, never string) string {
	if value.IsZero() {
		return never
	}
	return formatRequestTime(r, value)
}

func adminSecurityTokenErrorKey(err error) string {
	switch err {
	case errAdminSecurityTokenAuth:
		return "admin.security_tokens.auth_error"
	case errAdminSecurityTokenStore:
		return "admin.security_tokens.store_error"
	case errAdminSecurityTokenRotate:
		return "admin.security_tokens.rotate_error"
	case errAdminSecurityTokenNotFound:
		return "admin.security_tokens.not_found"
	default:
		return "admin.security_tokens.invalid"
	}
}

func rotateTokenSecret(prefix string) (string, error) {
	suffix, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		return "", err
	}
	return prefix + suffix, nil
}
