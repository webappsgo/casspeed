package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"golang.org/x/text/unicode/norm"
)

const adminInviteMaxBody = 8192

var adminInviteCreateTemplate = template.Must(template.New("admin-invite-create").Parse(`<p>{{.Lead}}</p>{{if .Link}}<p role="status">{{.LinkLabel}}:</p><div class="api-token-scrollbox" tabindex="0"><code class="api-token" id="admin-invite-link">{{.Link}}</code></div><button class="btn" type="button" data-copy="admin-invite-link" data-copy-success="{{.Copied}}" data-copy-failure="{{.CopyFailed}}">{{.Copy}}</button><span aria-live="polite"></span><p>{{.ExpiryNotice}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="admin-invite-expiry">{{.Expiry}}</label><select class="input" id="admin-invite-expiry" name="expiry"><option value="1h">{{.OneHour}}</option><option value="6h">{{.SixHours}}</option><option value="24h">{{.OneDay}}</option><option value="48h">{{.TwoDays}}</option><option value="7d" selected>{{.SevenDays}}</option></select><label for="admin-invite-uses">{{.MaxUses}}</label><input class="input" id="admin-invite-uses" type="number" name="max_uses" min="0" max="100" value="1" required><small>{{.Unlimited}}</small><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Generate}}</button></form><h2>{{.InviteListTitle}}</h2>{{if .Invites}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">ID</th><th scope="col">{{.StatusLabel}}</th><th scope="col">{{.UsesLabel}}</th><th scope="col">{{.Expiry}}</th><th scope="col">{{.CreatedLabel}}</th><th scope="col">{{.ActionsLabel}}</th></tr></thead><tbody>{{range .Invites}}<tr><td>{{.ID}}</td><td>{{.Status}}</td><td>{{.UseCount}} / {{.MaxUses}}</td><td>{{.ExpiresAt}}</td><td>{{.CreatedAt}}</td><td>{{if eq .Status "active"}}<form class="stack" method="post" action="{{$.RevokeBase}}/{{.ID}}/revoke"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{$.RevokeLabel}}</button></form>{{end}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{.NoInvites}}</p>{{end}}`))

var adminInviteAcceptTemplate = template.Must(template.New("admin-invite-accept").Parse(`<p>{{.Lead}}</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Valid}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="admin-invite-username">{{.Username}}</label><input class="input" id="admin-invite-username" name="username" autocomplete="username" minlength="2" maxlength="39" pattern="[a-z0-9][a-z0-9-]{0,37}[a-z0-9]" required><label for="admin-invite-email">{{.Email}}</label><input class="input" id="admin-invite-email" name="email" type="email" autocomplete="email" required><label for="admin-invite-password">{{.ChoosePassword}}</label><input class="input" id="admin-invite-password" name="password" type="password" autocomplete="new-password" minlength="8" required><label for="admin-invite-confirm">{{.ConfirmPassword}}</label><input class="input" id="admin-invite-confirm" name="confirm_password" type="password" autocomplete="new-password" minlength="8" required><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Accept}}</button></form>{{end}}`))

func (s *Server) adminInviteStore() (store.AdminInviteStore, bool) {
	invites, ok := s.Store.(store.AdminInviteStore)
	return invites, ok
}

func adminInviteActorID(r *http.Request) (int64, bool) {
	if id, ok := admin.AdminIDFromContext(r.Context()); ok && id > 0 {
		return int64(id), true
	}
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin {
		return 0, false
	}
	if identity.ID == "operator" {
		return 0, true
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(identity.ID, "admin-"), 10, 64)
	return id, err == nil && id > 0
}

func (s *Server) handleAdminInvitesAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	var input struct {
		ExpiresAt *time.Time `json:"expires_at"`
		MaxUses   *int       `json:"max_uses"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, adminInviteMaxBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.MaxUses != nil && (*input.MaxUses < 0 || *input.MaxUses > 100) || input.ExpiresAt != nil && !input.ExpiresAt.After(time.Now().UTC()) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if err := requireJSONEnd(decoder); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	maxUses := 1
	if input.MaxUses != nil {
		maxUses = *input.MaxUses
	}
	expiry := "7d"
	if input.ExpiresAt != nil {
		expiry = input.ExpiresAt.UTC().Format(time.RFC3339)
	}
	created, err := s.createAdminInvite(r, "", expiry, maxUses)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": map[string]any{"id": created.ID, "url": created.Link, "expires_at": created.ExpiresAt, "max_uses": created.MaxUses}})
}

func (s *Server) handleAdminInvitesListAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	adminID, ok := adminInviteActorID(r)
	if !ok {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	invites, ok := s.adminInviteStore()
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	rows, err := invites.ListAdminInvites(r.Context(), adminID, time.Now())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	data := make([]map[string]any, 0, len(rows))
	for _, invite := range rows {
		data = append(data, map[string]any{"id": invite.ID, "status": invite.Status, "use_count": invite.UseCount, "max_uses": invite.MaxUses, "expires_at": invite.ExpiresAt, "created_at": invite.CreatedAt})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) handleAdminInviteRevokeAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	adminID, ok := adminInviteActorID(r)
	if !ok {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	invites, ok := s.adminInviteStore()
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	revoked, err := invites.RevokeAdminInvite(r.Context(), adminID, id, time.Now())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !revoked {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("admin_invite.revoked", map[string]interface{}{"actor_id": adminID, "invite_id": id})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"id": id, "status": "revoked"}})
}

func (s *Server) handleAdminInvitesPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
		return
	}
	path := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/admins/invite")
	errorText, link := "", ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, adminInviteMaxBody)
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, serverAdminText(r, "admin.legacy.errors.page_settings_security"), http.StatusForbidden)
			return
		}
		maxUses, err := strconv.Atoi(strings.TrimSpace(r.FormValue("max_uses")))
		if err != nil || maxUses < 0 || maxUses > 100 {
			errorText = serverAdminText(r, "admin_invite.error_invalid")
		} else if created, err := s.createAdminInvite(r, "", r.FormValue("expiry"), maxUses); err != nil {
			errorText = serverAdminText(r, "admin_invite.error_create")
		} else {
			link = created.Link
		}
	}
	adminID, authenticated := adminInviteActorID(r)
	if !authenticated {
		s.renderPrivatePageError(w, r, http.StatusUnauthorized)
		return
	}
	inviteStore, ok := s.adminInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	invites, err := inviteStore.ListAdminInvites(r.Context(), adminID, time.Now())
	if err != nil {
		http.Error(w, userAdminMessage(r, "load_failed"), http.StatusInternalServerError)
		return
	}
	catalog := serverAdminCatalog(r)
	rows := make([]adminInviteRow, 0, len(invites))
	for _, invite := range invites {
		maxUses := strconv.Itoa(invite.MaxUses)
		if invite.MaxUses == 0 {
			maxUses = catalog.T("user_admin.unlimited", nil)
		}
		rows = append(rows, adminInviteRow{ID: invite.ID, Status: invite.Status, UseCount: invite.UseCount, MaxUses: maxUses, ExpiresAt: formatRequestTime(r, invite.ExpiresAt), CreatedAt: formatRequestTime(r, invite.CreatedAt)})
	}
	csrf := s.issuePreferenceCSRF(w, r)
	data := map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"Path":    path, "RevokeBase": strings.TrimSuffix(path, "/invite") + "/invites", "CSRF": csrf, "Lead": catalog.T("admin_invite.create_title", nil),
		"LinkLabel": catalog.T("admin_invite.link_label", nil), "Copied": catalog.T("admin_invite.copied", nil), "CopyFailed": catalog.T("admin_invite.copy_failed", nil), "Copy": catalog.T("admin_invite.copy", nil), "ExpiryNotice": catalog.T("admin_invite.expiry_notice", nil),
		"Username": catalog.T("user_admin.username", nil), "Expiry": catalog.T("admin_invite.expiry_label", nil), "MaxUses": catalog.T("user_admin.max_uses_label", nil),
		"Unlimited": catalog.T("user_admin.unlimited_hint", nil), "Generate": catalog.T("admin_invite.generate", nil),
		"OneHour": catalog.T("admin_invite.one_hour", nil), "SixHours": catalog.T("admin_invite.six_hours", nil), "OneDay": catalog.T("admin_invite.one_day", nil), "TwoDays": catalog.T("admin_invite.two_days", nil), "SevenDays": catalog.T("admin_invite.seven_days", nil),
		"Error": errorText, "Link": link, "Invites": rows,
		"InviteListTitle": catalog.T("user_admin.invite_list_title", nil), "StatusLabel": catalog.T("user_admin.status", nil), "UsesLabel": catalog.T("user_admin.uses_label", nil), "CreatedLabel": catalog.T("user_admin.created", nil), "ActionsLabel": catalog.T("user_admin.actions", nil), "RevokeLabel": catalog.T("user_admin.revoke_label", nil), "NoInvites": catalog.T("user_admin.no_invites", nil),
	}
	content := executeTemplate(adminInviteCreateTemplate, data)
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin_invite.create_title", nil), "", content)
}

type adminInviteRow struct {
	ID        int64
	Status    string
	UseCount  int
	MaxUses   string
	ExpiresAt string
	CreatedAt string
}

func (s *Server) handleRevokeAdminInvitePage(w http.ResponseWriter, r *http.Request) {
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) || len(r.Form) != 1 || r.Form.Get("csrf_token") == "" {
		http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
		return
	}
	adminID, ok := adminInviteActorID(r)
	if !ok {
		s.renderPrivatePageError(w, r, http.StatusUnauthorized)
		return
	}
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	invitations, ok := s.adminInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	revoked, err := invitations.RevokeAdminInvite(r.Context(), adminID, id, time.Now())
	if err != nil {
		http.Error(w, userAdminMessage(r, "delete_failed"), http.StatusInternalServerError)
		return
	}
	if !revoked {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("admin_invite.revoked", map[string]interface{}{"actor_id": adminID, "invite_id": id})
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/admins/invite"), http.StatusSeeOther)
}

type createdAdminInvite struct {
	ID        int64
	Link      string
	ExpiresAt time.Time
	MaxUses   int
}

func (s *Server) createAdminInvite(r *http.Request, usernameHint, expiry string, maxUses int) (createdAdminInvite, error) {
	if maxUses < 0 || maxUses > 100 {
		return createdAdminInvite{}, fmt.Errorf("invalid invite use limit")
	}
	invites, ok := s.adminInviteStore()
	if !ok {
		return createdAdminInvite{}, fmt.Errorf("administrator invites unavailable")
	}
	expiresAt, parseErr := time.Parse(time.RFC3339, expiry)
	if parseErr == nil {
		expiresAt = expiresAt.UTC()
		if !expiresAt.After(time.Now().UTC()) {
			return createdAdminInvite{}, fmt.Errorf("invalid expiration")
		}
	} else {
		expiresIn, ok := adminInviteExpiry(expiry)
		if !ok {
			return createdAdminInvite{}, fmt.Errorf("invalid expiration")
		}
		expiresAt = time.Now().UTC().Add(expiresIn)
	}
	if strings.TrimSpace(usernameHint) != "" {
		return createdAdminInvite{}, fmt.Errorf("server admin invites do not accept recipient names")
	}
	code, err := adminInviteSecret(32)
	if err != nil {
		return createdAdminInvite{}, err
	}
	digest := sha256.Sum256([]byte(code))
	createdBy := int64(0)
	if id, ok := admin.AdminIDFromContext(r.Context()); ok && id > 0 {
		createdBy = int64(id)
	} else if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Admin && identity.ID != "operator" {
		if id, err := strconv.ParseInt(strings.TrimPrefix(identity.ID, "admin-"), 10, 64); err == nil && id > 0 {
			createdBy = id
		}
	} else if token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); token != "" {
		_, identity, valid := s.validateBearerToken(r.Context(), token)
		if valid && identity.Admin {
			if id, err := strconv.Atoi(strings.TrimPrefix(identity.ID, "admin-")); err == nil && id > 0 {
				createdBy = int64(id)
			}
		}
	}
	invite := &model.AdminInvite{Kind: "server_admin", CodeHash: hex.EncodeToString(digest[:]), MaxUses: maxUses, ExpiresAt: expiresAt, CreatedBy: createdBy, CreatedAt: time.Now().UTC()}
	if err := invites.CreateAdminInvite(r.Context(), invite); err != nil {
		return createdAdminInvite{}, err
	}
	link := BuildURL(r, "/server/auth/invite/server/"+url.PathEscape(code))
	if s.Logger != nil {
		s.Logger.AuditLog("admin_invite.created", map[string]interface{}{"actor_id": createdBy, "username_hint": usernameHint, "expires_at": expiresAt, "max_uses": maxUses})
	}
	return createdAdminInvite{ID: invite.ID, Link: link, ExpiresAt: expiresAt, MaxUses: maxUses}, nil
}

func (s *Server) handleAdminInviteAcceptance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	code := chi.URLParam(r, "token")
	if len(code) < 32 || len(code) > 256 {
		http.NotFound(w, r)
		return
	}
	invites, ok := s.adminInviteStore()
	if !ok {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodGet {
		invite, err := invites.GetAdminInviteByCode(r.Context(), code, time.Now())
		if err != nil {
			http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
			return
		}
		if invite == nil {
			s.renderAdminInviteAcceptance(w, r, code, nil, serverAdminText(r, "admin_invite.error_invalid"), http.StatusNotFound)
			return
		}
		s.renderAdminInviteAcceptance(w, r, code, invite, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, userAdminMessage(r, "method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, adminInviteMaxBody)
	if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, userAdminMessage(r, "security"), http.StatusForbidden)
		return
	}
	if len(r.Form.Encode()) > adminInviteMaxBody {
		http.Error(w, userAdminMessage(r, "security"), http.StatusBadRequest)
		return
	}
	invite, err := invites.GetAdminInviteByCode(r.Context(), code, time.Now())
	if err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	if invite == nil {
		s.renderAdminInviteAcceptance(w, r, code, nil, serverAdminText(r, "admin_invite.error_invalid"), http.StatusNotFound)
		return
	}
	username, err := validateAdminInviteUsername(r.FormValue("username"))
	password, confirmation := r.FormValue("password"), r.FormValue("confirm_password")
	if err != nil || auth.ValidateEmail(r.FormValue("email")) != nil || s.validateUserPassword(password) != nil || password != confirmation {
		s.renderAdminInviteAcceptance(w, r, code, invite, serverAdminText(r, "admin_invite.error_invalid"), http.StatusBadRequest)
		return
	}
	if existing, lookupErr := s.Store.GetAdminByUsername(r.Context(), username); lookupErr != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	} else if existing != nil {
		s.renderAdminInviteAcceptance(w, r, code, invite, serverAdminText(r, "admin_invite.error_invalid"), http.StatusConflict)
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	account := &model.Admin{Username: username, Email: strings.ToLower(strings.TrimSpace(r.FormValue("email"))), Password: hash, MustChangePassword: true, Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	completed, err := invites.CompleteAdminInvite(r.Context(), code, time.Now(), account)
	if err != nil {
		status := http.StatusInternalServerError
		if isAdminInviteConflict(err) {
			status = http.StatusConflict
		}
		http.Error(w, userAdminMessage(r, "unavailable"), status)
		return
	}
	if !completed {
		s.renderAdminInviteAcceptance(w, r, code, nil, serverAdminText(r, "admin_invite.error_invalid"), http.StatusNotFound)
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("admin_invite.accepted", map[string]interface{}{"username": username})
	}
	http.Redirect(w, r, "/server/auth/login?registered=1", http.StatusSeeOther)
}

func (s *Server) handleAdminInviteAcceptanceAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	code := chi.URLParam(r, "token")
	if len(code) < 32 || len(code) > 256 {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_INVITE", "message": localizedHTTPMessage(r, http.StatusNotFound),})
		return
	}
	invites, ok := s.adminInviteStore()
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if r.Method == http.MethodGet {
		invite, err := invites.GetAdminInviteByCode(r.Context(), code, time.Now())
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if invite == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_INVITE", "message": localizedHTTPMessage(r, http.StatusNotFound),})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"valid": true, "expires_at": invite.ExpiresAt}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	var input struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, adminInviteMaxBody))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || requireJSONEnd(decoder) != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	invite, err := invites.GetAdminInviteByCode(r.Context(), code, time.Now())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if invite == nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_INVITE", "message": localizedHTTPMessage(r, http.StatusNotFound),})
		return
	}
	username, err := validateAdminInviteUsername(input.Username)
	if err != nil || auth.ValidateEmail(input.Email) != nil || s.validateUserPassword(input.Password) != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if existing, err := s.Store.GetAdminByUsername(r.Context(), username); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	} else if existing != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "ADMIN_ALREADY_EXISTS", "message": localizedHTTPMessage(r, http.StatusConflict),})
		return
	}
	hash, err := auth.HashPassword(input.Password)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	account := &model.Admin{Username: username, Email: strings.ToLower(strings.TrimSpace(input.Email)), Password: hash, MustChangePassword: true, Role: "admin", Enabled: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	completed, err := invites.CompleteAdminInvite(r.Context(), code, time.Now(), account)
	if err != nil {
		if isAdminInviteConflict(err) {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "ADMIN_ALREADY_EXISTS", "message": localizedHTTPMessage(r, http.StatusConflict),})
			return
		}
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !completed {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "INVALID_INVITE", "message": localizedHTTPMessage(r, http.StatusNotFound),})
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("admin_invite.accepted", map[string]interface{}{"username": username})
	}
	data := map[string]any{"admin": map[string]string{"username": username, "email": maskUserEmail(account.Email)}, "status": "active"}
	writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "data": data})
}

func isAdminInviteConflict(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unique constraint") || strings.Contains(message, "unique key constraint") || strings.Contains(message, "duplicate key") || strings.Contains(message, "duplicate entry") || strings.Contains(message, "unique violation")
}

func (s *Server) renderAdminInviteAcceptance(w http.ResponseWriter, r *http.Request, code string, invite *model.AdminInvite, message string, status int) {
	catalog := serverAdminCatalog(r)
	csrf := s.issuePreferenceCSRF(w, r)
	valid := invite != nil
	data := map[string]any{
		"Loading": catalog.T("common.loading", nil),
		"Action":  "/server/auth/invite/server/" + url.PathEscape(code), "CSRF": csrf,
		"Lead": catalog.T("admin_invite.invite_lead", nil), "Error": message, "Valid": valid,
		"Username": catalog.T("user_admin.username", nil), "ChoosePassword": catalog.T("user_admin.choose_password", nil),
		"ConfirmPassword": catalog.T("user_admin.confirm_password", nil), "Accept": catalog.T("user_admin.accept_invite", nil),
	}
	if invite != nil {
		data["UsernameHint"] = invite.UsernameHint
	}
	content := executeTemplate(adminInviteAcceptTemplate, data)
	page := publicPageTemplateData{Title: catalog.T("admin_invite.accept_title", nil), Lead: catalog.T("admin_invite.invite_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "admin-invite", Title: catalog.T("admin_invite.accept_title", nil), Content: template.HTML(content)}}}
	if err := s.preparePageChrome(w, r, &page); err != nil {
		http.Error(w, userAdminMessage(r, "unavailable"), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = renderPublicPage(w, r, page)
}

func adminInviteExpiry(value string) (time.Duration, bool) {
	switch value {
	case "", "7d":
		return 7 * 24 * time.Hour, true
	case "1h":
		return time.Hour, true
	case "6h":
		return 6 * time.Hour, true
	case "24h":
		return 24 * time.Hour, true
	case "48h":
		return 48 * time.Hour, true
	default:
		return 0, false
	}
}

func adminInviteSecret(size int) (string, error) {
	secret := make([]byte, size)
	if _, err := rand.Read(secret); err != nil {
		return "", err
	}
	return hex.EncodeToString(secret), nil
}

func validateAdminInviteUsername(value string) (string, error) {
	name := strings.ToLower(norm.NFKC.String(strings.TrimSpace(value)))
	name = strings.TrimPrefix(name, "@")
	if !utf8.ValidString(name) || len([]rune(name)) < 2 || len([]rune(name)) > 39 || len(name) > 39 || name[0] == '-' || name[len(name)-1] == '-' || strings.Contains(name, "--") {
		return "", fmt.Errorf("invalid username")
	}
	for _, char := range name {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return "", fmt.Errorf("invalid username")
		}
	}
	if adminInviteReserved(name) {
		return "", fmt.Errorf("reserved username")
	}
	return name, nil
}

func adminInviteReserved(name string) bool {
	reserved := map[string]struct{}{
		"admin": {}, "administrator": {}, "administration": {}, "root": {}, "superuser": {}, "sysadmin": {}, "sysop": {}, "system": {}, "sys": {}, "operator": {}, "owner": {}, "staff": {}, "moderator": {}, "mod": {}, "manager": {}, "management": {}, "manage": {}, "console": {}, "panel": {}, "cpanel": {}, "backend": {}, "config": {}, "configuration": {}, "wp-admin": {}, "wp-login": {}, "phpmyadmin": {}, "adminer": {}, "webmaster": {}, "postmaster": {}, "hostmaster": {}, "abuse": {}, "noreply": {}, "no-reply": {}, "bot": {}, "bots": {}, "anonymous": {}, "guest": {}, "everyone": {}, "nobody": {}, "me": {}, "self": {}, "www": {}, "mail": {}, "ftp": {}, "smtp": {}, "imap": {}, "pop": {}, "ns": {}, "ns1": {}, "ns2": {}, "localhost": {}, "server": {},
		"login": {}, "logout": {}, "register": {}, "signup": {}, "signin": {}, "signout": {}, "auth": {}, "oauth": {}, "callback": {}, "account": {}, "accounts": {}, "profile": {}, "settings": {}, "dashboard": {}, "user": {}, "users": {}, "org": {}, "orgs": {}, "organization": {}, "organizations": {}, "team": {}, "teams": {}, "group": {}, "groups": {}, "password": {}, "reset": {}, "verify": {}, "invite": {}, "invites": {}, "preferences": {}, "search": {}, "explore": {}, "discover": {}, "trending": {}, "help": {}, "support": {}, "docs": {}, "documentation": {}, "about": {}, "contact": {}, "terms": {}, "privacy": {}, "legal": {}, "security": {}, "info": {}, "new": {}, "edit": {}, "delete": {}, "create": {}, "update": {}, "all": {}, "download": {}, "downloads": {}, "upload": {}, "billing": {}, "sales": {}, "hello": {}, "graphql": {}, "mcp": {}, "swagger": {}, "rest": {}, "rpc": {}, "ws": {}, "websocket": {}, "cdn": {}, "media": {}, "uploads": {}, "files": {}, "images": {}, "css": {}, "js": {}, "fonts": {}, "img": {}, "default": {}, "index": {}, "home": {}, "main": {}, "false": {},
		".well-known": {}, "robots.txt": {}, "sitemap.xml": {}, "feed.xml": {}, "rss.xml": {}, "atom.xml": {}, "favicon.ico": {}, "manifest.json": {}, "humans.txt": {}, "security.txt": {}, "llms.txt": {}, "ads.txt": {}, "feed": {}, "rss": {}, "atom": {}, "sitemap": {}, "robots": {}, "favicon": {}, "manifest": {}, "browserconfig.xml": {}, "sw.js": {}, "service-worker.js": {},
	}
	if _, ok := reserved[name]; ok || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || setupReservedAdminName(name) {
		return true
	}
	for _, extension := range []string{".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png", ".jpg", ".svg", ".zip"} {
		if strings.HasSuffix(name, extension) {
			return true
		}
	}
	return adminInviteReservedSuffix(name)
}

func adminInviteReservedSuffix(name string) bool {
	for _, reserved := range []string{"admin", "administrator", "root", "support", "security", "api", "server", "www"} {
		if strings.HasPrefix(name, reserved) && len(name) > len(reserved) {
			if _, err := strconv.ParseUint(name[len(reserved):], 10, 32); err == nil {
				return true
			}
		}
	}
	return false
}

func requireJSONEnd(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}
	return fmt.Errorf("multiple JSON values")
}
