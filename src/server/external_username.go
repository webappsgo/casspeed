package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"golang.org/x/text/unicode/norm"
)

const externalUsernameCSRFCookie = "external_username_csrf"

var externalUsernamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,37}[a-z0-9]$`)
var externalUsernameReserved = map[string]struct{}{
	"login": {}, "logout": {}, "register": {}, "signup": {}, "signin": {}, "signout": {}, "auth": {}, "oauth": {}, "callback": {},
	"account": {}, "accounts": {}, "profile": {}, "settings": {}, "dashboard": {}, "user": {}, "users": {}, "org": {}, "orgs": {},
	"organization": {}, "organizations": {}, "team": {}, "teams": {}, "group": {}, "groups": {}, "password": {}, "reset": {},
	"verify": {}, "invite": {}, "invites": {}, "preferences": {}, "search": {}, "explore": {}, "discover": {}, "trending": {},
	"help": {}, "support": {}, "docs": {}, "documentation": {}, "about": {}, "contact": {}, "terms": {}, "privacy": {}, "legal": {},
	"security": {}, "info": {}, "new": {}, "edit": {}, "delete": {}, "create": {}, "update": {}, "download": {}, "upload": {},
	"billing": {}, "graphql": {}, "mcp": {}, "swagger": {}, "rest": {}, "rpc": {}, "ws": {}, "websocket": {}, "cdn": {},
	"media": {}, "files": {}, "images": {}, "css": {}, "js": {}, "fonts": {}, "img": {}, "administration": {}, "backup": {},
	"server": {}, "api": {}, "static": {}, "assets": {}, "health": {}, "healthz": {}, "metrics": {}, "status": {}, "reports": {},
	"root": {}, "administrator": {}, "moderator": {}, "admin": {}, "system": {}, "null": {}, "undefined": {},
}

var externalUsernamePageTemplate = template.Must(template.New("external-username").Parse(`{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="username">{{.UsernameLabel}}</label><input class="input" id="username" name="username" value="{{.Username}}" minlength="2" maxlength="39" autocomplete="username" required></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Continue}}</button></form>`))
var externalUsernameCompleteTemplate = template.Must(template.New("external-username-complete").Parse(`<p role="status">{{.Lead}}</p>`))

type externalUsernamePageData struct {
	CSRF, Username, Error, Action                            string
	Lang, Dir, Title, Lead, UsernameLabel, Continue, Loading string
}

func (s *Server) handleExternalUsernamePage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !validExternalUsernameCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusBadRequest)
			return
		}
		preauth, err := s.loadExternalOIDCPreAuth(r)
		if err != nil {
			s.renderPrivatePageError(w, r, http.StatusBadRequest)
			return
		}
		result, err := s.completeExternalUsernameIdentity(r, preauth, strings.TrimSpace(r.FormValue("username")))
		if err != nil {
			s.renderExternalUsernamePage(w, r, http.StatusBadRequest, strings.TrimSpace(r.FormValue("username")), serverAdminCatalog(r).T("auth.external_username.unavailable", nil))
			return
		}
		s.clearExternalUsernameCookies(w, r)
		s.clearExternalOIDCPreAuthCookie(w, r)
		if preauth.APIMode {
			s.renderExternalUsernameComplete(w, r)
			return
		}
		s.issueExternalOIDCSession(w, r, result)
		return
	}
	preauth, err := s.loadExternalOIDCPreAuth(r)
	if err != nil {
		s.renderPrivatePageError(w, r, http.StatusBadRequest)
		return
	}
	username := preauth.Username
	if !s.externalUsernameAvailable(r, preauth, username) {
		username, err = s.suggestExternalUsername(r, preauth, username)
		if err != nil {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
			return
		}
	}
	s.renderExternalUsernamePage(w, r, http.StatusOK, username, "")
}

func (s *Server) handleExternalUsernameAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	var request struct {
		RequestID string `json:"request_id"`
		Username  string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil || !validOIDCSecret(request.RequestID) || request.Username == "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
		return
	}
	preauth, err := s.loadExternalOIDCPreAuthByRequestID(r, request.RequestID)
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
		return
	}
	result, err := s.completeExternalUsernameIdentity(r, preauth, request.Username)
	if err != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "USERNAME_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusConflict),})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (s *Server) completeExternalUsername(r *http.Request, username string) (externalOIDCLoginResult, error) {
	preauth, err := s.loadExternalOIDCPreAuth(r)
	if err != nil || preauth == nil {
		return externalOIDCLoginResult{}, fmt.Errorf("external sign-in expired")
	}
	return s.completeExternalUsernameIdentity(r, preauth, username)
}

func externalSAMLProvider(preauth *externalOIDCPreAuth) string {
	if preauth == nil || preauth.Kind != "saml" {
		return ""
	}
	return preauth.Provider
}

func (s *Server) completeExternalUsernameIdentity(r *http.Request, preauth *externalOIDCPreAuth, username string) (externalOIDCLoginResult, error) {
	username, err := normalizeAndValidateExternalUsername(username)
	if err != nil {
		return externalOIDCLoginResult{}, err
	}
	now := time.Now().UTC()
	identities, ok := s.Store.(store.ExternalIdentityStore)
	if !ok {
		return externalOIDCLoginResult{}, fmt.Errorf("external identity store unavailable")
	}
	if preauth.Admin {
		if existing, lookupErr := identities.GetAdminByExternalIdentity(r.Context(), preauth.Source, preauth.ExternalID); lookupErr == nil && existing != nil {
			result := externalOIDCLoginResult{Status: "authenticated", IsAdmin: true, AdminID: existing.ID, SAMLProvider: externalSAMLProvider(preauth), SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Source: preauth.Source, IDPSID: preauth.IDPSID, IDPSub: preauth.IDPSub}
			return result, s.completeExternalLoginTransaction(r, preauth, result)
		}
		accounts, err := s.Store.GetAdminByUsername(r.Context(), username)
		if err != nil || accounts != nil || !validExternalAdminUsername(username) || !s.externalUsernameAvailable(r, preauth, username) {
			return externalOIDCLoginResult{}, fmt.Errorf("username unavailable")
		}
		for _, section := range externalAdminSectionNames(s.Config.Server.AdminPath) {
			if username == section {
				return externalOIDCLoginResult{}, fmt.Errorf("reserved admin section")
			}
		}
		secret, err := randomOIDCSecret()
		if err != nil {
			return externalOIDCLoginResult{}, err
		}
		account := &model.Admin{Username: username, Password: "!" + secret, Email: preauth.Email, Role: "admin", Enabled: true, Source: preauth.Source, ExternalID: preauth.ExternalID, SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Groups: preauth.Groups, LastSync: &now}
		if err := s.Store.CreateAdmin(r.Context(), account); err != nil {
			return externalOIDCLoginResult{}, err
		}
		result := externalOIDCLoginResult{Status: "authenticated", IsAdmin: true, AdminID: account.ID, SAMLProvider: externalSAMLProvider(preauth), SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Source: preauth.Source, IDPSID: preauth.IDPSID, IDPSub: preauth.IDPSub}
		if err := s.completeExternalLoginTransaction(r, preauth, result); err != nil {
			return externalOIDCLoginResult{}, err
		}
		return result, nil
	}
	if s.Config == nil || !s.Config.Server.Users.Enabled {
		return externalOIDCLoginResult{}, fmt.Errorf("regular user sign-in is disabled")
	}
	if existing, lookupErr := identities.GetUserByExternalIdentity(r.Context(), preauth.Source, preauth.ExternalID); lookupErr == nil && existing != nil {
		result := externalOIDCLoginResult{Status: "authenticated", UserID: model.UserIDString(existing.ID), SAMLProvider: externalSAMLProvider(preauth), SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Source: preauth.Source, IDPSID: preauth.IDPSID, IDPSub: preauth.IDPSub}
		return result, s.completeExternalLoginTransaction(r, preauth, result)
	}
	if !s.externalUsernameAvailable(r, preauth, username) {
		return externalOIDCLoginResult{}, fmt.Errorf("username unavailable")
	}
	if preauth.Email != "" {
		if existing, lookupErr := s.Store.GetUserByEmail(r.Context(), preauth.Email); lookupErr != nil || existing != nil {
			return externalOIDCLoginResult{}, fmt.Errorf("email unavailable")
		}
	}
	secret, err := randomOIDCSecret()
	if err != nil {
		return externalOIDCLoginResult{}, err
	}
	passwordHash, err := auth.HashPassword(secret)
	if err != nil {
		return externalOIDCLoginResult{}, err
	}
	role := preauth.Role
	if role == "" {
		role = s.Config.Server.Users.Roles.Default
	}
	user := &model.User{Username: username, Email: preauth.Email, EmailVerified: preauth.EmailValid, DisplayName: preauth.Name, PasswordHash: passwordHash, Role: role, Source: preauth.Source, ExternalID: preauth.ExternalID, SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Groups: preauth.Groups, LastSync: &now, Approved: true, Visibility: "public", Language: "en", CreatedAt: now, UpdatedAt: now}
	if err := s.Store.CreateUser(r.Context(), user); err != nil {
		return externalOIDCLoginResult{}, err
	}
	result := externalOIDCLoginResult{Status: "authenticated", UserID: model.UserIDString(user.ID), SAMLProvider: externalSAMLProvider(preauth), SAMLNameID: preauth.SAMLNameID, SAMLSessionIndex: preauth.SAMLSessionIndex, Source: preauth.Source, IDPSID: preauth.IDPSID, IDPSub: preauth.IDPSub}
	if err := s.completeExternalLoginTransaction(r, preauth, result); err != nil {
		return externalOIDCLoginResult{}, err
	}
	return result, nil
}

func (s *Server) loadExternalOIDCPreAuthByRequestID(r *http.Request, requestID string) (*externalOIDCPreAuth, error) {
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		return nil, fmt.Errorf("external sign-in is unavailable")
	}
	tx, err := txStore.GetExternalAuthTransaction(r.Context(), requestID, time.Now().UTC())
	if err != nil || tx == nil || tx.Status != model.ExternalAuthTransactionPending || tx.ProviderKind == "" || tx.ResultCiphertext == "" {
		return nil, fmt.Errorf("external sign-in is expired")
	}
	var preauth externalOIDCPreAuth
	if err := s.decryptExternalOIDCValue(tx.ResultCiphertext, &preauth); err != nil || preauth.RequestID != requestID || preauth.State == "" || preauth.Provider != tx.ProviderName || preauth.Kind != tx.ProviderKind {
		return nil, fmt.Errorf("external sign-in is invalid")
	}
	return &preauth, nil
}

func (s *Server) completeExternalLoginTransaction(r *http.Request, preauth *externalOIDCPreAuth, result externalOIDCLoginResult) error {
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		return fmt.Errorf("external transaction store unavailable")
	}
	resultCipher, err := s.encryptExternalOIDCValue(result)
	if err != nil {
		return err
	}
	code, err := randomOIDCSecret()
	if err != nil {
		return err
	}
	if completed, err := txStore.CompleteExternalAuthTransaction(r.Context(), preauth.RequestID, preauth.State, code, resultCipher, time.Now().UTC()); err != nil || !completed {
		return fmt.Errorf("external transaction is no longer pending")
	}
	return nil
}

func (s *Server) renderExternalUsernamePage(w http.ResponseWriter, r *http.Request, status int, username, message string) {
	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(csrfBytes); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	csrf := hex.EncodeToString(csrfBytes)
	http.SetCookie(w, &http.Cookie{Name: externalUsernameCSRFCookie, Value: csrf, Path: "/server/auth/external/username", MaxAge: 600, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	catalog := serverAdminCatalog(r)
	content := executeTemplate(externalUsernamePageTemplate, externalUsernamePageData{
		CSRF: csrf, Username: username, Error: message,
		Title: catalog.T("auth.external_username.title", nil), Lead: catalog.T("auth.external_username.lead", nil),
		UsernameLabel: catalog.T("auth.external_username.username", nil), Continue: catalog.T("auth.external_username.continue", nil), Loading: catalog.T("common.loading", nil),
		Action: requestPathPrefix(r) + "/server/auth/external/username",
	})
	s.renderExternalAuthPage(w, r, status,
		catalog.T("auth.external_username.title", nil),
		catalog.T("auth.external_username.lead", nil),
		"external-username", catalog.T("auth.external_username.title", nil), template.HTML(content))
}

func (s *Server) renderExternalUsernameComplete(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	content := executeTemplate(externalUsernameCompleteTemplate, map[string]string{
		"Lead": catalog.T("auth.external_username.complete", nil),
	})
	s.renderExternalAuthPage(w, r, http.StatusOK,
		catalog.T("auth.external_username.title", nil),
		catalog.T("auth.external_username.complete", nil),
		"external-username-complete", catalog.T("auth.external_username.title", nil), template.HTML(content))
}

func validExternalUsernameCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(externalUsernameCSRFCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	provided := r.FormValue("csrf_token")
	if provided == "" {
		provided = r.Header.Get("X-CSRF-Token")
	}
	return len(provided) == len(cookie.Value) && subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) == 1
}

func (s *Server) clearExternalUsernameCookies(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: externalUsernameCSRFCookie, Value: "", Path: "/server/auth/external/username", MaxAge: -1, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
}

func validExternalAdminUsername(username string) bool {
	return len(username) >= 2 && len(username) <= 39 && externalUsernamePattern.MatchString(username)
}

func normalizeAndValidateExternalUsername(username string) (string, error) {
	username = norm.NFKC.String(strings.TrimSpace(username))
	username = strings.TrimPrefix(username, "@")
	if at := strings.IndexByte(username, '@'); at >= 0 {
		username = username[:at]
	}
	username = strings.ToLower(strings.TrimSpace(username))
	if !externalUsernamePattern.MatchString(username) {
		return "", fmt.Errorf("invalid username")
	}
	if _, reserved := externalUsernameReserved[username]; reserved || reservedExternalUsername(username) {
		return "", fmt.Errorf("username unavailable")
	}
	return username, nil
}

func (s *Server) externalUsernameAvailable(r *http.Request, preauth *externalOIDCPreAuth, username string) bool {
	username, err := normalizeAndValidateExternalUsername(username)
	if err != nil {
		return false
	}
	if preauth.Admin {
		if !validExternalAdminUsername(username) {
			return false
		}
		for _, section := range externalAdminSectionNames(s.Config.Server.AdminPath) {
			if username == section {
				return false
			}
		}
		admin, err := s.Store.GetAdminByUsername(r.Context(), username)
		return err == nil && admin == nil
	}
	user, err := s.Store.GetUserByUsername(r.Context(), username)
	if err != nil || user != nil {
		return false
	}
	admin, err := s.Store.GetAdminByUsername(r.Context(), username)
	return err == nil && admin == nil
}

func (s *Server) suggestExternalUsername(r *http.Request, preauth *externalOIDCPreAuth, candidate string) (string, error) {
	base, err := normalizeAndValidateExternalUsername(candidate)
	if err != nil {
		base = normalizeExternalOIDCUsername(candidate)
	}
	base = strings.ToLower(regexp.MustCompile(`[^a-z0-9-]+`).ReplaceAllString(base, ""))
	base = strings.Trim(base, "-")
	if len(base) < 2 {
		base = "user"
	}
	for attempt := 0; attempt < 32; attempt++ {
		number, err := randomNumericSuffix()
		if err != nil {
			return "", err
		}
		maxBase := 39 - len(number)
		if len(base) > maxBase {
			base = base[:maxBase]
		}
		base = strings.TrimRight(base, "-")
		candidate := base + number
		if s.externalUsernameAvailable(r, preauth, candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("no username suggestion available")
}

func randomNumericSuffix() (string, error) {
	value := make([]byte, 3)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	number := int(value[0])<<16 | int(value[1])<<8 | int(value[2])
	return fmt.Sprintf("%06d", number%1000000), nil
}

func externalAdminSectionNames(adminPath string) []string {
	return []string{adminPath, "network", "users", "admins", "security", "backup", "settings", "logs", "pages", "email", "scheduler", "moderation", "tokens", "auth", "profile", "setup"}
}

func reservedExternalUsername(username string) bool {
	if strings.HasPrefix(username, ".") || strings.HasPrefix(username, "_") {
		return true
	}
	for _, extension := range []string{".xml", ".txt", ".json", ".ico", ".html", ".htm", ".php", ".js", ".css", ".map", ".webmanifest", ".png", ".jpg", ".svg", ".zip"} {
		if strings.HasSuffix(username, extension) {
			return true
		}
	}
	for _, base := range []string{"admin", "administrator", "root", "system", "moderator"} {
		if username == base {
			return true
		}
		if strings.HasPrefix(username, base) && len(username) > len(base) {
			digits := username[len(base):]
			if strings.Trim(digits, "0123456789") == "" {
				return true
			}
		}
	}
	return false
}
