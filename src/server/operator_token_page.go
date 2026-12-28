package server

import (
	"crypto/sha256"
	"encoding/json"
	"html/template"
	"net/http"
	"path/filepath"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

var operatorTokenPageTemplate = template.Must(template.New("operator-token-page").Parse(`{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Rotated}}<p role="status">{{.OneTimeNotice}}</p><pre><code>{{.Rotated}}</code></pre>{{else}}<p>{{.Masked}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="fresh-auth">{{.FreshAuthLabel}}</label><input class="input" id="fresh-auth" name="{{.FreshAuthField}}" type="password" autocomplete="current-password" required></div><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{.Rotate}}</button></form><p><a href="{{.Path}}/encryption">{{.EncryptionLink}}</a></p>`))

func (s *Server) handleAdminOperatorTokenPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	if s.AdminHandler == nil || s.Store == nil {
		http.Error(w, catalog.T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	adminID, ok := admin.AdminIDFromContext(r.Context())
	if !ok {
		http.Error(w, catalog.T("errors.http_401_message", nil), http.StatusUnauthorized)
		return
	}
	sessionCookie, err := r.Cookie("admin_session")
	if err != nil || sessionCookie.Value == "" {
		http.Error(w, catalog.T("errors.http_401_message", nil), http.StatusUnauthorized)
		return
	}
	session, err := s.Store.GetAdminSession(r.Context(), sessionCookie.Value)
	if err != nil || session == nil || session.AdminID != adminID {
		http.Error(w, catalog.T("errors.http_401_message", nil), http.StatusUnauthorized)
		return
	}
	names, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	username, err := names.GetAdminUsername(r.Context(), adminID)
	if err != nil || username == "" {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	account, err := s.Store.GetAdminByUsername(r.Context(), username)
	if err != nil || account == nil || !account.Enabled || account.Role != "primary" {
		http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
		return
	}
	content := func(rotated, errorKey string) string {
		field, label := "current_password", catalog.T("auth.password", nil)
		if session.AuthMethod == "server_token" {
			field, label = "server_token", catalog.T("auth.operator_token", nil)
		}
		values := map[string]string{
			"Loading": catalog.T("common.loading", nil),
			"Path":    r.URL.Path, "CSRF": sessionCookie.Value, "FreshAuthField": field, "FreshAuthLabel": label,
			"Rotate": catalog.T("admin.operator_token.rotate", nil), "Masked": catalog.T("admin.operator_token.masked", nil),
			"OneTimeNotice": catalog.T("admin.operator_token.one_time_notice", nil), "Rotated": rotated,
			"EncryptionLink": catalog.T("admin.operator_token.rotate_encryption_key", nil),
			"Error": errorKey,
		}
		return executeTemplate(operatorTokenPageTemplate, values)
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validSessionCSRF(sessionCookie.Value, r.FormValue("csrf_token")) {
			s.renderAdminOperatorTokenPage(w, r, catalog.T("admin.operator_token.invalid", nil), "")
			return
		}
		password, token := r.FormValue("current_password"), r.FormValue("server_token")
		fresh := false
		switch session.AuthMethod {
		case "password":
			fresh = token == "" && password != "" && admin.VerifyPassword(password, account.Password)
		case "server_token":
			fresh = password == "" && token != "" && s.validOperatorToken(token)
		}
		if !fresh {
			s.renderAdminOperatorTokenPage(w, r, catalog.T("admin.operator_token.invalid", nil), "")
			return
		}
		if session.AuthMethod == "server_token" {
			revoker, ok := s.Store.(store.AdminSessionAuthRevocationStore)
			if !ok || revoker.DeleteAdminSessionsByAuthMethod(r.Context(), "server_token") != nil {
				s.renderAdminOperatorTokenPage(w, r, catalog.T("admin.operator_token.rotation_failed", nil), "")
				return
			}
		}
		secretsPath := s.SecretsPath
		if secretsPath == "" && s.ConfigPath != "" {
			secretsPath = filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml")
		}
		newToken, rotateErr := config.RotateOperatorToken(secretsPath)
		if rotateErr != nil {
			s.renderAdminOperatorTokenPage(w, r, catalog.T("admin.operator_token.rotation_failed", nil), "")
			return
		}
		digest := sha256.Sum256([]byte(newToken))
		s.operatorTokenMu.Lock()
		s.operatorTokenHash = digest
		s.operatorTokenInvalid = false
		s.operatorTokenMu.Unlock()
		s.auditOperatorTokenRotation(r, adminID)
		s.renderAdminOperatorTokenPage(w, r, "", newToken)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, catalog.T("auth.pages.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.operator_token.title", nil), catalog.T("admin.operator_token.description", nil), content("", ""))
}

func (s *Server) renderAdminOperatorTokenPage(w http.ResponseWriter, r *http.Request, errorText, newToken string) {
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	field, label := "current_password", catalog.T("auth.password", nil)
	csrf := ""
	if cookie, err := r.Cookie("admin_session"); err == nil {
		csrf = cookie.Value
		if session, getErr := s.Store.GetAdminSession(r.Context(), cookie.Value); getErr == nil && session != nil && session.AuthMethod == "server_token" {
			field, label = "server_token", catalog.T("auth.operator_token", nil)
		}
	}
	values := map[string]string{
		"Path": r.URL.Path, "CSRF": csrf, "FreshAuthField": field, "FreshAuthLabel": label,
		"Rotate": catalog.T("admin.operator_token.rotate", nil), "Masked": catalog.T("admin.operator_token.masked", nil),
		"OneTimeNotice": catalog.T("admin.operator_token.one_time_notice", nil), "Rotated": newToken, "Error": errorText,
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.operator_token.title", nil), catalog.T("admin.operator_token.description", nil), executeTemplate(operatorTokenPageTemplate, values))
}

func (s *Server) auditOperatorTokenRotation(r *http.Request, adminID int) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	entry, _ := json.Marshal(map[string]any{"event": "security.operator_token_regenerated", "admin_id": adminID, "source_ip": peerIP(r.RemoteAddr), "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	s.Logger.Audit.Printf("%s\n", entry)
}
