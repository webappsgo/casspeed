package server

import (
	"context"
	"html/template"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/admin"
)

const adminEncryptionKeyStatusCookie = "casspeed_encryption_key_status"

var adminEncryptionKeyTemplate = template.Must(template.New("admin-encryption-key").Parse(`<p>{{index .Labels "description"}}</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Success}}<p role="status">{{.Success}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="rotate-password">{{index .Labels "current_password"}}</label><input class="input" id="rotate-password" name="current_password" type="password" autocomplete="current-password" required><label for="rotate-confirmation">{{index .Labels "confirm_prompt"}}</label><input class="input" id="rotate-confirmation" name="confirmation" autocomplete="off" required><label for="rotate-reason">{{index .Labels "reason"}}</label><textarea class="input" id="rotate-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-danger" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "rotate"}}</button></form>`))

func (s *Server) handleAdminEncryptionKeyPage(w http.ResponseWriter, r *http.Request) {
	if s.AdminHandler == nil || s.Store == nil {
		writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
		return
	}
	adminID, ok := admin.AdminIDFromContext(r.Context())
	if !ok {
		writeLocalizedHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" {
		writeLocalizedHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	session, err := s.Store.GetAdminSession(r.Context(), cookie.Value)
	if err != nil || session == nil || session.AdminID != adminID {
		writeLocalizedHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	usernameStore, ok := s.Store.(interface {
		GetAdminUsername(context.Context, int) (string, error)
	})
	if !ok {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	username, err := usernameStore.GetAdminUsername(r.Context(), adminID)
	if err != nil || username == "" {
		writeLocalizedHTTPError(w, r, http.StatusUnauthorized)
		return
	}
	account, err := s.Store.GetAdminByUsername(r.Context(), username)
	if err != nil || account == nil || !account.Enabled || account.Role != "primary" {
		writeLocalizedHTTPError(w, r, http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validSessionCSRF(cookie.Value, r.FormValue("csrf_token")) {
			s.renderAdminEncryptionKeyPage(w, r, http.StatusForbidden, "admin.encryption_key.request_invalid", "")
			return
		}
		if r.FormValue("current_password") == "" || !admin.VerifyPassword(r.FormValue("current_password"), account.Password) {
			s.renderAdminEncryptionKeyPage(w, r, http.StatusForbidden, "admin.encryption_key.password_invalid", "")
			return
		}
		if r.FormValue("confirmation") != "ROTATE" {
			s.renderAdminEncryptionKeyPage(w, r, http.StatusUnprocessableEntity, "admin.encryption_key.confirm_invalid", "")
			return
		}
		reason := strings.TrimSpace(r.FormValue("reason"))
		if len(reason) < 10 || len(reason) > 500 {
			s.renderAdminEncryptionKeyPage(w, r, http.StatusUnprocessableEntity, "admin.encryption_key.reason_invalid", "")
			return
		}
		if err := s.rotateEncryptionKey(r.Context(), username, peerIP(r.RemoteAddr), reason); err != nil {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("encryption-key rotation failed: %v", err)
			}
			s.renderAdminEncryptionKeyPage(w, r, http.StatusInternalServerError, "admin.encryption_key.rotation_failed", "")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: adminEncryptionKeyStatusCookie, Value: "rotation_success", Path: prefixPagePath(requestPathPrefix(r), requestRoutePath(r)), MaxAge: 30, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	success := ""
	if cookie, err := r.Cookie(adminEncryptionKeyStatusCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: adminEncryptionKeyStatusCookie, Value: "", Path: prefixPagePath(requestPathPrefix(r), requestRoutePath(r)), MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		if cookie.Value == "rotation_success" {
			success = "admin.encryption_key.rotation_success"
		}
	}
	s.renderAdminEncryptionKeyPage(w, r, http.StatusOK, "", success)
}

func (s *Server) renderAdminEncryptionKeyPage(w http.ResponseWriter, r *http.Request, status int, message, success string) {
	labels := map[string]string{
		"description": serverAuthText(r, "admin.encryption_key.description"),
		"current_password": serverAuthText(r, "admin.encryption_key.current_password"),
		"confirm_prompt": serverAuthText(r, "admin.encryption_key.confirm_prompt"),
		"reason": serverAuthText(r, "admin.encryption_key.reason"),
		"rotate": serverAuthText(r, "admin.encryption_key.rotate"),
	}
	if message != "" {
		message = serverAuthText(r, message)
	}
	if success != "" {
		success = serverAuthText(r, success)
	}
	csrf := ""
	if cookie, err := r.Cookie("admin_session"); err == nil {
		csrf = cookie.Value
	}
	content := executeTemplate(adminEncryptionKeyTemplate, map[string]any{"Path": r.URL.Path, "CSRF": csrf, "Error": message, "Success": success, "Loading": serverAuthText(r, "common.loading"), "Labels": labels})
	w.WriteHeader(status)
	s.AdminHandler.RenderContentPage(w, r, serverAuthText(r, "admin.encryption_key.title"), serverAuthText(r, "admin.encryption_key.lead"), content)
}
