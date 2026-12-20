package server

import (
	"context"
	"html/template"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/admin"
)

var adminEncryptionKeyTemplate = template.Must(template.New("admin-encryption-key").Parse(`<p>Rotating this key re-encrypts stored two-factor secrets, security reports, DNS provider credentials, and other encrypted settings. The previous key remains available for 30 days.</p>{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}{{if .Success}}<p role="status">{{.Success}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="rotate-password">Current administrator password</label><input class="input" id="rotate-password" name="current_password" type="password" autocomplete="current-password" required><label for="rotate-confirmation">Type ROTATE to confirm</label><input class="input" id="rotate-confirmation" name="confirmation" autocomplete="off" required><label for="rotate-reason">Reason (10–500 characters)</label><textarea class="input" id="rotate-reason" name="reason" minlength="10" maxlength="500" required></textarea><button class="btn btn-danger" type="submit">Rotate encryption key</button></form>`))

func (s *Server) handleAdminEncryptionKeyPage(w http.ResponseWriter, r *http.Request) {
	if s.AdminHandler == nil || s.Store == nil {
		http.Error(w, "Service unavailable", http.StatusServiceUnavailable)
		return
	}
	adminID, ok := admin.AdminIDFromContext(r.Context())
	if !ok {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	session, err := s.Store.GetAdminSession(r.Context(), cookie.Value)
	if err != nil || session == nil || session.AdminID != adminID {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	usernameStore, ok := s.Store.(interface {
		GetAdminUsername(context.Context, int) (string, error)
	})
	if !ok {
		http.Error(w, "Service unavailable", http.StatusInternalServerError)
		return
	}
	username, err := usernameStore.GetAdminUsername(r.Context(), adminID)
	if err != nil || username == "" {
		http.Error(w, "Authentication required", http.StatusUnauthorized)
		return
	}
	account, err := s.Store.GetAdminByUsername(r.Context(), username)
	if err != nil || account == nil || !account.Enabled || account.Role != "primary" {
		http.Error(w, "Primary administrator required", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validSessionCSRF(cookie.Value, r.FormValue("csrf_token")) {
			s.renderAdminEncryptionKeyPage(w, r, "Request validation failed", "")
			return
		}
		if r.FormValue("current_password") == "" || !admin.VerifyPassword(r.FormValue("current_password"), account.Password) {
			s.renderAdminEncryptionKeyPage(w, r, "Current password is incorrect", "")
			return
		}
		if r.FormValue("confirmation") != "ROTATE" {
			s.renderAdminEncryptionKeyPage(w, r, "Type ROTATE exactly to confirm", "")
			return
		}
		reason := strings.TrimSpace(r.FormValue("reason"))
		if len(reason) < 10 || len(reason) > 500 {
			s.renderAdminEncryptionKeyPage(w, r, "Reason must be 10 to 500 characters", "")
			return
		}
		if err := s.rotateEncryptionKey(r.Context(), username, peerIP(r.RemoteAddr), reason); err != nil {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("encryption-key rotation failed: %v", err)
			}
			s.renderAdminEncryptionKeyPage(w, r, "Encryption-key rotation could not be completed", "")
			return
		}
		s.renderAdminEncryptionKeyPage(w, r, "", "Encryption key rotated successfully. The previous key remains available for 30 days.")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD, POST")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.renderAdminEncryptionKeyPage(w, r, "", "")
}

func (s *Server) renderAdminEncryptionKeyPage(w http.ResponseWriter, r *http.Request, message, success string) {
	csrf := ""
	if cookie, err := r.Cookie("admin_session"); err == nil {
		csrf = cookie.Value
	}
	content := executeTemplate(adminEncryptionKeyTemplate, map[string]string{"Path": r.URL.Path, "CSRF": csrf, "Error": message, "Success": success})
	s.AdminHandler.RenderContentPage(w, r, "Encryption Key", "Rotate the server encryption key", content)
}
