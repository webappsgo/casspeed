package server

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"

	adminauth "github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/store"
)

var adminAccountsPageTemplate = template.Must(template.New("admin-accounts-page").Parse(`<section class="section-card" aria-labelledby="admin-account-summary"><h2 id="admin-account-summary">{{.Summary}}</h2><dl><dt>{{.UsernameLabel}}</dt><dd>{{.Username}}</dd><dt>{{.CountLabel}}</dt><dd>{{.Count}}</dd></dl><p>{{.Privacy}}</p><p><a class="btn btn-secondary" href="{{.ProfilePath}}">{{.ProfileLabel}}</a> <a class="btn btn-primary" href="{{.InvitePath}}">{{.InviteLabel}}</a></p></section>`))

func (s *Server) handleAdminAccountsPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	if s.Store == nil || s.AdminHandler == nil {
		http.Error(w, catalog.T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	adminID, ok := adminauth.AdminIDFromContext(r.Context())
	if !ok {
		http.Error(w, catalog.T("errors.http_401_message", nil), http.StatusUnauthorized)
		return
	}
	usernameStore, ok := s.Store.(store.AdminUsernameStore)
	if !ok {
		http.Error(w, catalog.T("errors.http_503_message", nil), http.StatusServiceUnavailable)
		return
	}
	username, err := usernameStore.GetAdminUsername(r.Context(), adminID)
	if err != nil || username == "" {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	count, err := s.Store.CountAdmins(r.Context())
	if err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	adminRoot := "/server/" + configuredAdminPath(s.Config)
	content := executeTemplate(adminAccountsPageTemplate, map[string]any{
		"Summary":       catalog.T("admin.accounts.summary", nil),
		"UsernameLabel": catalog.T("admin.accounts.username", nil),
		"CountLabel":    catalog.T("admin.accounts.count", nil),
		"Count":         count,
		"Username":      username,
		"Privacy":       catalog.T("admin.accounts.privacy", nil),
		"ProfileLabel":  catalog.T("admin.accounts.profile", nil),
		"InviteLabel":   catalog.T("admin.accounts.invite", nil),
		"ProfilePath":   prefixPagePath(requestPathPrefix(r), adminRoot+"/"+url.PathEscape(username)+"/profile"),
		"InvitePath":    prefixPagePath(requestPathPrefix(r), adminRoot+"/admins/invite"),
	})
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.accounts.title", nil), fmt.Sprintf("%s: %d", catalog.T("admin.accounts.count", nil), count), content)
}
