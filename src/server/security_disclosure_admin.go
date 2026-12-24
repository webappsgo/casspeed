package server

import (
	"github.com/casapps/casspeed/src/server/store"
	"html/template"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

var securityDisclosureAdminTemplate = template.Must(template.New("security-disclosure-admin").Parse(`<section class="section-card" aria-labelledby="policy-editor-heading"><h2 id="policy-editor-heading">{{index .Labels "policy_section_title"}}</h2>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="policy-content">{{index .Labels "policy_content"}}</label><textarea id="policy-content" name="content" rows="24" maxlength="65536">{{.Content}}</textarea><p><a href="/server/security/policy">{{index .Labels "view_policy"}}</a></p><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "save_policy"}}</button></form><form method="post" action="{{.Path}}/reset"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "reset_policy"}}</button></form></section>`))

var securityThanksDisclosureAdminTemplate = template.Must(template.New("security-thanks-disclosure-admin").Parse(`<section class="section-card" aria-labelledby="thanks-entries-heading"><h2 id="thanks-entries-heading">{{index .Labels "thanks_entries_title"}}</h2><p>{{index .Labels "thanks_intro"}}</p><form class="stack" method="get" action="{{.Path}}"><label for="thanks-sort">{{index .Labels "sort"}}</label><select id="thanks-sort" name="sort"><option value="disclosed_on" {{if eq .Sort "disclosed_on"}}selected{{end}}>{{index .Labels "disclosure_date"}}</option><option value="severity" {{if eq .Sort "severity"}}selected{{end}}>{{index .Labels "severity"}}</option></select><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{index .Labels "apply_sort"}}</button></form>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Items}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th scope="col">{{index .Labels "disclosed"}}</th><th scope="col">{{index .Labels "severity"}}</th><th scope="col">{{index .Labels "credit"}}</th><th scope="col">{{index .Labels "handle"}}</th><th scope="col">{{index .Labels "visible"}}</th><th scope="col">{{index .Labels "save"}}</th></tr></thead><tbody>{{range .Items}}<tr><td>{{.Date}}</td><td>{{.Severity}}</td><td><form class="stack" id="thanks-{{.TrackingID}}" method="post" action="{{$.Path}}"><input type="hidden" name="csrf_token" value="{{$.CSRF}}"><input type="hidden" name="tracking_id" value="{{.TrackingID}}"></form><input form="thanks-{{.TrackingID}}" name="credit" aria-label="{{index $.Labels "credit"}}" maxlength="120" required value="{{.Credit}}"></td><td><input form="thanks-{{.TrackingID}}" name="handle" aria-label="{{index $.Labels "handle"}}" maxlength="120" value="{{.Handle}}"></td><td><input form="thanks-{{.TrackingID}}" type="checkbox" name="visible" value="on" aria-label="{{index $.Labels "visible"}}" {{if .Visible}}checked{{end}}></td><td><button class="btn" form="thanks-{{.TrackingID}}" type="submit" data-loading-text="{{$.Loading}}">{{index $.Labels "save"}}</button></td></tr>{{end}}</tbody></table></div>{{else}}<p>{{index .Labels "thanks_empty"}}</p>{{end}}</section>`))

type securityThanksAdminItem struct {
	TrackingID, Credit, Handle, Severity, Date string
	Visible                                    bool
}

func (s *Server) handleAdminSecurityPolicyPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, catalog.T("admin.security_disclosure.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	status := ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 65536+8192)
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("admin.security_disclosure.invalid_request", nil), http.StatusForbidden)
			return
		}
		reset := strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/reset")
		if reset {
			for key := range r.PostForm {
				if key != "csrf_token" {
					http.Error(w, catalog.T("admin.security_disclosure.invalid_request", nil), http.StatusBadRequest)
					return
				}
			}
		}
		content := r.FormValue("content")
		if reset {
			content = ""
		}
		if !utf8.ValidString(content) || len(content) > 65536 {
			http.Error(w, catalog.T("admin.security_disclosure.policy_too_large", nil), http.StatusBadRequest)
			return
		}
		if !s.saveSecurityDisclosurePolicy(r, content) {
			http.Error(w, catalog.T("admin.security_disclosure.policy_save_failed", nil), http.StatusInternalServerError)
			return
		}
		status = catalog.T("admin.security_disclosure.policy_saved", nil)
		if reset {
			status = catalog.T("admin.security_disclosure.policy_reset", nil)
		}
	}
	s.configMu.RLock()
	content := s.Config.Server.Pages.SecurityPolicy
	s.configMu.RUnlock()
	content = s.publicPageContent(r, "security/policy", content)
	var body strings.Builder
	path := strings.TrimSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/reset")
	err := securityDisclosureAdminTemplate.Execute(&body, map[string]any{"Loading": catalog.T("common.loading", nil), "Path": path, "CSRF": s.issuePreferenceCSRF(w, r), "Content": content, "Status": status, "Labels": securityDisclosureLabels(catalog)})
	if err != nil {
		http.Error(w, catalog.T("admin.security_disclosure.policy_render_failed", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.security_disclosure.policy_title", nil), catalog.T("admin.security_disclosure.policy_description", nil), body.String())
}

func (s *Server) handleAdminSecurityThanksPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, catalog.T("admin.security_disclosure.method_not_allowed", nil), http.StatusMethodNotAllowed)
		return
	}
	manager, ok := s.Store.(store.SecurityThanksAdminStore)
	if !ok {
		http.Error(w, catalog.T("admin.security_disclosure.store_unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("admin.security_disclosure.invalid_request", nil), http.StatusForbidden)
			return
		}
		trackingID := strings.TrimSpace(r.FormValue("tracking_id"))
		credit := strings.TrimSpace(r.FormValue("credit"))
		handle := strings.TrimSpace(r.FormValue("handle"))
		if trackingID == "" || credit == "" || len(credit) > 120 || len(handle) > 120 {
			http.Error(w, catalog.T("admin.security_disclosure.invalid_thanks", nil), http.StatusBadRequest)
			return
		}
		all, err := manager.ListSecurityThanksAdmin(r.Context())
		if err != nil {
			http.Error(w, catalog.T("admin.security_disclosure.thanks_load_failed", nil), http.StatusInternalServerError)
			return
		}
		var entry *store.SecurityThanksRecord
		for i := range all {
			if all[i].TrackingID == trackingID {
				entry = &all[i]
				break
			}
		}
		if entry == nil {
			http.Error(w, catalog.T("admin.security_disclosure.entry_not_found", nil), http.StatusNotFound)
			return
		}
		entry.Credit, entry.Handle, entry.Visible = credit, handle, r.FormValue("visible") == "on"
		if err := manager.UpdateSecurityThanks(r.Context(), *entry); err != nil {
			http.Error(w, catalog.T("admin.security_disclosure.thanks_save_failed", nil), http.StatusInternalServerError)
			return
		}
		s.auditNetworkSecurity(r, "security.thanks_updated", map[string]any{"tracking_id": trackingID, "updated_by": s.adminNetworkActor(r)})
	}
	entries, err := manager.ListSecurityThanksAdmin(r.Context())
	if err != nil {
		http.Error(w, catalog.T("admin.security_disclosure.thanks_load_failed", nil), http.StatusInternalServerError)
		return
	}
	sortKey := r.URL.Query().Get("sort")
	if sortKey != "severity" {
		sortKey = "disclosed_on"
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if sortKey == "severity" && entries[i].Severity != entries[j].Severity {
			return entries[i].Severity < entries[j].Severity
		}
		if !entries[i].DisclosedOn.Equal(entries[j].DisclosedOn) {
			return entries[i].DisclosedOn.After(entries[j].DisclosedOn)
		}
		return strings.ToLower(entries[i].Credit) < strings.ToLower(entries[j].Credit)
	})
	items := make([]securityThanksAdminItem, 0, len(entries))
	for _, e := range entries {
		items = append(items, securityThanksAdminItem{TrackingID: e.TrackingID, Credit: e.Credit, Handle: e.Handle, Severity: e.Severity, Date: formatRequestDate(r, e.DisclosedOn), Visible: e.Visible})
	}
	status := ""
	if r.Method == http.MethodPost {
		status = catalog.T("admin.security_disclosure.thanks_saved", nil)
	}
	var body strings.Builder
	err = securityThanksDisclosureAdminTemplate.Execute(&body, map[string]any{"Loading": catalog.T("common.loading", nil), "Path": r.URL.Path, "CSRF": s.issuePreferenceCSRF(w, r), "Items": items, "Sort": sortKey, "Status": status, "Labels": securityDisclosureLabels(catalog)})
	if err != nil {
		http.Error(w, catalog.T("admin.security_disclosure.thanks_render_failed", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.security_disclosure.thanks_title", nil), catalog.T("admin.security_disclosure.thanks_description", nil), body.String())
}

func securityDisclosureLabels(catalog interface {
	T(string, map[string]string) string
}) map[string]string {
	keys := []string{"policy_section_title", "policy_content", "view_policy", "save_policy", "reset_policy", "thanks_entries_title", "thanks_intro", "sort", "disclosure_date", "severity", "apply_sort", "disclosed", "credit", "handle", "visible", "save", "thanks_empty"}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("admin.security_disclosure."+key, nil)
	}
	return labels
}
