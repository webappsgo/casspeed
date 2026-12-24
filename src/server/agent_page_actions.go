package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/go-chi/chi/v5"
)

var agentEnrollmentForm = template.Must(template.New("agent-enrollment-form").Parse(`<section class="section-card stack"><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="agent-name">{{index .Labels "machine_name"}}</label><input class="input" id="agent-name" name="name" maxlength="128"><label for="agent-tags">{{index .Labels "tags"}}</label><input class="input" id="agent-tags" name="tags" maxlength="2048"><label for="agent-window">{{index .Labels "registration_window"}}</label><select class="input" id="agent-window" name="registration_window"><option value="24 hours" selected>{{index .Labels "window_24_hours"}}</option><option value="1 hour">{{index .Labels "window_1_hour"}}</option><option value="7 days">{{index .Labels "window_7_days"}}</option><option value="no limit">{{index .Labels "window_no_limit"}}</option></select><button class="btn btn-primary" type="submit" data-loading-text="{{index .Labels "loading"}}">{{index .Labels "create_credential"}}</button></form></section>`))

var agentEnrollmentResult = template.Must(template.New("agent-enrollment-result").Parse(`<section class="section-card stack"><h2>{{index .Labels "credential_created"}}</h2><p>{{index .Labels "credential_shown_once"}}</p><pre class="long-string"><code>{{.Command}}</code></pre><p>{{index .Labels "registration_expires"}} {{.Expires}}</p><a class="btn btn-secondary" href="{{.ListPath}}">{{index .Labels "done"}}</a></section>`))

var agentRemovalForm = template.Must(template.New("agent-removal-form").Parse(`<section class="section-card stack"><h2>{{index .Labels "remove_machine"}}</h2><p>{{index .Labels "removal_description"}}</p><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="agent-id">{{index .Labels "machine_id"}}</label><input class="input long-string" id="agent-id" name="agent_id" value="{{.ID}}" required><label for="agent-confirm">{{index .Labels "type_remove"}}</label><input class="input" id="agent-confirm" name="confirm" required pattern="REMOVE"><button class="btn btn-danger" type="submit" data-loading-text="{{index .Labels "loading"}}">{{index .Labels "remove_machine"}}</button></form><a href="{{.ListPath}}">{{index .Labels "cancel"}}</a></section>`))

var agentUpdateForm = template.Must(template.New("agent-update-form").Parse(`<section class="section-card stack"><h2>{{index .Labels "edit_machine"}}</h2><form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="agent_id" value="{{.ID}}"><label for="agent-name">{{index .Labels "machine_name"}}</label><input class="input" id="agent-name" name="name" maxlength="128" value="{{.Name}}" required><label for="agent-tags">{{index .Labels "tags"}}</label><input class="input" id="agent-tags" name="tags" maxlength="2048" value="{{.Tags}}"><button class="btn btn-primary" type="submit" data-loading-text="{{index .Labels "loading"}}">{{index .Labels "save_changes"}}</button></form></section>`))

var agentTokenResult = template.Must(template.New("agent-token-result").Parse(`<section class="section-card stack"><h2>{{index .Labels "credential_rotated"}}</h2><p>{{index .Labels "credential_rotated_description"}}</p><pre class="long-string"><code>{{.Token}}</code></pre><a class="btn btn-secondary" href="{{.Back}}">{{index .Labels "done"}}</a></section>`))

func (s *Server) handleAdminAgentEnrollmentPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handleAgentEnrollmentPage(w, r)
		return
	}
	if _, ok := adminIDFromRequest(r); !ok {
		http.Error(w, agentPageCatalog(r).T("agent_pages.admin_auth_required", nil), http.StatusUnauthorized)
		return
	}
	path := "/server/" + configuredAdminPath(s.Config) + "/agents/add"
	csrf := s.issuePreferenceCSRF(w, r)
	catalog := agentPageCatalog(r)
	content := executeTemplate(agentEnrollmentForm, map[string]any{"Action": prefixPagePath(requestPathPrefix(r), path), "CSRF": csrf, "Labels": agentActionLabels(catalog)})
	s.AdminHandler.RenderContentPage(w, r, catalog.T("agent_pages.add_machine", nil), catalog.T("agent_pages.create_scoped_credential", nil), content)
}

func (s *Server) handleAgentEnrollmentPage(w http.ResponseWriter, r *http.Request) {
	catalog := agentPageCatalog(r)
	if r.Method != http.MethodPost || !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("agent_pages.invalid_request", nil), http.StatusForbidden)
		return
	}
	identity, ok := s.pageAgentIdentity(r)
	if !ok {
		http.Error(w, catalog.T("agent_pages.auth_required", nil), http.StatusUnauthorized)
		return
	}
	tags := []string{}
	for _, value := range strings.Split(r.Form.Get("tags"), ",") {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			tags = append(tags, trimmed)
		}
	}
	payload, err := json.Marshal(map[string]any{"name": r.Form.Get("name"), "tags": tags, "registration_window": r.Form.Get("registration_window")})
	if err != nil {
		http.Error(w, catalog.T("agent_pages.unable_create_machine", nil), http.StatusInternalServerError)
		return
	}
	apiRequest := r.Clone(r.Context())
	apiRequest.Method = http.MethodPost
	apiRequest.Header = r.Header.Clone()
	apiRequest.Header.Set("Content-Type", "application/json")
	apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
	apiRequest = apiRequest.WithContext(withAgentAPIIdentity(apiRequest.Context(), identity))
	recorder := httptest.NewRecorder()
	s.handleAgentCollectionAPI(recorder, apiRequest)
	if recorder.Code != http.StatusCreated {
		http.Error(w, catalog.T("agent_pages.unable_create_credential", nil), recorder.Code)
		return
	}
	var response struct {
		Data struct {
			Token                 string  `json:"token"`
			RegistrationExpiresAt *string `json:"registration_expires_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response.Data.Token == "" {
		http.Error(w, catalog.T("agent_pages.unable_read_credential", nil), http.StatusInternalServerError)
		return
	}
	baseURL := strings.TrimRight(BuildURL(r, "/"), "/")
	command := fmt.Sprintf("printf '%%s\\n' '%s' | casspeed-agent --server '%s' --token-file -", response.Data.Token, strings.ReplaceAll(baseURL, "'", "'\\''"))
	expires := catalog.T("agent_pages.no_expiration", nil)
	if response.Data.RegistrationExpiresAt != nil {
		expires = *response.Data.RegistrationExpiresAt
	}
	listPath := "/users/agents"
	if identity.Admin {
		listPath = "/server/" + configuredAdminPath(s.Config) + "/agents"
	}
	content := executeTemplate(agentEnrollmentResult, map[string]any{"Command": command, "Expires": expires, "ListPath": prefixPagePath(requestPathPrefix(r), listPath), "Labels": agentActionLabels(catalog)})
	if identity.Admin {
		s.AdminHandler.RenderContentPage(w, r, catalog.T("agent_pages.credential_title", nil), catalog.T("agent_pages.copy_command", nil), content)
		return
	}
	page := publicPageTemplateData{Title: catalog.T("agent_pages.credential_title", nil), Lead: catalog.T("agent_pages.copy_command", nil), NoIndex: true, Sections: []renderedPageSection{{ID: "agent-enrollment-result", Title: catalog.T("agent_pages.credential_title", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) handleAgentRemovePage(w http.ResponseWriter, r *http.Request) {
	catalog := agentPageCatalog(r)
	identity, ok := s.pageAgentIdentity(r)
	if !ok {
		http.Error(w, catalog.T("agent_pages.auth_required", nil), http.StatusUnauthorized)
		return
	}
	listPath := "/users/agents"
	actionPath := "/users/agents/remove"
	if identity.Admin {
		listPath = "/server/" + configuredAdminPath(s.Config) + "/agents"
		actionPath = "/server/" + configuredAdminPath(s.Config) + "/agents/remove"
	}
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) || r.Form.Get("confirm") != "REMOVE" {
			http.Error(w, catalog.T("agent_pages.invalid_request", nil), http.StatusForbidden)
			return
		}
		request := httptest.NewRequest(http.MethodDelete, "/", nil)
		request = request.WithContext(withAgentAPIIdentity(request.Context(), identity))
		ctx := chi.NewRouteContext()
		ctx.URLParams.Add("agentID", r.Form.Get("agent_id"))
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
		recorder := httptest.NewRecorder()
		s.handleAgentItemAPI(recorder, request)
		if recorder.Code != http.StatusNoContent {
			http.Error(w, catalog.T("agent_pages.unable_remove_machine", nil), recorder.Code)
			return
		}
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), listPath), http.StatusSeeOther)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content := executeTemplate(agentRemovalForm, map[string]any{"Action": prefixPagePath(requestPathPrefix(r), actionPath), "CSRF": csrf, "ID": r.URL.Query().Get("agent_id"), "ListPath": prefixPagePath(requestPathPrefix(r), listPath), "Labels": agentActionLabels(catalog)})
	if identity.Admin {
		s.AdminHandler.RenderContentPage(w, r, catalog.T("agent_pages.remove_machine", nil), catalog.T("agent_pages.confirm_removal", nil), content)
		return
	}
	page := publicPageTemplateData{Title: catalog.T("agent_pages.remove_machine", nil), Lead: catalog.T("agent_pages.confirm_removal", nil), NoIndex: true, Sections: []renderedPageSection{{ID: "agent-remove", Title: catalog.T("agent_pages.remove_machine", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func (s *Server) handleAgentMutationPage(w http.ResponseWriter, r *http.Request) {
	catalog := agentPageCatalog(r)
	if r.Method != http.MethodPost || !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
		http.Error(w, catalog.T("agent_pages.invalid_request", nil), http.StatusForbidden)
		return
	}
	identity, ok := s.pageAgentIdentity(r)
	if !ok {
		http.Error(w, catalog.T("agent_pages.auth_required", nil), http.StatusUnauthorized)
		return
	}
	id := strings.TrimSpace(r.Form.Get("agent_id"))
	if id == "" {
		http.Error(w, catalog.T("agent_pages.machine_id_required", nil), http.StatusBadRequest)
		return
	}
	rotateToken := strings.HasSuffix(r.URL.Path, "/agents/token")
	if rotateToken && r.Form.Get("confirm") != "ROTATE" {
		http.Error(w, catalog.T("agent_pages.rotation_unconfirmed", nil), http.StatusForbidden)
		return
	}
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("agentID", id)
	apiPath := "/api/" + s.Config.Server.APIVersion
	if identity.Admin {
		apiPath += "/server/" + configuredAdminPath(s.Config) + "/agents/" + url.PathEscape(id)
	} else {
		apiPath += "/users/agents/" + url.PathEscape(id)
	}
	request := httptest.NewRequest(http.MethodPost, apiPath, nil).WithContext(withAgentAPIIdentity(context.WithValue(r.Context(), chi.RouteCtxKey, ctx), identity))
	recorder := httptest.NewRecorder()
	if rotateToken {
		s.handleAgentTokenAPI(recorder, request)
		if recorder.Code != http.StatusOK {
			http.Error(w, catalog.T("agent_pages.unable_rotate_credential", nil), recorder.Code)
			return
		}
		var response struct {
			Data struct {
				Token string `json:"token"`
			} `json:"data"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || response.Data.Token == "" {
			http.Error(w, catalog.T("agent_pages.unable_read_credential", nil), http.StatusInternalServerError)
			return
		}
		back := "/users/agents/" + url.PathEscape(id)
		if identity.Admin {
			back = "/server/" + configuredAdminPath(s.Config) + "/agents/" + url.PathEscape(id)
		}
		content := executeTemplate(agentTokenResult, map[string]any{"Token": response.Data.Token, "Back": prefixPagePath(requestPathPrefix(r), back), "Labels": agentActionLabels(catalog)})
		s.renderAgentActionContent(w, r, identity, catalog.T("agent_pages.credential_title", nil), content)
		return
	}
	name := strings.TrimSpace(r.Form.Get("name"))
	tags := []string{}
	for _, tag := range strings.Split(r.Form.Get("tags"), ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	body, _ := json.Marshal(map[string]any{"name": name, "tags": tags})
	request.Method = http.MethodPatch
	request.Header.Set("Content-Type", "application/json")
	request.Body = io.NopCloser(bytes.NewReader(body))
	s.handleAgentItemAPI(recorder, request)
	if recorder.Code != http.StatusOK {
		http.Error(w, catalog.T("agent_pages.unable_update_machine", nil), recorder.Code)
		return
	}
	back := "/users/agents/" + url.PathEscape(id)
	if identity.Admin {
		back = "/server/" + configuredAdminPath(s.Config) + "/agents/" + url.PathEscape(id)
	}
	http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), back), http.StatusSeeOther)
}

func (s *Server) renderAgentActionContent(w http.ResponseWriter, r *http.Request, identity apiTokenIdentity, title, content string) {
	if identity.Admin {
		s.AdminHandler.RenderContentPage(w, r, title, agentPageCatalog(r).T("agent_pages.managed_credential", nil), content)
		return
	}
	page := publicPageTemplateData{Title: title, Lead: agentPageCatalog(r).T("agent_pages.managed_credential", nil), NoIndex: true, Sections: []renderedPageSection{{ID: "agent-action", Title: title, Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &page)
}

func agentActionLabels(catalog *i18n.Catalog) map[string]string {
	keys := strings.Fields("machine_name tags registration_window window_24_hours window_1_hour window_7_days window_no_limit create_credential credential_created credential_shown_once registration_expires done remove_machine removal_description machine_id type_remove cancel edit_machine save_changes credential_rotated credential_rotated_description")
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("agent_pages."+key, nil)
	}
	labels["loading"] = catalog.T("common.loading", nil)
	return labels
}

func (s *Server) pageAgentIdentity(r *http.Request) (apiTokenIdentity, bool) {
	if adminID, ok := adminIDFromRequest(r); ok {
		return apiTokenIdentity{ID: fmt.Sprintf("admin-%d", adminID), Owner: fmt.Sprintf("admin:%d", adminID), Admin: true, Scope: "global"}, true
	}
	page := pageIdentityFromRequest(r)
	if page == nil || page.User == nil {
		return apiTokenIdentity{}, false
	}
	userID := model.UserIDString(page.User.ID)
	return apiTokenIdentity{ID: "session-user-" + userID, UserID: userID, Owner: "user:" + userID, Scope: "global"}, true
}

func withAgentAPIIdentity(ctx context.Context, identity apiTokenIdentity) context.Context {
	return context.WithValue(ctx, apiTokenContextKey{}, identity)
}
