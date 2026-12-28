package server

import (
	"bytes"
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/casapps/casspeed/src/server/store"
)

const clusterJoinDeliveryCookie = "casspeed_cluster_join_delivery"
const clusterJoinStatusCookie = "casspeed_cluster_join_status"

var clusterNodeAddTemplate = template.Must(template.New("cluster-node-add").Parse(`<section class="section-card" aria-labelledby="cluster-add-title"><h2 id="cluster-add-title">{{index .Labels "actions_heading"}}</h2><p>{{index .Labels "lead"}}</p>{{if .KeyEnabled}}<p class="alert alert-warning" role="alert">{{index .Labels "global_key_warning_before"}} <code translate="no">CLUSTER_API_KEY</code> {{index .Labels "global_key_warning_after"}}</p>{{end}}{{if .Token}}<p role="status">{{index .Labels "token_once"}}</p><div class="api-token-scrollbox" tabindex="0"><code class="long-string">{{.Token}}</code></div>{{end}}{{if .Message}}<p role="{{if .Error}}alert{{else}}status{{end}}">{{.Message}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>{{index .Labels "generate_heading"}}</h3><label for="cluster-hostname">{{index .Labels "hostname"}}</label><input class="input" id="cluster-hostname" name="hostname" maxlength="253" required><label for="cluster-label">{{index .Labels "label_optional"}}</label><input class="input" id="cluster-label" name="label" maxlength="80"><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{index .Labels "generate_token"}}</button></form><form class="stack" method="post" action="{{.Path}}/api-key"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="set"><h3>{{index .Labels "api_key_heading"}}</h3><label for="cluster-api-key">{{index .Labels "api_key_set_label"}}</label><input class="input" id="cluster-api-key" name="key" type="password" autocomplete="new-password" minlength="64" maxlength="512" required><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{index .Labels "api_key_set"}}</button></form>{{if .KeyEnabled}}<form class="stack" method="post" action="{{.Path}}/api-key"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="remove"><h3>{{index .Labels "api_key_remove_heading"}}</h3><p>{{index .Labels "api_key_remove_warning"}}</p><button class="btn btn-danger" type="submit" data-loading-text="{{.Loading}}">{{index .Labels "api_key_remove"}}</button></form>{{end}}<form class="stack" method="post" action="{{.Path}}/join"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>{{index .Labels "join_heading"}}</h3><label for="cluster-primary-url">{{index .Labels "primary_url"}}</label><input class="input" id="cluster-primary-url" name="primary_url" type="url" autocomplete="url" required><label for="cluster-join-token">{{index .Labels "join_token"}}</label><input class="input" id="cluster-join-token" name="join_token" type="password" autocomplete="off" required><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{index .Labels "join"}}</button></form></section>`))

func (s *Server) handleAdminClusterNodeAddPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	pagePath := prefixPagePath(requestPathPrefix(r), requestRoutePath(r))
	token := ""
	if cookie, err := r.Cookie(clusterJoinDeliveryCookie); err == nil {
		token = cookie.Value
		http.SetCookie(w, &http.Cookie{Name: clusterJoinDeliveryCookie, Value: "", Path: pagePath, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	message := ""
	catalog := serverAdminCatalog(r)
	if cookie, err := r.Cookie(clusterJoinStatusCookie); err == nil {
		if key := clusterJoinMessageKey(cookie.Value); key != "" {
			message = catalog.T(key, nil)
		}
		http.SetCookie(w, &http.Cookie{Name: clusterJoinStatusCookie, Value: "", Path: pagePath, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	s.renderAdminClusterNodeAddPage(w, r, strings.TrimSuffix(pagePath, "/"), http.StatusOK, token, message, false)
}

func (s *Server) renderAdminClusterNodeAddPage(w http.ResponseWriter, r *http.Request, path string, status int, token, message string, isError bool) {
	catalog := serverAdminCatalog(r)
	csrf := ""
	if session, err := r.Cookie("admin_session"); err == nil {
		csrf = session.Value
	}
	labels := map[string]string{
		"title": catalog.T("admin.cluster.title", nil), "actions_heading": catalog.T("admin.cluster.actions_heading", nil), "lead": catalog.T("admin.cluster.lead", nil),
		"global_key_warning_before": catalog.T("admin.cluster.global_key_warning_before", nil),
		"global_key_warning_after": catalog.T("admin.cluster.global_key_warning_after", nil),
		"token_once": catalog.T("admin.cluster.token_once", nil), "generate_heading": catalog.T("admin.cluster.generate_heading", nil),
		"hostname": catalog.T("admin.cluster.hostname", nil), "label_optional": catalog.T("admin.cluster.label_optional", nil),
		"generate_token": catalog.T("admin.cluster.generate_token", nil), "api_key_heading": catalog.T("admin.cluster.api_key_heading", nil),
		"api_key_set_label": catalog.T("admin.cluster.api_key_set_label", nil), "api_key_set": catalog.T("admin.cluster.api_key_set", nil),
		"api_key_remove_heading": catalog.T("admin.cluster.api_key_remove_heading", nil), "api_key_remove_warning": catalog.T("admin.cluster.api_key_remove_warning", nil),
		"api_key_remove": catalog.T("admin.cluster.api_key_remove", nil), "join_heading": catalog.T("admin.cluster.join_heading", nil),
		"primary_url": catalog.T("admin.cluster.primary_url", nil), "join_token": catalog.T("admin.cluster.join_token", nil),
		"join": catalog.T("admin.cluster.join", nil),
	}
	content := executeTemplate(clusterNodeAddTemplate, map[string]any{"Path": path, "CSRF": csrf, "Token": token, "Message": message, "Error": isError, "KeyEnabled": s.clusterAPIKeyConfigured(r.Context()), "Loading": catalog.T("common.loading", nil), "Labels": labels})
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	s.AdminHandler.RenderContentPage(w, r, labels["title"], labels["lead"], content)
}

func (s *Server) clusterAPIKeyConfigured(ctx context.Context) bool {
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return false
	}
	hash, err := state.GetClusterState(ctx, "cluster.api_key_hash")
	return err == nil && hash != ""
}

func (s *Server) handleAdminClusterAPIKeyPage(w http.ResponseWriter, r *http.Request) {
	pagePath := prefixPagePath(requestPathPrefix(r), strings.TrimSuffix(requestRoutePath(r), "/api-key"))
	if err := r.ParseForm(); err != nil {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusBadRequest, "admin.cluster.request_invalid")
		return
	}
	if !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusForbidden, "admin.cluster.request_invalid")
		return
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusServiceUnavailable, "admin.cluster.cluster_unavailable")
		return
	}
	var err error
	if r.FormValue("action") == "remove" {
		err = state.SetClusterState(r.Context(), "cluster.api_key_hash", "", nil)
		if err == nil {
			err = state.SetClusterState(r.Context(), "cluster.api_key_initialized", "1", nil)
		}
		if err == nil && s.Logger != nil {
			s.Logger.AuditLog("cluster.api_key_removed", map[string]interface{}{"actor": "operator"})
		}
	} else {
		key := r.FormValue("key")
		if !validClusterAPIKeyFormat(key) {
			s.renderClusterNodeAddError(w, r, pagePath, http.StatusUnprocessableEntity, "admin.cluster.api_key_invalid")
			return
		}
		err = state.SetClusterState(r.Context(), "cluster.api_key_hash", clusterAPIKeyHash(key), nil)
		if err == nil {
			err = state.SetClusterState(r.Context(), "cluster.api_key_initialized", "1", nil)
		}
		if err == nil && s.Logger != nil {
			s.Logger.AuditLog("cluster.api_key_set", map[string]interface{}{"actor": "operator"})
		}
	}
	if err != nil {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusInternalServerError, "admin.cluster.api_key_failed")
		return
	}
	s.setClusterJoinStatusAt(w, r, "updated", pagePath)
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (s *Server) handleAdminClusterNodeAddCreate(w http.ResponseWriter, r *http.Request) {
	pagePath := prefixPagePath(requestPathPrefix(r), strings.TrimSuffix(requestRoutePath(r), "/"))
	if err := r.ParseForm(); err != nil {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusBadRequest, "admin.cluster.request_invalid")
		return
	}
	if !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusForbidden, "admin.cluster.request_invalid")
		return
	}
	nodes, ok := s.Store.(store.ClusterNodeStore)
	if !ok {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusServiceUnavailable, "admin.cluster.cluster_unavailable")
		return
	}
	input, err := json.Marshal(map[string]string{"hostname": r.FormValue("hostname"), "label": r.FormValue("label")})
	if err != nil {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusInternalServerError, "admin.cluster.token_failed")
		return
	}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(input))
	request.Header = request.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	s.handleClusterNodeToken(recorder, request, nodes)
	if recorder.Code != http.StatusCreated {
		messageKey := clusterNodeTokenErrorKey(recorder.Code)
		s.renderClusterNodeAddError(w, r, pagePath, recorder.Code, messageKey)
		return
	}
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil || result.Token == "" {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusInternalServerError, "admin.cluster.token_failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: clusterJoinDeliveryCookie, Value: result.Token, Path: pagePath, MaxAge: 120, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func clusterNodeTokenErrorKey(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "admin.cluster.request_invalid"
	case http.StatusConflict, http.StatusServiceUnavailable:
		return "admin.cluster.cluster_unavailable"
	default:
		return "admin.cluster.token_failed"
	}
}

func (s *Server) renderClusterNodeAddError(w http.ResponseWriter, r *http.Request, pagePath string, status int, messageKey string) {
	catalog := serverAdminCatalog(r)
	s.renderAdminClusterNodeAddPage(w, r, pagePath, status, "", catalog.T(messageKey, nil), true)
}

func (s *Server) handleAdminClusterNodeAddJoin(w http.ResponseWriter, r *http.Request) {
	pagePath := prefixPagePath(requestPathPrefix(r), strings.TrimSuffix(requestRoutePath(r), "/join"))
	if err := r.ParseForm(); err != nil {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusBadRequest, "admin.cluster.request_invalid")
		return
	}
	if !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.renderClusterNodeAddError(w, r, pagePath, http.StatusForbidden, "admin.cluster.request_invalid")
		return
	}
	primaryURL := strings.TrimSpace(r.FormValue("primary_url"))
	token := strings.TrimSpace(r.FormValue("join_token"))
	err := s.joinClusterFromSource(r.Context(), primaryURL, token)
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("cluster join failed")
		}
		status, messageKey := clusterJoinPageFailureDetails(err)
		s.renderClusterNodeAddError(w, r, pagePath, status, messageKey)
		return
	}
	s.setClusterJoinStatus(w, r, "join_complete")
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
	s.RequestUpdateRestart()
}

func validAdminFormCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("admin_session")
	return err == nil && validSessionCSRF(cookie.Value, r.FormValue("csrf_token"))
}

func (s *Server) setClusterJoinStatus(w http.ResponseWriter, r *http.Request, status string) {
	path := prefixPagePath(requestPathPrefix(r), strings.TrimSuffix(strings.TrimSuffix(requestRoutePath(r), "/join"), "/"))
	s.setClusterJoinStatusAt(w, r, status, path)
}

func (s *Server) setClusterJoinStatusAt(w http.ResponseWriter, r *http.Request, status, path string) {
	http.SetCookie(w, &http.Cookie{Name: clusterJoinStatusCookie, Value: status, Path: path, MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
}

func clusterJoinMessageKey(status string) string {
	switch status {
	case "request_invalid":
		return "admin.cluster.request_invalid"
	case "cluster_unavailable", "token_failed":
		return "admin.cluster.token_failed"
	case "join_complete":
		return "admin.cluster.join_complete"
	case "join_failed":
		return "admin.cluster.join_failed"
	case "api_key_invalid":
		return "admin.cluster.api_key_invalid"
	case "updated":
		return "common.updated"
	default:
		return ""
	}
}
