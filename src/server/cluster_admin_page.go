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

var clusterNodeAddTemplate = template.Must(template.New("cluster-node-add").Parse(`<section class="section-card"><h2>Add a node</h2><p>Generate a single-use token for a node with the same hostname, or join this node to an existing cluster.</p>{{if .KeyEnabled}}<p role="alert">CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.</p>{{end}}{{if .Token}}<p role="status">This join token is shown once. Copy it to the joining node now.</p><div class="api-token-scrollbox" tabindex="0"><code>{{.Token}}</code></div>{{end}}{{if .Message}}<p role="status">{{.Message}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Generate a join token</h3><label for="cluster-hostname">Joining node hostname</label><input class="input" id="cluster-hostname" name="hostname" maxlength="253" required><label for="cluster-label">Label (optional)</label><input class="input" id="cluster-label" name="label" maxlength="80"><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">Generate token</button></form><form class="stack" method="post" action="{{.Path}}/api-key"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Global automation key</h3><label for="cluster-api-key">Set or replace key</label><input class="input" id="cluster-api-key" name="key" type="password" autocomplete="new-password" minlength="64" maxlength="512"><button class="btn btn-primary" name="action" value="set" type="submit" data-loading-text="{{.Loading}}">Set key</button>{{if .KeyEnabled}}<button class="btn" name="action" value="remove" type="submit" data-loading-text="{{.Loading}}">Remove key</button>{{end}}</form><form class="stack" method="post" action="{{.Path}}/join"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><h3>Join an existing cluster</h3><label for="cluster-primary-url">Existing node HTTPS URL</label><input class="input" id="cluster-primary-url" name="primary_url" type="url" autocomplete="url" required><label for="cluster-join-token">One-use join token</label><input class="input" id="cluster-join-token" name="join_token" type="password" autocomplete="off" required><button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">Join cluster</button></form></section>`))

func (s *Server) handleAdminClusterNodeAddPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		writeLocalizedHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	token := ""
	if cookie, err := r.Cookie(clusterJoinDeliveryCookie); err == nil {
		token = cookie.Value
		http.SetCookie(w, &http.Cookie{Name: clusterJoinDeliveryCookie, Value: "", Path: r.URL.Path, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	message := ""
	if cookie, err := r.Cookie(clusterJoinStatusCookie); err == nil {
		message = clusterJoinMessage(cookie.Value)
		http.SetCookie(w, &http.Cookie{Name: clusterJoinStatusCookie, Value: "", Path: r.URL.Path, MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	}
	csrf := ""
	if session, err := r.Cookie("admin_session"); err == nil {
		csrf = session.Value
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	content := executeTemplate(clusterNodeAddTemplate, map[string]any{"Path": path, "CSRF": csrf, "Token": token, "Message": message, "KeyEnabled": s.clusterAPIKeyConfigured(r.Context()), "Loading": serverAdminCatalog(r).T("common.loading", nil)})
	s.AdminHandler.RenderContentPage(w, r, "Add Node", "Generate a join token or join an existing cluster", content)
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
	pagePath := strings.TrimSuffix(r.URL.Path, "/api-key")
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.setClusterJoinStatusAt(w, r, "request_invalid", pagePath)
		http.Redirect(w, r, pagePath, http.StatusSeeOther)
		return
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		s.setClusterJoinStatusAt(w, r, "cluster_unavailable", pagePath)
		http.Redirect(w, r, pagePath, http.StatusSeeOther)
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
			s.setClusterJoinStatusAt(w, r, "api_key_invalid", pagePath)
			http.Redirect(w, r, pagePath, http.StatusSeeOther)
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
		s.setClusterJoinStatusAt(w, r, "cluster_unavailable", pagePath)
	}
	http.Redirect(w, r, pagePath, http.StatusSeeOther)
}

func (s *Server) handleAdminClusterNodeAddCreate(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.setClusterJoinStatus(w, r, "request_invalid")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
		return
	}
	nodes, ok := s.Store.(store.ClusterNodeStore)
	if !ok {
		s.setClusterJoinStatus(w, r, "cluster_unavailable")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
		return
	}
	input, err := json.Marshal(map[string]string{"hostname": r.FormValue("hostname"), "label": r.FormValue("label")})
	if err != nil {
		s.setClusterJoinStatus(w, r, "token_failed")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
		return
	}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(input))
	request.Header = request.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	s.handleClusterNodeToken(recorder, request, nodes)
	if recorder.Code != http.StatusCreated {
		s.setClusterJoinStatus(w, r, "token_failed")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
		return
	}
	var result struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &result); err != nil || result.Token == "" {
		s.setClusterJoinStatus(w, r, "token_failed")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: clusterJoinDeliveryCookie, Value: result.Token, Path: strings.TrimSuffix(r.URL.Path, "/"), MaxAge: 120, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusSeeOther)
}

func (s *Server) handleAdminClusterNodeAddJoin(w http.ResponseWriter, r *http.Request) {
	if r.ParseForm() != nil || !sameOriginPageRequest(r) || !validAdminFormCSRF(r) {
		s.setClusterJoinStatus(w, r, "request_invalid")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/join"), http.StatusSeeOther)
		return
	}
	primaryURL := strings.TrimSpace(r.FormValue("primary_url"))
	token := strings.TrimSpace(r.FormValue("join_token"))
	err := s.joinClusterFromSource(r.Context(), primaryURL, token)
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("cluster join failed")
		}
		s.setClusterJoinStatus(w, r, "join_failed")
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/join"), http.StatusSeeOther)
		return
	}
	s.setClusterJoinStatus(w, r, "join_complete")
	http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/join"), http.StatusSeeOther)
	s.RequestUpdateRestart()
}

func validAdminFormCSRF(r *http.Request) bool {
	cookie, err := r.Cookie("admin_session")
	return err == nil && validSessionCSRF(cookie.Value, r.FormValue("csrf_token"))
}

func (s *Server) setClusterJoinStatus(w http.ResponseWriter, r *http.Request, status string) {
	path := strings.TrimSuffix(strings.TrimSuffix(r.URL.Path, "/join"), "/")
	s.setClusterJoinStatusAt(w, r, status, path)
}

func (s *Server) setClusterJoinStatusAt(w http.ResponseWriter, r *http.Request, status, path string) {
	http.SetCookie(w, &http.Cookie{Name: clusterJoinStatusCookie, Value: status, Path: path, MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
}

func clusterJoinMessage(status string) string {
	switch status {
	case "request_invalid":
		return "The request failed origin or CSRF validation. Reload this page and try again."
	case "cluster_unavailable", "token_failed":
		return "The join token could not be generated. Verify cluster readiness and try again."
	case "join_complete":
		return "Cluster configuration was installed. The server is restarting."
	case "join_failed":
		return "The cluster join could not be completed. Verify the source URL, token, hostname, and Public URL, then create a new token before retrying."
	case "api_key_invalid":
		return "The key must contain 64 to 512 printable ASCII characters."
	default:
		return ""
	}
}
