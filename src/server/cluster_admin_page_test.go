package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

func TestClusterNodeAddPageUsesExplicitActionsAndSeparatesDestructiveAction(t *testing.T) {
	labels := map[string]string{}
	for _, key := range []string{
		"title", "actions_heading", "lead", "global_key_warning_before", "global_key_warning_after", "token_once",
		"generate_heading", "hostname", "label_optional", "generate_token", "api_key_heading",
		"api_key_set_label", "api_key_set", "api_key_remove_heading", "api_key_remove_warning",
		"api_key_remove", "join_heading", "primary_url", "join_token", "join",
	} {
		labels[key] = "label " + key
	}
	var body strings.Builder
	data := map[string]any{
		"Path": "/server/administration/cluster/nodes/add", "CSRF": "csrf", "Loading": "Loading",
		"Token": "", "Message": "", "Error": false, "KeyEnabled": true, "Labels": labels,
	}
	if err := clusterNodeAddTemplate.Execute(&body, data); err != nil {
		t.Fatalf("render cluster node add page: %v", err)
	}
	rendered := body.String()
	for _, action := range []string{
		`method="post" action="/server/administration/cluster/nodes/add"`,
		`method="post" action="/server/administration/cluster/nodes/add/api-key"`,
		`method="post" action="/server/administration/cluster/nodes/add/join"`,
	} {
		if !strings.Contains(rendered, action) {
			t.Errorf("cluster form is missing explicit action %q", action)
		}
	}
	if strings.Count(rendered, `action="/server/administration/cluster/nodes/add/api-key"`) != 2 {
		t.Fatalf("set and remove API key actions do not use separate forms: %s", rendered)
	}
	if !strings.Contains(rendered, `<h2 id="cluster-add-title">label actions_heading</h2>`) || strings.Contains(rendered, `<h2 id="cluster-add-title">label title</h2>`) {
		t.Fatalf("cluster actions heading repeats the page title or is missing: %s", rendered)
	}
	if !strings.Contains(rendered, `class="btn btn-danger"`) {
		t.Fatalf("API key removal is not styled as a destructive action: %s", rendered)
	}
}

func TestClusterNodeAddErrorKeepsStatusAndRendersAlert(t *testing.T) {
	state := &clusterPageStateStub{}
	server := &Server{AdminHandler: admin.NewHandler(nil), Store: state}
	form := url.Values{"action": {"set"}, "key": {"too-short"}, "csrf_token": {"session-token"}}
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/administration/cluster/nodes/add/api-key", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-token"})
	response := httptest.NewRecorder()

	server.handleAdminClusterAPIKeyPage(response, request)

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnprocessableEntity)
	}
	if response.Header().Get("Location") != "" {
		t.Fatalf("refusal redirected to %q", response.Header().Get("Location"))
	}
	if !strings.Contains(response.Body.String(), `role="alert"`) {
		t.Fatalf("refusal page has no alert: %s", response.Body.String())
	}
}

func TestClusterNodeJoinRefusalRendersUpstreamStatusWithoutRedirect(t *testing.T) {
	server, remote, token, _, cleanup := newClusterBootstrapReceiverFixture(t)
	defer cleanup()
	server.AdminHandler = admin.NewHandler(nil)
	server.Store = remote
	server.clusterBootstrapURLVerifier = func(context.Context, string) error { return nil }
	server.clusterBootstrapHTTPClient = func() *http.Client {
		return &http.Client{Transport: clusterBootstrapRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusConflict, Status: "409 Conflict", Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"ok":false}`))}, nil
		})}
	}
	form := url.Values{"primary_url": {"https://source.example.com"}, "join_token": {token}, "csrf_token": {"session-token"}}
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/administration/cluster/nodes/add/join", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: "admin_session", Value: "session-token"})
	response := httptest.NewRecorder()

	server.handleAdminClusterNodeAddJoin(response, request)

	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusConflict)
	}
	if response.Header().Get("Location") != "" {
		t.Fatalf("refusal redirected to %q", response.Header().Get("Location"))
	}
	if !strings.Contains(response.Body.String(), `role="alert"`) {
		t.Fatalf("refusal page has no alert: %s", response.Body.String())
	}
}

func TestClusterNodeAddFormsPreserveConfiguredPathPrefix(t *testing.T) {
	server := minimalServer()
	server.Config = config.Default()
	server.Config.Server.BaseURL = "/myproject"
	server.AdminHandler = admin.NewHandler(nil)
	request := httptest.NewRequest(http.MethodGet, "/myproject/server/administration/cluster/nodes/add", nil)
	response := httptest.NewRecorder()
	server.baseURLMiddleware(http.HandlerFunc(server.handleAdminClusterNodeAddPage)).ServeHTTP(response, request)

	for _, action := range []string{
		`action="/myproject/server/administration/cluster/nodes/add"`,
		`action="/myproject/server/administration/cluster/nodes/add/join"`,
	} {
		if !strings.Contains(response.Body.String(), action) {
			t.Errorf("cluster form lost configured path prefix in %q", action)
		}
	}
}

func TestClusterNodeTokenErrorKeyFollowsAPIStatus(t *testing.T) {
	cases := []struct {
		status int
		want   string
	}{
		{http.StatusBadRequest, "admin.cluster.request_invalid"},
		{http.StatusUnprocessableEntity, "admin.cluster.request_invalid"},
		{http.StatusConflict, "admin.cluster.cluster_unavailable"},
		{http.StatusServiceUnavailable, "admin.cluster.cluster_unavailable"},
		{http.StatusInternalServerError, "admin.cluster.token_failed"},
	}
	for _, test := range cases {
		if got := clusterNodeTokenErrorKey(test.status); got != test.want {
			t.Errorf("status %d maps to %q, want %q", test.status, got, test.want)
		}
	}
}

type clusterPageStateStub struct {
	store.Store
}

func (*clusterPageStateStub) GetClusterState(context.Context, string) (string, error) {
	return "", nil
}

func (*clusterPageStateStub) SetClusterState(context.Context, string, string, *string) error {
	return nil
}

func (*clusterPageStateStub) CompareAndSwapClusterState(context.Context, string, string, string, *string) (bool, error) {
	return true, nil
}

func (*clusterPageStateStub) EnsureClusterID(context.Context) (string, error) {
	return "cluster-test", nil
}
