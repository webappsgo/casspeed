package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testAgentAPI(server *httptest.Server, token string) agentAPI {
	base, err := url.Parse(server.URL + "/service")
	if err != nil {
		panic(err)
	}
	return agentAPI{base: base, version: "v1", adminPath: "admin", lang: "en", client: server.Client(), token: token}
}

func TestAgentAPIRouteBasesAndEndpointPaths(t *testing.T) {
	api := agentAPI{adminPath: "ops/team", token: "adm_secret"}
	if got, want := api.routeBase(), "/server/ops%2Fteam/agents"; got != want {
		t.Fatalf("admin route base = %q, want %q", got, want)
	}
	api.token = "usr_secret"
	if got, want := api.routeBase(), "/users/agents"; got != want {
		t.Fatalf("user route base = %q, want %q", got, want)
	}
	base, _ := url.Parse("https://speed.example/prefix/")
	if got, want := endpointAt(base, "/users/agents/heartbeat", "v2"), "https://speed.example/prefix/api/v2/users/agents/heartbeat"; got != want {
		t.Fatalf("endpoint = %q, want %q", got, want)
	}
	if got, want := endpointAt(base, "/users/agents/policy?after_seq=0", "v1"), "https://speed.example/prefix/api/v1/users/agents/policy?after_seq=0"; got != want {
		t.Fatalf("query endpoint = %q, want %q", got, want)
	}
	if got, want := endpointAt(base, "/speed-tests/test%2Fid/download", "v1"), "https://speed.example/prefix/api/v1/speed-tests/test%2Fid/download"; got != want {
		t.Fatalf("escaped path endpoint = %q, want %q", got, want)
	}
}

func TestAgentAPIClusterCandidatesAndActiveBase(t *testing.T) {
	base, _ := url.Parse("https://primary.example")
	active, _ := url.Parse("https://secondary.example")
	third, _ := url.Parse("https://third.example")
	connection := &agentConnection{active: active, nodes: []*url.URL{base, third, active, nil}}
	api := agentAPI{base: base, connection: connection}
	candidates := api.candidates()
	if len(candidates) != 3 || candidates[0].Host != "primary.example" || candidates[1].Host != "secondary.example" || candidates[2].Host != "third.example" {
		t.Fatalf("cluster candidates = %#v", candidates)
	}
	api.setActive(third)
	third.Host = "mutated.example"
	if got := api.currentBase().Host; got != "third.example" {
		t.Fatalf("active base = %q, want copied URL host", got)
	}
	if (agentAPI{base: base}).currentBase() != base {
		t.Fatal("API without cluster state should use its primary base")
	}
}

func TestAgentAPIReplaceNodesValidatesAndNormalizes(t *testing.T) {
	base, _ := url.Parse("https://primary.example")
	connection := &agentConnection{}
	api := agentAPI{base: base, connection: connection}
	api.replaceNodes([]string{
		" https://node.example/prefix/// ",
		"https://node.example/prefix",
		"ftp://invalid.example",
		"https://user:pass@private.example", // trufflehog:ignore -- synthetic invalid credential fixture
		"https://node.example/?token=secret",
		"https://node.example/#fragment",
		"not a URL",
	})
	if len(connection.nodes) != 1 || connection.nodes[0].String() != "https://node.example/prefix" {
		t.Fatalf("normalized nodes = %#v", connection.nodes)
	}
	api.replaceNodes(nil)
	if len(connection.nodes) != 0 {
		t.Fatalf("empty node set was retained: %#v", connection.nodes)
	}
	apiWithoutState := agentAPI{base: base}
	apiWithoutState.replaceNodes([]string{"https://node.example"})
}

func TestVerifyAgentServerRequiresCasSpeedAutodiscovery(t *testing.T) {
	for _, test := range []struct {
		name string
		body string
		want bool
	}{
		{name: "project match", body: `{"ok":true,"data":{"name":"casspeed"}}`, want: true},
		{name: "different project", body: `{"ok":true,"data":{"name":"other"}}`},
		{name: "unsuccessful", body: `{"ok":false,"data":{"name":"casspeed"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/service/api/autodiscover" {
					t.Errorf("autodiscover path = %q", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			api := testAgentAPI(server, "usr_secret")
			err := verifyAgentServer(context.Background(), api)
			if (err == nil) != test.want {
				t.Fatalf("verifyAgentServer() error = %v, want success %v", err, test.want)
			}
		})
	}
}

func TestAgentAPIRequestUsesAuthHeadersAndFallback(t *testing.T) {
	var primaryCalls, secondaryCalls int
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryCalls++
		if r.URL.Path != "/service/api/v1/users/agents/heartbeat" || r.Method != http.MethodPost {
			t.Errorf("primary request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer usr_secret" || r.Header.Get("Accept-Language") != "fr" || r.Header.Get("Accept") != "application/json" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request headers = %#v", r.Header)
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["uptime_seconds"] != float64(30) {
			t.Errorf("request body = %#v, err=%v", body, err)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer secondary.Close()
	api := testAgentAPI(primary, "usr_secret")
	secondaryURL, _ := url.Parse(secondary.URL)
	api.base.Path = "/service"
	api.lang = "fr"
	api.retry = 0
	api.connection = &agentConnection{nodes: []*url.URL{secondaryURL}}
	body := map[string]int64{"uptime_seconds": 30}
	var response map[string]bool
	if err := api.request(context.Background(), http.MethodPost, "/users/agents/heartbeat", body, &response); err != nil {
		t.Fatal(err)
	}
	if primaryCalls != 1 || secondaryCalls != 1 || !response["ok"] {
		t.Fatalf("request counts primary=%d secondary=%d response=%#v", primaryCalls, secondaryCalls, response)
	}
	if got := api.currentBase().Host; got != secondaryURL.Host {
		t.Fatalf("selected base = %q, want %q", got, secondaryURL.Host)
	}
}

func TestAgentAPIRequestDoesNotRetryClientErrorsAndSanitizesMessages(t *testing.T) {
	var secondaryCalls int
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte("{\"message\":\"invalid\\ninput\"}"))
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondaryCalls++
		w.WriteHeader(http.StatusOK)
	}))
	defer secondary.Close()
	api := testAgentAPI(primary, "adm_secret")
	secondaryURL, _ := url.Parse(secondary.URL)
	api.connection = &agentConnection{nodes: []*url.URL{secondaryURL}}
	err := api.request(context.Background(), http.MethodGet, "/server/admin/agents", nil, nil)
	var statusErr httpStatusError
	if !errors.As(err, &statusErr) || statusErr.code != http.StatusUnprocessableEntity || strings.Contains(statusErr.Error(), "\n") || !strings.Contains(statusErr.Error(), "invalidinput") {
		t.Fatalf("client error = %v", err)
	}
	if secondaryCalls != 0 {
		t.Fatalf("client error retried on secondary: %d calls", secondaryCalls)
	}
}

func TestAgentAPIPollsEmptyPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/service/api/v1/users/agents/policy" || r.URL.Query().Get("after_seq") != "0" {
			t.Errorf("policy request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer usr_secret" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":[]}`))
	}))
	defer server.Close()

	api := testAgentAPI(server, "usr_secret")
	if err := api.pollPolicy(context.Background()); err != nil {
		t.Fatalf("pollPolicy() error = %v", err)
	}
}

func TestAgentAPIPolicyRejectsUnexpectedInstructions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"data":[{}]}`))
	}))
	defer server.Close()

	api := testAgentAPI(server, "usr_secret")
	if err := api.pollPolicy(context.Background()); err == nil {
		t.Fatal("pollPolicy() accepted an instruction when IDEA.md defines no instruction types")
	}
}

func TestAgentAPIRequestRetriesServerErrorsAndBoundsRetries(t *testing.T) {
	var attempts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	api := testAgentAPI(server, "usr_secret")
	api.retry = 100
	api.retryDelay = 0
	err := api.request(context.Background(), http.MethodGet, "/users/agents", nil, nil)
	var statusErr httpStatusError
	if !errors.As(err, &statusErr) || statusErr.code != http.StatusInternalServerError {
		t.Fatalf("server error = %v", err)
	}
	if attempts != 21 {
		t.Fatalf("server attempts = %d, want capped at 21", attempts)
	}
}

func TestAgentAPIRequestRejectsMalformedBodiesAndResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer server.Close()
	api := testAgentAPI(server, "usr_secret")
	if err := api.request(context.Background(), http.MethodPost, "/users/agents", map[string]any{"bad": func() {}}, nil); err == nil {
		t.Fatal("unmarshalable request body was accepted")
	}
	var response map[string]any
	if err := api.request(context.Background(), http.MethodGet, "/users/agents", nil, &response); err == nil || !strings.Contains(err.Error(), "decode server response") {
		t.Fatalf("malformed response error = %v", err)
	}
}

func TestAgentAPIDiscoverClusterUsesHealthyFallback(t *testing.T) {
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer primary.Close()
	var secondary *httptest.Server
	secondary = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/service/api/v1/server/healthz" {
			t.Errorf("health path = %q", r.URL.Path)
		}
		_, _ = fmt.Fprintf(w, `{"ok":true,"data":{"cluster":{"primary":%q,"nodes":[%q]}}}`, secondary.URL, secondary.URL)
	}))
	defer secondary.Close()
	api := testAgentAPI(primary, "usr_secret")
	secondaryURL, _ := url.Parse(secondary.URL)
	secondaryURL.Path = "/service"
	api.connection = &agentConnection{nodes: []*url.URL{secondaryURL}}
	primaryURL, nodes, err := api.discoverCluster(context.Background())
	if err != nil || primaryURL != secondary.URL || len(nodes) != 1 || nodes[0] != secondary.URL {
		t.Fatalf("cluster discovery = %q, %#v, %v", primaryURL, nodes, err)
	}
	if got := api.currentBase().Host; got != secondaryURL.Host {
		t.Fatalf("healthy base = %q, want %q", got, secondaryURL.Host)
	}
}

func TestAgentAPIDiscoverClusterRejectsInvalidHealthAndEmptyCandidates(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false}`))
	}))
	defer server.Close()
	api := testAgentAPI(server, "usr_secret")
	if _, _, err := api.discoverCluster(context.Background()); err == nil || err.Error() != "server health response is invalid" {
		t.Fatalf("invalid health error = %v", err)
	}
	if _, _, err := (agentAPI{}).discoverCluster(context.Background()); err == nil || err.Error() != "no server cluster nodes are configured" {
		t.Fatalf("empty candidates error = %v", err)
	}
	if err := (agentAPI{}).request(context.Background(), http.MethodGet, "/users/agents", nil, nil); err == nil || err.Error() != "no server cluster nodes are configured" {
		t.Fatalf("request without a configured node error = %v", err)
	}
}

func TestAgentAPIRegisterHealthAndReportPayloads(t *testing.T) {
	var requests []struct {
		path string
		body map[string]any
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		requests = append(requests, struct {
			path string
			body map[string]any
		}{r.URL.Path, body})
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/register") {
			_, _ = w.Write([]byte(`{"ok":true,"data":{"agent_id":"agent-1","name":"workstation"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	api := testAgentAPI(server, "adm_secret")
	api.adminPath = "ops"
	configuration := runtimeConfig{interval: 45 * time.Second}
	configuration.Identity.Hostname = "host"
	configuration.Identity.DisplayName = "workstation"
	configuration.Identity.Tags = []string{"prod"}
	registered, err := api.register(context.Background(), configuration)
	if err != nil || registered.Data.AgentID != "agent-1" {
		t.Fatalf("registration = %#v, %v", registered, err)
	}
	if err := api.health(context.Background(), configuration, 90, "2.0", "2.1"); err != nil {
		t.Fatal(err)
	}
	if err := api.health(context.Background(), configuration, 91); err != nil {
		t.Fatal(err)
	}
	if err := api.report(context.Background(), []metricSample{{RecordedAt: "2026-12-04T00:00:00Z"}}); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 4 || requests[0].path != "/service/api/v1/server/ops/agents/register" || requests[1].path != "/service/api/v1/server/ops/agents/heartbeat" || requests[3].path != "/service/api/v1/server/ops/agents/report" {
		t.Fatalf("agent API requests = %#v", requests)
	}
	if requests[0].body["display_name"] != "workstation" || requests[0].body["hostname"] != "host" || requests[0].body["interval_seconds"] != float64(45) {
		t.Fatalf("registration payload = %#v", requests[0].body)
	}
	if requests[1].body["update_available"] != "2.0" || requests[1].body["update_required"] != "2.1" || requests[2].body["update_available"] != nil {
		t.Fatalf("heartbeat payloads = %#v, %#v", requests[1].body, requests[2].body)
	}
	if _, ok := requests[3].body["samples"]; !ok {
		t.Fatalf("report payload = %#v", requests[3].body)
	}
}

func TestAgentAPIRegisterRejectsInvalidServerResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"missing-id"}}`))
	}))
	defer server.Close()
	api := testAgentAPI(server, "usr_secret")
	if _, err := api.register(context.Background(), runtimeConfig{}); err == nil || err.Error() != "server returned an invalid registration response" {
		t.Fatalf("invalid registration response error = %v", err)
	}
}

func TestAgentAPIServerMessageSanitizationAndRunID(t *testing.T) {
	if got := sanitizeServerMessage([]byte(`{"message":"bad\u0001request"}`)); got != ": badrequest" {
		t.Fatalf("sanitized server message = %q", got)
	}
	if got := sanitizeServerMessage([]byte(`{"message":""}`)); got != "" {
		t.Fatalf("empty server message = %q", got)
	}
	longMessage := strings.Repeat("x", 200)
	if got := sanitizeServerMessage([]byte(fmt.Sprintf(`{"message":%q}`, longMessage))); len(strings.TrimPrefix(got, ": ")) != 180 {
		t.Fatalf("server message length = %d", len(strings.TrimPrefix(got, ": ")))
	}
	first, err := newRunID()
	if err != nil {
		t.Fatal(err)
	}
	second, err := newRunID()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 || first == second {
		t.Fatalf("run ids = %q, %q", first, second)
	}
}
