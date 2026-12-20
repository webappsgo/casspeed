package graphql

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

type resolverStore struct {
	test       *model.SpeedTest
	shared     *model.SpeedTest
	history    []*model.SpeedTest
	session    *model.Session
	user       *model.User
	sessionErr error
	userErr    error
	testErr    error
	sharedErr  error
	historyErr error
	token      *model.APIToken
	settings   *model.UserSettings
	devices    []*model.Device
	tokens     []*model.APIToken
	passkeys   []*model.Passkey
}

func (s *resolverStore) GetSpeedTest(context.Context, string) (*model.SpeedTest, error) {
	return s.test, s.testErr
}
func (s *resolverStore) GetSpeedTestByShareCode(context.Context, string) (*model.SpeedTest, error) {
	return s.shared, s.sharedErr
}
func (s *resolverStore) GetUserSpeedTests(context.Context, string, int, int) ([]*model.SpeedTest, error) {
	return s.history, s.historyErr
}
func (s *resolverStore) GetSession(context.Context, string) (*model.Session, error) {
	return s.session, s.sessionErr
}
func (s *resolverStore) GetUser(context.Context, string) (*model.User, error) {
	return s.user, s.userErr
}
func (s *resolverStore) GetAPITokenByToken(context.Context, string) (*model.APIToken, error) {
	return s.token, nil
}
func (s *resolverStore) GetUserSettings(context.Context, string) (*model.UserSettings, error) {
	return s.settings, nil
}
func (s *resolverStore) GetUserDevices(context.Context, string) ([]*model.Device, error) {
	return s.devices, nil
}
func (s *resolverStore) GetUserAPITokens(context.Context, string) ([]*model.APIToken, error) {
	return s.tokens, nil
}
func (s *resolverStore) ListUserSessions(context.Context, string) ([]*model.Session, error) {
	return []*model.Session{s.session}, nil
}
func (s *resolverStore) GetPasskeys(context.Context, string, string) ([]*model.Passkey, error) {
	return s.passkeys, nil
}

func TestHealthQueryReturnsFullSharedSnapshot(t *testing.T) {
	handler := NewQueryHandler(Dependencies{Health: func(context.Context) (HealthSnapshot, error) {
		return HealthSnapshot{
			Project: HealthProjectSnapshot{Name: "CasSpeed", Tagline: "Measure", Description: "Private testing"},
			Status:  "healthy", Version: "1.2.3", GoVersion: "go1.26", Build: HealthBuildSnapshot{Commit: "abc", Date: "today"},
			Uptime: "1h", Mode: "production", Timestamp: "2026-01-01T00:00:00Z",
			Cluster:  HealthClusterSnapshot{Enabled: false, Status: "disabled"},
			Features: HealthFeaturesSnapshot{Geoip: true, Tor: HealthTorSnapshot{Enabled: true, Running: true, Status: "ready", Hostname: "example.onion"}},
			Checks:   []HealthCheckSnapshot{{Name: "database", Status: "ok"}, {Name: "cache", Status: "ok"}},
			Stats:    []HealthStatSnapshot{{Name: "requests_total", Value: 10}, {Name: "requests_24h", Value: 4}, {Name: "active_connections", Value: 2}},
		}, nil
	}})
	response := executeGraphQL(t, handler, http.MethodPost, `{"query":"{health{project{name tagline description} status version goVersion build{commit date} uptime mode timestamp cluster{enabled status} features{geoip tor{enabled running status hostname}} checks{name status message} stats{name value}}}"}`)
	for _, expected := range []string{`"name":"CasSpeed"`, `"commit":"abc"`, `"hostname":"example.onion"`, `"name":"requests_total"`, `"value":10`, `"name":"database"`} {
		if !strings.Contains(response, expected) {
			t.Errorf("health response missing %s: %s", expected, response)
		}
	}
}

func TestAPIRootQueryUsesConfiguredVersion(t *testing.T) {
	response := executeGraphQL(t, NewQueryHandler(Dependencies{APIRoot: func(context.Context) (APIRootSnapshot, error) {
		return APIRootSnapshot{Name: "CasSpeed", Version: "2.1.0", CurrentVersion: "v1", URLs: []string{"https://example.test"}, CLIVersions: []BinaryVersionSnapshot{{Platform: "linux-amd64", Version: "2.1.0", SHA256: "abc"}}, CLIMinVersion: "1.0.0", AgentVersions: []BinaryVersionSnapshot{}, AgentMinVersion: "1.0.0"}, nil
	}}), http.MethodPost, `{"query":"{apiRoot{name version api{currentVersion} urls cliVersions{key value{version sha256}} cliMinVersion agentVersions{key value{version sha256}} agentMinVersion}}"}`)
	for _, expected := range []string{`"name":"CasSpeed"`, `"version":"2.1.0"`, `"currentVersion":"v1"`, `"key":"linux-amd64"`, `"sha256":"abc"`} {
		if !strings.Contains(response, expected) {
			t.Errorf("API root response missing %s: %s", expected, response)
		}
	}
}

func TestGraphQLExposesOnlyPublicReadFields(t *testing.T) {
	store := &resolverStore{
		test:   &model.SpeedTest{ID: "owned", DownloadMbps: 7},
		shared: &model.SpeedTest{ID: "public", ShareCode: "share123", UserAgent: "private-agent", ClientIPHash: "private-hash"},
	}
	handler := NewQueryHandler(Dependencies{Store: store})
	for _, field := range []string{"speedTests", "speedTest", "userProfile", "userSettings", "userSecurity", "userDevices", "userTokens"} {
		response := executeGraphQL(t, handler, http.MethodPost, `{"query":"{`+field+`}"}`)
		if !strings.Contains(response, "Cannot query field") {
			t.Errorf("private or owner-scoped field %q is exposed: %s", field, response)
		}
	}
	response := executeGraphQL(t, handler, http.MethodPost, `{"query":"{sharedSpeedTest(code:\"share123\"){id downloadMbps}}"}`)
	if !strings.Contains(response, `"id":"public"`) || strings.Contains(response, "private-agent") || strings.Contains(response, "private-hash") {
		t.Fatalf("public shared result response violated field privacy: %s", response)
	}
}

func TestGraphQLErrorsCarryHTTPStatusAndRESTCode(t *testing.T) {
	response := executeGraphQL(t, NewQueryHandler(Dependencies{}), http.MethodPost, `{"query":"{sharedSpeedTest(code:\"share123\"){id}}"}`)
	for _, expected := range []string{`"code":"SERVER_ERROR"`, `"status":500`} {
		if !strings.Contains(response, expected) {
			t.Errorf("GraphQL error missing %s: %s", expected, response)
		}
	}
}

func TestGraphQLResolverRejectsUnauthenticatedAndInvalidState(t *testing.T) {
	resolver := newResolvers(Dependencies{Store: &resolverStore{
		session: &model.Session{UserID: "user-1", ExpiresAt: time.Now().Add(time.Hour)},
		user:    &model.User{ID: 0},
	}})
	if _, err := resolver.SpeedTests(context.Background(), struct{ Offset int32 }{}); err == nil {
		t.Fatal("history must require a request identity")
	}
	request := httptest.NewRequest(http.MethodPost, "/graphql", nil)
	ctx := contextWithRequest(request)
	if _, err := resolver.SpeedTests(ctx, struct{ Offset int32 }{}); err == nil {
		t.Fatal("history must require an authenticated user")
	}
	request = httptest.NewRequest(http.MethodPost, "/graphql", nil)
	request.AddCookie(&http.Cookie{Name: "session", Value: "valid"})
	ctx = contextWithRequest(request)
	if _, err := resolver.SpeedTests(ctx, struct{ Offset int32 }{Offset: -1}); err == nil {
		t.Fatal("negative history offset must fail")
	}
	if _, err := resolver.Health(context.Background()); err == nil {
		t.Fatal("missing health provider must fail safely")
	}
	resolver.health = func(context.Context) (HealthSnapshot, error) { return HealthSnapshot{}, errors.New("database details") }
	if _, err := resolver.Health(context.Background()); err == nil || strings.Contains(err.Error(), "database details") {
		t.Fatalf("health provider error leaked internals: %v", err)
	}
}

func executeGraphQL(t *testing.T, handler http.Handler, method, body string) string {
	t.Helper()
	return executeGraphQLRequest(t, handler, httptest.NewRequest(method, "/graphql", strings.NewReader(body)))
}

func executeGraphQLRequest(t *testing.T, handler http.Handler, request *http.Request) string {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GraphQL status = %d: %s", recorder.Code, recorder.Body.String())
	}
	return recorder.Body.String()
}
