package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestUserDataExportRequiresDeleteConfirmation(t *testing.T) {
	var page bytes.Buffer
	data := map[string]any{
		"Lead": "Export your data.", "DeleteTitle": "Delete your account", "DeleteWarning": "This cannot be undone.",
		"CSRF": "csrf", "UsernameLabel": "Username", "PasswordLabel": "Password", "DeleteButton": "Delete account", "Loading": "Loading",
		"Cancel": "Cancel", "RequireTOTP": true, "CodeLabel": "Authenticator code",
	}
	if err := userDataExportPage.Execute(&page, data); err != nil {
		t.Fatalf("render user data page: %v", err)
	}
	content := page.String()
	for _, required := range []string{`type="button" popovertarget="delete-account-confirm"`, `id="delete-account-confirm" popover`, `type="submit" data-loading-text="Loading">Delete account</button>`, `name="confirm_username"`, `name="current_password"`, `name="code"`} {
		if !strings.Contains(content, required) {
			t.Errorf("account deletion page missing %q: %s", required, content)
		}
	}
}

type failingUserDataStatusStore struct {
	store.Store
	getErr   error
	consumed bool
}

func (s *failingUserDataStatusStore) CreateUserDataRequestWithStatusCapability(context.Context, *model.UserDataRequest, string, time.Time) error {
	return nil
}

func (s *failingUserDataStatusStore) GetUserDataRequestByID(context.Context, string) (*model.UserDataRequest, error) {
	return nil, s.getErr
}

func (s *failingUserDataStatusStore) ConsumeUserDataStatusCapability(context.Context, string, string, string, time.Time) (bool, error) {
	s.consumed = true
	return true, nil
}

func TestUserDataStatusCapabilityReadFailureDoesNotConsume(t *testing.T) {
	failure := errors.New("temporary request lookup failure")
	statusStore := &failingUserDataStatusStore{getErr: failure}
	s := minimalServer()
	s.Store = statusStore
	form := url.Values{"csrf_token": {"csrf-token"}, "status_capability": {"one-use-token"}}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/data/requests/request-id/status", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Referer", "http://casspeed.test/users/data/requests/request-id/status")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-token"})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("request_id", "request-id")
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	s.handleUserDataStatusCapability(response, request)
	if statusStore.consumed {
		t.Fatal("status capability was consumed after request lookup failed")
	}
	if response.Code != http.StatusOK {
		t.Fatalf("status page response = %d, want 200", response.Code)
	}
}

func reauthenticateUserDataTokenForTest(t *testing.T, s *Server, user *model.User, tokenID, password string) apiTokenIdentity {
	t.Helper()
	identity := apiTokenIdentity{UserID: model.UserIDString(user.ID), ID: tokenID, Owner: "user:" + model.UserIDString(user.ID)}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":`+mustJSONTestString(t, password)+`}`))
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, identity))
	response := httptest.NewRecorder()
	s.handleUserReauthentication(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("API token reauthentication failed: %d %s", response.Code, response.Body.String())
	}
	return identity
}

func TestUserDataExportAPIRejectsSessionCookie(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "cookie-api", Email: "cookie-api@example.test", Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := database.CreateSession(context.Background(), &model.Session{ID: "cookie-api-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/export", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "cookie-api-session"})
	response := httptest.NewRecorder()
	s.handleUserDataExport(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("session-cookie API response = %d, want 401: %s", response.Code, response.Body.String())
	}
}

func TestUserDataExportIsPrivateDownloadableAndPurged(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	owner := &model.User{Username: "data-owner", Email: "owner@example.test", DisplayName: "Owner", CreatedAt: time.Now().UTC()}
	other := &model.User{Username: "other-owner", Email: "other@example.test", CreatedAt: time.Now().UTC()}
	for _, user := range []*model.User{owner, other} {
		if err := database.CreateUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	consentRecord := store.UserConsentRecord{Category: "analytics", Granted: false, PolicyVersion: "1", Source: "account_update", OccurredAt: time.Now().UTC()}
	if err := database.AppendUserConsents(context.Background(), model.UserIDString(owner.ID), []store.UserConsentRecord{consentRecord}); err != nil {
		t.Fatalf("append consent history: %v", err)
	}
	activityStore := store.UserActivityStore(database)
	loginAt := time.Now().UTC().Add(-time.Minute)
	if err := activityStore.RecordUserLoginActivity(context.Background(), model.UserIDString(owner.ID), "success", loginAt); err != nil {
		t.Fatalf("record login activity: %v", err)
	}
	if err := activityStore.RecordUserAPIRequest(context.Background(), model.UserIDString(owner.ID), loginAt); err != nil {
		t.Fatalf("record daily API activity: %v", err)
	}
	s := minimalServer()
	s.Store = database
	s.DataDir = t.TempDir()
	s.encryptionKey = bytes.Repeat([]byte{9}, 32)
	defer s.purgeUserDataExports(model.UserIDString(owner.ID))
	defer s.purgeUserDataExports(model.UserIDString(other.ID))

	id, err := s.createUserDataExport(context.Background(), owner)
	if err != nil {
		t.Fatalf("createUserDataExport() error = %v", err)
	}
	duplicateID, err := s.createUserDataExport(context.Background(), owner)
	if err != nil || duplicateID != id {
		t.Fatalf("active export request = %q, %v; want existing request %q", duplicateID, err, id)
	}
	requestStore := store.UserDataRequestStore(database)
	if err := s.processDueUserDataExports(context.Background(), requestStore); err != nil {
		t.Fatalf("process queued export: %v", err)
	}
	filePath := s.userDataExportPath(id)
	fileInfo, err := os.Stat(filePath)
	if err != nil || fileInfo.Mode().Perm() != 0600 {
		t.Fatalf("encrypted export file permissions: info=%v err=%v", fileInfo, err)
	}
	ciphertext, err := os.ReadFile(filePath)
	if err != nil || bytes.Contains(ciphertext, []byte(owner.Username)) {
		t.Fatalf("export payload was not encrypted at rest: err=%v", err)
	}
	requestRecord, err := requestStore.GetUserDataRequest(context.Background(), model.UserIDString(owner.ID), id)
	if err != nil || requestRecord.Status != "ready" || requestRecord.FileSize == 0 || requestRecord.ExpiresAt == nil || requestRecord.ExpiresAt.Sub(requestRecord.UpdatedAt) != userDataExportTTL {
		t.Fatalf("export request metadata = %#v, %v", requestRecord, err)
	}
	request := withExportRouteID(httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+id, nil), id)
	response := httptest.NewRecorder()
	s.downloadUserDataExport(response, request, other)
	if response.Code != http.StatusNotFound {
		t.Fatalf("foreign owner download status = %d, want 404", response.Code)
	}
	request = withExportRouteID(httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+id, nil), id)
	response = httptest.NewRecorder()
	s.downloadUserDataExport(response, request, owner)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !strings.Contains(response.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("owner download response = %d headers=%v", response.Code, response.Header())
	}
	var document userDataExportDocument
	if err := json.Unmarshal(response.Body.Bytes(), &document); err != nil {
		t.Fatalf("download is not a valid export document: %v", err)
	}
	if document.Format != 1 || document.Profile["username"] != owner.Username || document.Settings == nil {
		t.Fatalf("export omitted account data or settings: %#v", document)
	}
	if len(document.LoginActivity) != 1 || document.LoginActivity[0].Result != "success" || !document.LoginActivity[0].OccurredAt.Equal(loginAt) || len(document.APIDailyUsage) != 1 || document.APIDailyUsage[0].RequestCount != 1 {
		t.Fatalf("export omitted account activity data: login=%#v api=%#v", document.LoginActivity, document.APIDailyUsage)
	}
	if len(document.ConsentHistory) != 1 || document.ConsentHistory[0].Category != consentRecord.Category || document.ConsentHistory[0].Granted != consentRecord.Granted {
		t.Fatalf("export omitted consent history: %#v", document.ConsentHistory)
	}
	if len(document.OwnedResources["user_consents"]) != 1 || document.OwnedResources["user_consents"][0]["category"] != consentRecord.Category || len(document.OwnedResources["user_api_daily_activity"]) != 1 {
		t.Fatalf("registry-owned resources are missing from export: %#v", document.OwnedResources)
	}
	for _, resource := range document.OwnedResources["tokens"] {
		if _, exists := resource["token_hash"]; exists {
			t.Fatalf("export includes a token hash: %#v", resource)
		}
	}
	s.purgeUserDataExports(model.UserIDString(owner.ID))
	request = withExportRouteID(httptest.NewRequest(http.MethodGet, "/api/v1/users/data/export/"+id, nil), id)
	response = httptest.NewRecorder()
	s.downloadUserDataExport(response, request, owner)
	if response.Code != http.StatusNotFound {
		t.Fatalf("purged export download status = %d, want 404", response.Code)
	}
}

func TestUserDataDeletionCleanupOutboxRemovesAvatarFiles(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "outbox-avatar", Email: "outbox-avatar@example.test", AvatarType: "upload", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	user.AvatarURL = fmt.Sprintf("/uploads/avatars/user_%s_256.png", model.UserIDString(user.ID))
	if err := database.UpdateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	avatarDir := filepath.Join(t.TempDir(), "uploads", "avatars")
	if err := os.MkdirAll(avatarDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		name := fmt.Sprintf("user_%s_%s.png", model.UserIDString(user.ID), size)
		if err := os.WriteFile(filepath.Join(avatarDir, name), []byte(size), 0600); err != nil {
			t.Fatal(err)
		}
	}
	requestStore := store.UserDataRequestStore(database)
	now := time.Now().UTC()
	dueAt := now.Add(-time.Second)
	request := &model.UserDataRequest{ID: "avatar-outbox-request", UserID: model.UserIDString(user.ID), Kind: "deletion", Status: "queued", CreatedAt: now, UpdatedAt: now, DueAt: &dueAt}
	if err := requestStore.CreateUserDataRequest(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = database
	server.DataDir = filepath.Dir(filepath.Dir(avatarDir))
	server.encryptionKey = bytes.Repeat([]byte{7}, 32)
	if err := server.processDueUserDataDeletions(context.Background()); err != nil {
		t.Fatalf("complete deletion and cleanup avatar files: %v", err)
	}
	requestRecord, err := requestStore.GetUserDataRequestByID(context.Background(), request.ID)
	if err != nil || requestRecord.Status != "completed" {
		t.Fatalf("request after successful cleanup = %#v, %v", requestRecord, err)
	}
	for _, size := range []string{"original", "256", "128", "64", "32"} {
		name := fmt.Sprintf("user_%s_%s.png", model.UserIDString(user.ID), size)
		if _, err := os.Stat(filepath.Join(avatarDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("avatar variant %s remains after cleanup, stat error = %v", name, err)
		}
	}
}

func TestUserDataExportCleanupExpiresPayloadAndRetainsMetadata(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "expired-export", Email: "expired@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	now := time.Now().UTC()
	requestStore := store.UserDataRequestStore(database)
	request := &model.UserDataRequest{ID: "00000000-0000-4000-8000-000000000001", UserID: model.UserIDString(user.ID), Kind: "export", Status: "queued", CreatedAt: now.Add(-8 * 24 * time.Hour), UpdatedAt: now.Add(-8 * 24 * time.Hour)}
	if err := requestStore.CreateUserDataRequest(ctx, request); err != nil {
		t.Fatal(err)
	}
	if _, err := requestStore.ClaimQueuedUserDataExports(ctx, now, "test-worker"); err != nil {
		t.Fatal(err)
	}
	readyAt := now.Add(-8 * 24 * time.Hour)
	if err := requestStore.SetUserDataExportReady(ctx, request.ID, request.UserID, 24, readyAt, readyAt.Add(userDataExportTTL)); err != nil {
		t.Fatal(err)
	}

	server := minimalServer()
	server.Store = database
	server.DataDir = t.TempDir()
	exportPath := server.userDataExportPath(request.ID)
	if err := os.MkdirAll(filepath.Dir(exportPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exportPath, []byte("encrypted payload"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.cleanupUserPrivacyRequests(ctx); err != nil {
		t.Fatalf("cleanupUserPrivacyRequests() error = %v", err)
	}
	if _, err := os.Stat(exportPath); !os.IsNotExist(err) {
		t.Fatalf("expired export payload stat error = %v, want not-exist", err)
	}
	stored, err := requestStore.GetUserDataRequest(ctx, request.UserID, request.ID)
	if err != nil || stored.Status != "expired" {
		t.Fatalf("expired request metadata = %#v, %v", stored, err)
	}
}

func TestExhaustedUserDataExportRemovesAbandonedPayload(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	now := time.Now().UTC()
	claimedAt := now.Add(-16 * time.Minute)
	request := &model.UserDataRequest{ID: "00000000-0000-4000-8000-000000000002", UserID: "42", SubjectID: "opaque-subject", Kind: "export", Status: "processing", CreatedAt: now.Add(-time.Hour), UpdatedAt: claimedAt, ClaimedAt: &claimedAt, ClaimedBy: "crashed-worker", Attempts: 3}
	requestStore := store.UserDataRequestStore(database)
	if err := requestStore.CreateUserDataRequest(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.Store = database
	server.DataDir = t.TempDir()
	path := server.userDataExportPath(request.ID)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("abandoned encrypted payload"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := server.processDueUserDataExports(context.Background(), requestStore); err != nil {
		t.Fatalf("process exhausted export: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("abandoned export payload stat error = %v, want not-exist", err)
	}
	stored, err := requestStore.GetUserDataRequest(context.Background(), request.UserID, request.ID)
	if err != nil || stored.Status != "failed" || stored.ErrorCode != "worker_lost" {
		t.Fatalf("exhausted request state = %#v, %v", stored, err)
	}
}

func withExportRouteID(request *http.Request, id string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestUserDataExportEnforcesPerUserRateLimit(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "export-limited", Email: "limited@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.DataDir = t.TempDir()
	s.encryptionKey = bytes.Repeat([]byte{6}, 32)
	defer s.purgeUserDataExports(model.UserIDString(user.ID))
	for range userDataExportThreshold {
		id, err := s.createUserDataExport(context.Background(), user)
		if err != nil {
			t.Fatalf("allowed export request was rejected: %v", err)
		}
		if err := s.processDueUserDataExports(context.Background(), store.UserDataRequestStore(database)); err != nil {
			t.Fatalf("process rate-limit setup export %s: %v", id, err)
		}
	}
	if _, err := s.createUserDataExport(context.Background(), user); err != errUserDataExportRateLimit {
		t.Fatalf("request after limit returned %v, want rate limit error", err)
	}
}

func TestUserDataExportAPIQueuesAndReusesActiveRequest(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "export-api", Email: "export-api@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	apiIdentity := apiTokenIdentity{UserID: model.UserIDString(user.ID), ID: "export-api-token", Owner: "user:" + model.UserIDString(user.ID)}
	requestExport := func() *httptest.ResponseRecorder {
		reauthenticateUserDataTokenForTest(t, s, user, apiIdentity.ID, "correct horse battery staple")
		request := httptest.NewRequest(http.MethodPost, "/api/v1/users/data/export", nil)
		request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiIdentity))
		response := httptest.NewRecorder()
		s.handleUserDataExport(response, request)
		return response
	}
	first := requestExport()
	if first.Code != http.StatusAccepted {
		t.Fatalf("first export response = %d: %s", first.Code, first.Body.String())
	}
	var firstBody struct {
		Data struct {
			RequestID string `json:"request_id"`
			StatusURL string `json:"status_url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(first.Body.Bytes(), &firstBody); err != nil {
		t.Fatal(err)
	}
	if firstBody.Data.RequestID == "" || firstBody.Data.StatusURL != "/api/v1/users/data/requests/"+firstBody.Data.RequestID {
		t.Fatalf("queued export response = %#v", firstBody.Data)
	}
	second := requestExport()
	var secondBody struct {
		Data struct {
			RequestID string `json:"request_id"`
		} `json:"data"`
	}
	if second.Code != http.StatusAccepted || json.Unmarshal(second.Body.Bytes(), &secondBody) != nil || secondBody.Data.RequestID != firstBody.Data.RequestID {
		t.Fatalf("duplicate export response = %d %s", second.Code, second.Body.String())
	}
	requestStore := store.UserDataRequestStore(database)
	stored, err := requestStore.GetUserDataRequest(context.Background(), model.UserIDString(user.ID), firstBody.Data.RequestID)
	if err != nil || stored.Status != "queued" {
		t.Fatalf("export request was not queued: %#v, %v", stored, err)
	}
}

func TestUserDataDeleteAPIRequiresFreshIdentityAndExplicitConfirmation(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	user := &model.User{Username: "delete-me", Email: "delete@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	request := func(method, body string, identity *pageIdentity) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/users/data/delete", strings.NewReader(body))
		if identity != nil {
			token := apiTokenIdentity{UserID: model.UserIDString(identity.User.ID), ID: "delete-api-token", Owner: "user:" + model.UserIDString(identity.User.ID)}
			r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, token))
		}
		w := httptest.NewRecorder()
		s.handleUserDataDelete(w, r)
		return w
	}
	if got := request(http.MethodPost, `{}`, nil); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", got.Code)
	}
	identity := &pageIdentity{User: user, SessionID: "delete-api-session"}
	if got := request(http.MethodGet, "", identity); got.Code != http.StatusMethodNotAllowed {
		t.Fatalf("wrong method status = %d", got.Code)
	}
	if got := request(http.MethodPost, "{", identity); got.Code != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d", got.Code)
	}
	wrongPassword := httptest.NewRecorder()
	wrongPasswordRequest := httptest.NewRequest(http.MethodPost, "/api/v1/users/reauthenticate", strings.NewReader(`{"password":"wrong"}`))
	wrongPasswordRequest = wrongPasswordRequest.WithContext(context.WithValue(wrongPasswordRequest.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: model.UserIDString(user.ID), ID: "delete-api-token", Owner: "user:" + model.UserIDString(user.ID)}))
	s.handleUserReauthentication(wrongPassword, wrongPasswordRequest)
	if wrongPassword.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d", wrongPassword.Code)
	}
	identity = &pageIdentity{User: user, SessionID: identity.SessionID}
	reauthenticateUserDataTokenForTest(t, s, user, "delete-api-token", "correct horse battery staple")
	queued := request(http.MethodPost, `{"confirm":true}`, identity)
	if queued.Code != http.StatusAccepted || !strings.Contains(queued.Body.String(), `"status":"queued"`) {
		t.Fatalf("deletion response = %d: %s", queued.Code, queued.Body.String())
	}
	if remaining, err := database.GetUser(context.Background(), model.UserIDString(user.ID)); err != nil || remaining == nil {
		t.Fatalf("account was deleted during cooling-off period: user=%v err=%v", remaining, err)
	}
	requestID := strings.TrimSpace(strings.TrimPrefix(queued.Header().Get("Location"), "/users/data/requests/"))
	if requestID == "" {
		var response struct {
			Data struct {
				RequestID string `json:"request_id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(queued.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		requestID = response.Data.RequestID
	}
	stored, err := store.UserDataRequestStore(database).GetUserDataRequest(context.Background(), model.UserIDString(user.ID), requestID)
	if err != nil || len(stored.SubjectID) != 64 || stored.SubjectID == model.UserIDString(user.ID) {
		t.Fatalf("queued deletion subject identity = %#v, %v", stored, err)
	}
	reauthenticateUserDataTokenForTest(t, s, user, "delete-api-token", "correct horse battery staple")
	repeated := request(http.MethodPost, `{"confirm":true}`, identity)
	if repeated.Code != http.StatusAccepted || !strings.Contains(repeated.Body.String(), `"request_id":"`+requestID+`"`) || strings.Contains(repeated.Body.String(), `"status_capability"`) {
		t.Fatalf("repeated deletion request = %d: %s", repeated.Code, repeated.Body.String())
	}
}

func TestUserDataRequestPageAPIAndCancellationLifecycle(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	passwordHash, err := auth.HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	owner := &model.User{Username: "request-owner", Email: "request-owner@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	other := &model.User{Username: "request-other", Email: "request-other@example.test", PasswordHash: passwordHash, Approved: true, EmailVerified: true, CreatedAt: time.Now().UTC()}
	for _, user := range []*model.User{owner, other} {
		if err := database.CreateUser(context.Background(), user); err != nil {
			t.Fatal(err)
		}
	}
	s := minimalServer()
	s.Store = database
	requestStore := store.UserDataRequestStore(database)
	now := time.Now().UTC()
	requestID := "request-cancel-api"
	requestRecord := &model.UserDataRequest{ID: requestID, UserID: model.UserIDString(owner.ID), Kind: "deletion", Status: "queued", CreatedAt: now, DueAt: ptrTime(now.Add(24 * time.Hour)), UpdatedAt: now}
	if err := requestStore.CreateUserDataRequest(context.Background(), requestRecord); err != nil {
		t.Fatal(err)
	}
	withRequestID := func(r *http.Request) *http.Request {
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("request_id", requestID)
		return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, routeContext))
	}
	ownerIdentity := &pageIdentity{User: owner, SessionID: "cancel-api-session"}
	ownerToken := apiTokenIdentity{UserID: model.UserIDString(owner.ID), ID: "cancel-api-token", Owner: "user:" + model.UserIDString(owner.ID)}
	apiRequest := withRequestID(httptest.NewRequest(http.MethodGet, "/api/v1/users/data/requests/"+requestID, nil))
	apiRequest = apiRequest.WithContext(context.WithValue(apiRequest.Context(), apiTokenContextKey{}, ownerToken))
	apiResponse := httptest.NewRecorder()
	s.handleUserDataRequest(apiResponse, apiRequest)
	if apiResponse.Code != http.StatusOK || !strings.Contains(apiResponse.Body.String(), `"status":"queued"`) {
		t.Fatalf("owner API request state = %d %s", apiResponse.Code, apiResponse.Body.String())
	}
	foreignRequest := withRequestID(httptest.NewRequest(http.MethodGet, "/api/v1/users/data/requests/"+requestID, nil))
	foreignRequest = foreignRequest.WithContext(context.WithValue(foreignRequest.Context(), apiTokenContextKey{}, apiTokenIdentity{UserID: model.UserIDString(other.ID), ID: "foreign-token", Owner: "user:" + model.UserIDString(other.ID)}))
	foreignResponse := httptest.NewRecorder()
	s.handleUserDataRequest(foreignResponse, foreignRequest)
	if foreignResponse.Code != http.StatusNotFound {
		t.Fatalf("foreign request lookup = %d: %s", foreignResponse.Code, foreignResponse.Body.String())
	}
	pageRequest := withRequestID(httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/data/requests/"+requestID, nil))
	pageRequest = pageRequest.WithContext(context.WithValue(pageRequest.Context(), pageIdentityContextKey{}, ownerIdentity))
	pageResponse := httptest.NewRecorder()
	s.handleUserDataRequest(pageResponse, pageRequest)
	if pageResponse.Code != http.StatusOK || !strings.Contains(pageResponse.Body.String(), "Scheduled processing time") || !strings.Contains(pageResponse.Body.String(), `action="/users/data/delete/`+requestID+`/cancel"`) {
		t.Fatalf("queued request page = %d: %s", pageResponse.Code, pageResponse.Body.String())
	}
	missingRouteContext := chi.NewRouteContext()
	missingRouteContext.URLParams.Add("request_id", "missing-request")
	missingRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/data/requests/missing-request", nil)
	missingRequest = missingRequest.WithContext(context.WithValue(missingRequest.Context(), chi.RouteCtxKey, missingRouteContext))
	missingRequest = missingRequest.WithContext(context.WithValue(missingRequest.Context(), pageIdentityContextKey{}, ownerIdentity))
	missingResponse := httptest.NewRecorder()
	s.handleUserDataRequest(missingResponse, missingRequest)
	if missingResponse.Code != http.StatusNotFound || !strings.Contains(missingResponse.Body.String(), `role="alert"`) {
		t.Fatalf("missing request page did not render a shared not-found state: %d %s", missingResponse.Code, missingResponse.Body.String())
	}
	ownerIdentity = &pageIdentity{User: owner, SessionID: ownerIdentity.SessionID}
	ownerToken = reauthenticateUserDataTokenForTest(t, s, owner, ownerToken.ID, "correct horse battery staple")
	apiCancel := withRequestID(httptest.NewRequest(http.MethodPost, "/api/v1/users/data/delete/"+requestID+"/cancel", strings.NewReader(`{}`)))
	apiCancel = apiCancel.WithContext(context.WithValue(apiCancel.Context(), apiTokenContextKey{}, ownerToken))
	apiCancelResponse := httptest.NewRecorder()
	s.handleUserDataDeletionCancel(apiCancelResponse, apiCancel)
	if apiCancelResponse.Code != http.StatusOK || !strings.Contains(apiCancelResponse.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("API cancellation = %d: %s", apiCancelResponse.Code, apiCancelResponse.Body.String())
	}
	stored, err := requestStore.GetUserDataRequest(context.Background(), model.UserIDString(owner.ID), requestID)
	if err != nil || stored.Status != "cancelled" {
		t.Fatalf("cancelled request state = %#v, %v", stored, err)
	}
	requestID = "request-failed-deletion"
	failedRequest := &model.UserDataRequest{ID: requestID, UserID: model.UserIDString(owner.ID), Kind: "deletion", Status: "failed", ErrorCode: "worker_failed", CreatedAt: now, UpdatedAt: now}
	if err := requestStore.CreateUserDataRequest(context.Background(), failedRequest); err != nil {
		t.Fatal(err)
	}
	failedPageRequest := withRequestID(httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/data/requests/"+requestID, nil))
	failedPageRequest = failedPageRequest.WithContext(context.WithValue(failedPageRequest.Context(), pageIdentityContextKey{}, ownerIdentity))
	failedPage := httptest.NewRecorder()
	s.handleUserDataRequest(failedPage, failedPageRequest)
	if failedPage.Code != http.StatusOK || !strings.Contains(failedPage.Body.String(), "We could not complete this request") || strings.Contains(failedPage.Body.String(), "We could not prepare the export") {
		t.Fatalf("failed deletion page has the wrong recovery message: %d %s", failedPage.Code, failedPage.Body.String())
	}
	requestID = "request-failed-export"
	failedExport := &model.UserDataRequest{ID: requestID, UserID: model.UserIDString(owner.ID), Kind: "export", Status: "failed", ErrorCode: "worker_lost", CreatedAt: now, UpdatedAt: now}
	if err := requestStore.CreateUserDataRequest(context.Background(), failedExport); err != nil {
		t.Fatal(err)
	}
	failedExportPageRequest := withRequestID(httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/data/requests/"+requestID, nil))
	failedExportPageRequest = failedExportPageRequest.WithContext(context.WithValue(failedExportPageRequest.Context(), pageIdentityContextKey{}, ownerIdentity))
	failedExportPage := httptest.NewRecorder()
	s.handleUserDataRequest(failedExportPage, failedExportPageRequest)
	if failedExportPage.Code != http.StatusOK || !strings.Contains(failedExportPage.Body.String(), "We could not complete this request") {
		t.Fatalf("failed export page does not use the shared request failure message: %d %s", failedExportPage.Code, failedExportPage.Body.String())
	}
}

func TestUserDataDeletionWorkerCompletesDueRequest(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "due-delete", Email: "due-delete@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := &model.UserDataRequest{ID: "due-delete-request", UserID: model.UserIDString(user.ID), Kind: "deletion", Status: "queued", CreatedAt: now.Add(-25 * time.Hour), DueAt: ptrTime(now.Add(-time.Minute)), UpdatedAt: now.Add(-25 * time.Hour)}
	requestStore := store.UserDataRequestStore(database)
	if err := requestStore.CreateUserDataRequest(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = database
	s.DataDir = t.TempDir()
	if err := s.processDueUserDataDeletions(context.Background()); err != nil {
		t.Fatalf("process due deletion: %v", err)
	}
	if remaining, err := database.GetUser(context.Background(), model.UserIDString(user.ID)); err == nil && remaining != nil {
		t.Fatal("due account deletion left the user record")
	}
}

func TestUserDataAuditEventsUseOpaqueSubjectIDs(t *testing.T) {
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	user := &model.User{Username: "audit-subject", Email: "audit-subject@example.test", CreatedAt: time.Now().UTC()}
	if err := database.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	subjectID, err := database.GetOrCreateUserDataSubjectID(context.Background(), model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	s := minimalServer()
	s.Logger = &logging.Logger{Audit: log.New(&output, "", 0)}
	s.auditUserDataSubjectEvent("compliance.data_export_requested", subjectID, "request-opaque", 0, "queued")
	entry := output.String()
	var event map[string]any
	if err := json.Unmarshal([]byte(entry), &event); err != nil {
		t.Fatalf("audit entry is invalid JSON: %v", err)
	}
	if event["subject_id"] != subjectID || event["request_id"] != "request-opaque" || event["state"] != "queued" {
		t.Fatalf("audit entry omitted opaque request identity: %#v", event)
	}
	if _, exists := event["user_id"]; exists || strings.Contains(entry, user.Username) || strings.Contains(entry, user.Email) {
		t.Fatalf("audit entry exposed direct account data: %s", entry)
	}
	output.Reset()
	s.auditUserDataDeletionCompleted(subjectID, "delete-opaque", 7, 2)
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatalf("deletion audit entry is invalid JSON: %v", err)
	}
	if event["event"] != "compliance.data_deletion_completed" || event["subject_id"] != subjectID || event["deleted_count"] != float64(7) || event["anonymized_count"] != float64(2) {
		t.Fatalf("deletion audit counts or subject identity = %#v", event)
	}
}

func ptrTime(value time.Time) *time.Time {
	return &value
}
