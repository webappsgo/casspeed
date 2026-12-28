package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/auth"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/service"
	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
)

// ---- SpeedTestHandler -------------------------------------------------------

func TestStartTest_ReturnsTestID(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(2, 65536)
	h := NewSpeedTestHandler(st, svc)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/test/start", nil)
	rr := httptest.NewRecorder()
	h.StartTest(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("StartTest status = %d, want 200", rr.Code)
	}
	var body map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["ok"] != true {
		t.Errorf("ok = %v, want true", body["ok"])
	}
	var testID string
	for id := range st.tests {
		testID = id
	}
	if testID == "" || st.tests[testID].OwnerTokenHash == "" {
		t.Fatalf("StartTest did not persist the result owner: %#v", st.tests)
	}
	var ownerCookie *http.Cookie
	for _, cookie := range rr.Result().Cookies() {
		if cookie.Name == "casspeed_owner" {
			ownerCookie = cookie
			break
		}
	}
	if ownerCookie == nil {
		t.Fatal("StartTest must issue an anonymous owner cookie")
	}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	ownerRequest.AddCookie(ownerCookie)
	if got := anonymousOwnerTokenHash(ownerRequest); got != st.tests[testID].OwnerTokenHash {
		t.Fatal("stored owner hash does not match the issued owner cookie")
	}
}

func TestUserTokenFormatAndScopeValidation(t *testing.T) {
	validToken := "usr_" + strings.Repeat("A", 32)
	for _, test := range []struct {
		token string
		valid bool
	}{
		{token: validToken, valid: true},
		{token: "adm_0123456789abcdefghijklmnoABCDEF"},
		{token: "usr_short"},
		{token: "usr_" + strings.Repeat("A", 31) + "!"},
	} {
		if got := validUserTokenFormat(test.token); got != test.valid {
			t.Errorf("validUserTokenFormat(%q) = %t, want %t", test.token, got, test.valid)
		}
	}
	for _, test := range []struct {
		scope string
		valid bool
	}{
		{scope: "global", valid: true},
		{scope: "read-write", valid: true},
		{scope: "read", valid: true},
		{scope: "admin"},
		{scope: ""},
	} {
		if got := validUserTokenScope(test.scope); got != test.valid {
			t.Errorf("validUserTokenScope(%q) = %t, want %t", test.scope, got, test.valid)
		}
	}
}

func TestSameOriginChecksSchemeAndAuthority(t *testing.T) {
	for _, test := range []struct {
		name   string
		origin string
		host   string
		tls    bool
		want   bool
	}{
		{name: "no origin", host: "example.test", want: true},
		{name: "matching HTTP", origin: "http://example.test", host: "example.test", want: true},
		{name: "case-insensitive host", origin: "http://EXAMPLE.TEST", host: "example.test", want: true},
		{name: "matching HTTPS", origin: "https://example.test", host: "example.test", tls: true, want: true},
		{name: "wrong scheme", origin: "https://example.test", host: "example.test"},
		{name: "wrong authority", origin: "http://attacker.test", host: "example.test"},
		{name: "malformed origin", origin: "://bad", host: "example.test"},
		{name: "missing origin host", origin: "http:", host: "example.test"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			request.Host = test.host
			if test.tls {
				request.TLS = &tls.ConnectionState{}
			}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if got := sameOrigin(request); got != test.want {
				t.Fatalf("sameOrigin() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestDownloadRejectsNonOwner(t *testing.T) {
	st := newMockStore()
	st.tests["private-test"] = &model.SpeedTest{ID: "private-test", OwnerTokenHash: "different-owner"}
	router := chi.NewRouter()
	router.Get("/tests/{id}/download", NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).Download)
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/tests/private-test/download", nil))
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("non-owner download status = %d, want 404", recorder.Code)
	}
}

func TestTestStatusPersistsOwnerMeasurements(t *testing.T) {
	st := newMockStore()
	ownerCookie := &http.Cookie{Name: "casspeed_owner", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	ownerRequest.AddCookie(ownerCookie)
	st.tests["owned-test"] = &model.SpeedTest{ID: "owned-test", OwnerTokenHash: anonymousOwnerTokenHash(ownerRequest)}
	router := chi.NewRouter()
	router.Get("/tests/{id}/status", NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).TestStatus)
	server := httptest.NewServer(router)
	defer server.Close()

	headers := http.Header{"Cookie": []string{ownerCookie.String()}}
	socketURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/tests/owned-test/status"
	conn, response, err := websocket.DefaultDialer.Dial(socketURL, headers)
	if err != nil {
		t.Fatalf("connect status WebSocket: %v (response: %#v)", err, response)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.WriteJSON(map[string]interface{}{
		"type": "result", "download_mbps": 120.5, "upload_mbps": 23.25,
		"ping_ms": 8.5, "jitter_ms": 0.7, "packet_loss": 10.0,
	}); err != nil {
		t.Fatalf("send result: %v", err)
	}
	var update map[string]interface{}
	if err := conn.ReadJSON(&update); err != nil {
		t.Fatalf("read completion: %v", err)
	}
	if update["stage"] != "complete" || update["test_id"] != "owned-test" {
		t.Fatalf("completion update = %#v", update)
	}
	saved := st.tests["owned-test"]
	if saved.DownloadMbps != 120.5 || saved.UploadMbps != 23.25 || saved.PingMs != 8.5 || saved.JitterMs != 0.7 || saved.PacketLoss != 10 {
		t.Fatalf("saved measurement = %#v", saved)
	}
}

func TestTestStatusRejectsCrossOrigin(t *testing.T) {
	st := newMockStore()
	ownerCookie := &http.Cookie{Name: "casspeed_owner", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	ownerRequest.AddCookie(ownerCookie)
	st.tests["owned-test"] = &model.SpeedTest{ID: "owned-test", OwnerTokenHash: anonymousOwnerTokenHash(ownerRequest)}
	router := chi.NewRouter()
	router.Get("/tests/{id}/status", NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).TestStatus)
	request := httptest.NewRequest(http.MethodGet, "/tests/owned-test/status", nil)
	request.AddCookie(ownerCookie)
	request.Header.Set("Origin", "https://attacker.example")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("cross-origin status request = %d, want 403", recorder.Code)
	}
}

func TestDownload_RespondsWithData(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	ownerCookie := &http.Cookie{Name: "casspeed_owner", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	ownerRequest := httptest.NewRequest(http.MethodGet, "/api/v1/test/download", nil)
	ownerRequest.AddCookie(ownerCookie)
	st.tests["test-1"] = &model.SpeedTest{ID: "test-1", OwnerTokenHash: anonymousOwnerTokenHash(ownerRequest)}
	router := chi.NewRouter()
	router.Get("/api/v1/test/{id}/download", h.Download)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/test/test-1/download", nil)
	req.AddCookie(ownerCookie)
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Download status = %d, want 200", rr.Code)
	}
	if rr.Body.Len() == 0 {
		t.Error("Download response should contain data")
	}
}

func TestUpload_Success(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	payload := bytes.Repeat([]byte("x"), 1024)
	ownerCookie := &http.Cookie{Name: "casspeed_owner", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	ownerRequest := httptest.NewRequest(http.MethodPost, "/api/v1/test/upload", nil)
	ownerRequest.AddCookie(ownerCookie)
	st.tests["test-1"] = &model.SpeedTest{ID: "test-1", OwnerTokenHash: anonymousOwnerTokenHash(ownerRequest)}
	router := chi.NewRouter()
	router.Post("/api/v1/test/{id}/uploads", h.Upload)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/test/test-1/uploads", bytes.NewReader(payload))
	req.AddCookie(ownerCookie)
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("Upload status = %d, want 200", rr.Code)
	}
}

func TestGetResult_NotFound(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	// Use chi router context to supply URL param.
	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)

	req := httptest.NewRequest(http.MethodGet, "/test/nonexistent-id", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("GetResult (missing id) status = %d, want 404", rr.Code)
	}
}

func TestGetResult_Found(t *testing.T) {
	st := newMockStore()
	st.tests["test-123"] = &model.SpeedTest{
		ID:           "test-123",
		ShareCode:    "SHARED1",
		DownloadMbps: 100.0,
		ClientIPHash: "private-hash",
		UserAgent:    "private-agent",
		Timestamp:    time.Now(),
	}
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)

	req := httptest.NewRequest(http.MethodGet, "/test/test-123", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetResult status = %d, want 200", rr.Code)
	}
	if strings.Contains(rr.Body.String(), "private-hash") || strings.Contains(rr.Body.String(), "private-agent") {
		t.Errorf("public result disclosed private metadata: %s", rr.Body.String())
	}
}

func TestGetResult_UnsharedIsPrivate(t *testing.T) {
	st := newMockStore()
	st.tests["private"] = &model.SpeedTest{ID: "private", DownloadMbps: 50}
	h := NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536))
	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test/private", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unshared result status = %d, want 404", rec.Code)
	}
}

func TestGetResult_OwnerCanReadPrivateResult(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Approved: true, EmailVerified: true}
	st.sessions["session-id"] = &model.Session{ID: "session-id", UserID: "1", ExpiresAt: time.Now().Add(time.Hour)}
	st.tests["private"] = &model.SpeedTest{ID: "private", UserID: "1", DownloadMbps: 50}
	h := NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536))
	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)
	req := httptest.NewRequest(http.MethodGet, "/test/private", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "session-id"})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner result status = %d, want 200", rec.Code)
	}
}

func TestAnonymousOwnerCanReadAndSharePrivateResult(t *testing.T) {
	st := newMockStore()
	test := &model.SpeedTest{ID: "private", DownloadMbps: 50}
	st.tests[test.ID] = test
	h := NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536))
	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)
	r.Post("/test/{id}/shares", h.CreateShare)
	ownerCookie := &http.Cookie{Name: "casspeed_owner", Value: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
	ownerReq := httptest.NewRequest(http.MethodGet, "/test/private", nil)
	ownerReq.AddCookie(ownerCookie)
	test.OwnerTokenHash = anonymousOwnerTokenHash(ownerReq)
	ownerRec := httptest.NewRecorder()
	r.ServeHTTP(ownerRec, ownerReq)
	if ownerRec.Code != http.StatusOK {
		t.Fatalf("originating session result status = %d, want 200", ownerRec.Code)
	}
	shareReq := httptest.NewRequest(http.MethodPost, "/test/private/shares", nil)
	shareReq.AddCookie(ownerCookie)
	shareRec := httptest.NewRecorder()
	r.ServeHTTP(shareRec, shareReq)
	if shareRec.Code != http.StatusOK || test.ShareCode == "" {
		t.Fatalf("share creation status = %d, code=%q body=%s", shareRec.Code, test.ShareCode, shareRec.Body.String())
	}
}

func TestGetResult_DBError(t *testing.T) {
	st := newMockStore()
	st.errGetSpeedTest = errDB
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	r := chi.NewRouter()
	r.Get("/test/{id}", h.GetResult)

	req := httptest.NewRequest(http.MethodGet, "/test/any", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("GetResult (db error) status = %d, want 500", rr.Code)
	}
}

func TestGetShare_NotFound(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	r := chi.NewRouter()
	r.Get("/s/{code}", h.GetShare)

	req := httptest.NewRequest(http.MethodGet, "/s/ABCDE12345", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Errorf("GetShare (missing code) status = %d, want 404", rr.Code)
	}
}

func TestGetShare_Found(t *testing.T) {
	st := newMockStore()
	st.testsByCode["ABC123"] = &model.SpeedTest{
		ShareCode:    "ABC123",
		DownloadMbps: 50.0,
		UploadMbps:   20.0,
		PingMs:       10.0,
		Timestamp:    time.Now(),
	}
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	r := chi.NewRouter()
	r.Get("/s/{code}", h.GetShare)

	req := httptest.NewRequest(http.MethodGet, "/s/ABC123", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("GetShare status = %d, want 200", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "50.0") {
		t.Error("GetShare response should contain download speed")
	}
}

func TestGetHistory_Empty(t *testing.T) {
	st := newMockStore()
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/history", nil)
	rr := httptest.NewRecorder()
	h.GetHistory(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("anonymous GetHistory status = %d, want 401", rr.Code)
	}
}

func TestGetHistory_OnlyAuthenticatedUser(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Approved: true, EmailVerified: true}
	st.sessions["session-id"] = &model.Session{ID: "session-id", UserID: "1", ExpiresAt: time.Now().Add(time.Hour)}
	st.tests["owned"] = &model.SpeedTest{ID: "owned", UserID: "1"}
	st.tests["other"] = &model.SpeedTest{ID: "other", UserID: "someone-else"}
	token := "usr_0123456789abcdefghijklmnopqrstuv"
	hash := sha256.Sum256([]byte(token))
	st.tokens["history"] = &model.APIToken{ID: "history", UserID: "1", Token: hex.EncodeToString(hash[:]), Scope: "read"}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/history", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).GetHistory(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "someone-else") || strings.Contains(rec.Body.String(), "other") {
		t.Fatalf("owner history response status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestGetHistoryReturnsBoundedPaginationMetadata(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Approved: true, EmailVerified: true}
	st.tests["owned-a"] = &model.SpeedTest{ID: "owned-a", UserID: "1", ClientIPHash: "private"}
	st.tests["owned-b"] = &model.SpeedTest{ID: "owned-b", UserID: "1", ClientIPHash: "private"}
	token := "usr_0123456789abcdefghijklmnopqrstuv"
	hash := sha256.Sum256([]byte(token))
	st.tokens["history"] = &model.APIToken{ID: "history", UserID: "1", Token: hex.EncodeToString(hash[:]), Scope: "read"}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/speed-tests?limit=1&offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).GetHistory(response, req)
	if response.Code != http.StatusOK {
		t.Fatalf("history status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var body model.SpeedTestHistoryEnvelope
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != 1 || body.Pagination.Limit != 1 || body.Pagination.Offset != 0 || !body.Pagination.HasMore {
		t.Fatalf("history pagination = %#v with %d results", body.Pagination, len(body.Data))
	}
	if strings.Contains(response.Body.String(), "private") {
		t.Fatal("history response exposed private client metadata")
	}
}

func TestGetHistoryRejectsOutOfRangePagination(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Approved: true, EmailVerified: true}
	token := "usr_0123456789abcdefghijklmnopqrstuv"
	hash := sha256.Sum256([]byte(token))
	st.tokens["history"] = &model.APIToken{ID: "history", UserID: "1", Token: hex.EncodeToString(hash[:]), Scope: "read"}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/speed-tests?limit=0", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536)).GetHistory(response, req)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range pagination status = %d, want 400", response.Code)
	}
}

func TestGetHistory_DBError(t *testing.T) {
	st := newMockStore()
	st.errGetHistory = errDB
	svc := service.NewSpeedTestService(1, 65536)
	h := NewSpeedTestHandler(st, svc)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/history", nil)
	st.users["1"] = &model.User{ID: 1, Approved: true, EmailVerified: true}
	token := "usr_0123456789abcdefghijklmnopqrstuv"
	hash := sha256.Sum256([]byte(token))
	st.tokens["history"] = &model.APIToken{ID: "history", UserID: "1", Token: hex.EncodeToString(hash[:]), Scope: "read"}
	req.Header.Set("Authorization", "Bearer "+token)
	rr := httptest.NewRecorder()
	h.GetHistory(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("GetHistory (db error) status = %d, want 500", rr.Code)
	}
}

// ---- AuthHandler --------------------------------------------------------

func TestLogin_InvalidJSON(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)

	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("{bad json"))
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Login (bad JSON) status = %d, want 400", rr.Code)
	}
}

func TestLogin_UserNotFound(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)

	body := `{"username":"nobody","password":"password123"}`
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Login (no user) status = %d, want 401", rr.Code)
	}
}

func TestLogin_WrongPassword(t *testing.T) {
	st := newMockStore()
	hash, _ := auth.HashPassword("correct")
	st.users["u1"] = &model.User{ID: 0, Username: "alice", PasswordHash: hash}

	h := NewAuthHandler(st)
	body := `{"username":"alice","password":"wrong"}`
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("Login (wrong password) status = %d, want 401", rr.Code)
	}
}

func TestLogin_Success(t *testing.T) {
	st := newMockStore()
	hash, _ := auth.HashPassword("s3cr3t!")
	st.users["1"] = &model.User{
		ID:            1,
		Username:      "alice",
		Email:         "alice@example.com",
		EmailVerified: true,
		Approved:      true,
		PasswordHash:  hash,
	}

	h := NewAuthHandler(st)
	body := `{"username":"alice","password":"s3cr3t!"}`
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Login status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rr.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp["ok"] != true {
		t.Errorf("ok = %v, want true", resp["ok"])
	}

	// A session cookie should have been set.
	found := false
	for _, c := range rr.Result().Cookies() {
		if c.Name == "user_session" {
			found = true
		}
	}
	if !found {
		t.Error("expected session cookie to be set")
	}
}

func TestAPILoginIssuesOneDayBearerTokenWithoutCookie(t *testing.T) {
	st := newMockStore()
	hash, _ := auth.HashPassword("s3cr3t!")
	st.users["1"] = &model.User{ID: 1, Username: "alice", Email: "alice@example.com", EmailVerified: true, Approved: true, PasswordHash: hash}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"alice","password":"s3cr3t!"}`))
	rr := httptest.NewRecorder()
	NewAuthHandler(st).Login(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("API login status = %d, want 200: %s", rr.Code, rr.Body.String())
	}
	if cookies := rr.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("API login set cookies: %#v", cookies)
	}
	var response struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(rr.Body).Decode(&response); err != nil {
		t.Fatalf("decode API login response: %v", err)
	}
	if !strings.HasPrefix(response.Data.Token, "usr_") {
		t.Fatalf("token = %q, want usr_ prefix", response.Data.Token)
	}
	if len(st.tokens) != 1 {
		t.Fatalf("stored tokens = %d, want 1", len(st.tokens))
	}
	var stored *model.APIToken
	for _, stored = range st.tokens {
	}
	digest := sha256.Sum256([]byte(response.Data.Token))
	if stored.Token != hex.EncodeToString(digest[:]) || !strings.HasPrefix(stored.Name, "login-") || len(stored.Name) != len("login-")+8 || stored.UserID != "1" || stored.Scope != "read-write" {
		t.Fatalf("unexpected stored token: %#v", stored)
	}
	if stored.ExpiresAt == nil || time.Until(*stored.ExpiresAt) < 23*time.Hour || time.Until(*stored.ExpiresAt) > 24*time.Hour {
		t.Fatalf("token expiry = %v, want approximately 24 hours", stored.ExpiresAt)
	}
}

func TestAPILoginAcceptsEmailAndUserIDIdentifiers(t *testing.T) {
	for _, identifier := range []string{"alice@example.com", "1"} {
		t.Run(identifier, func(t *testing.T) {
			st := newMockStore()
			hash, _ := auth.HashPassword("s3cr3t!")
			st.users["1"] = &model.User{ID: 1, Username: "alice", Email: "alice@example.com", EmailVerified: true, Approved: true, PasswordHash: hash}
			req := httptest.NewRequest(http.MethodPost, "/api/v1/server/auth/login", strings.NewReader(`{"identifier":"`+identifier+`","password":"s3cr3t!"}`))
			rr := httptest.NewRecorder()
			NewAuthHandler(st).Login(rr, req)
			if rr.Code != http.StatusOK || len(st.tokens) != 1 {
				t.Fatalf("login status = %d, stored tokens = %d: %s", rr.Code, len(st.tokens), rr.Body.String())
			}
		})
	}
}

func TestLogin_SessionCreationError(t *testing.T) {
	st := newMockStore()
	hash, _ := auth.HashPassword("pass1234")
	st.users["1"] = &model.User{ID: 1, Username: "bob", PasswordHash: hash, EmailVerified: true, Approved: true}
	st.errCreateSession = errDB

	h := NewAuthHandler(st)
	body := `{"username":"bob","password":"pass1234"}`
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Login(rr, req)

	if rr.Code != http.StatusInternalServerError {
		t.Errorf("Login (session error) status = %d, want 500", rr.Code)
	}
}

func TestLogout_WithCookie(t *testing.T) {
	st := newMockStore()
	st.sessions["sess-abc"] = &model.Session{ID: "sess-abc"}
	h := NewAuthHandler(st)

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	req.AddCookie(&http.Cookie{Name: "user_session", Value: "sess-abc"})
	rr := httptest.NewRecorder()
	h.Logout(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Logout status = %d, want 200", rr.Code)
	}
	// Session should be cleared.
	if _, exists := st.sessions["sess-abc"]; exists {
		t.Error("session should be deleted after logout")
	}
}

func TestLogout_WithoutCookie(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)

	req := httptest.NewRequest(http.MethodPost, "/logout", nil)
	rr := httptest.NewRecorder()
	h.Logout(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("Logout (no cookie) status = %d, want 200", rr.Code)
	}
}

func TestPasswordResetRequest_AlwaysOK(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)

	for _, email := range []string{"exists@example.com", "nobody@example.com"} {
		body := `{"email":"` + email + `"}`
		req := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.PasswordResetRequest(rr, req)

		if rr.Code != http.StatusAccepted {
			t.Errorf("PasswordResetRequest(%q) status = %d, want 202", email, rr.Code)
		}
	}
}

func TestPasswordResetRequestUsesConfiguredTTL(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Username: "reset-user", Email: "exists@example.com", Approved: true, EmailVerified: true}
	h := NewAuthHandler(st)
	h.SetPasswordResetTTL(90 * time.Minute)
	h.SetURLBuilder(func(_ *http.Request, path string) string { return "https://casspeed.test" + path })
	delivered := make(chan string, 1)
	h.SetPasswordResetSender(func(_, resetURL string) error {
		delivered <- resetURL
		return nil
	})

	request := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader(`{"email":"exists@example.com"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	startedAt := time.Now().UTC()
	h.PasswordResetRequest(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("password reset status = %d, want %d", response.Code, http.StatusAccepted)
	}

	select {
	case resetURL := <-delivered:
		if !strings.HasPrefix(resetURL, "https://casspeed.test/server/auth/password/reset/") {
			t.Fatalf("reset URL = %q", resetURL)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("password reset sender was not called")
	}
	if st.passwordResetUserID != "1" || len(st.passwordResetHash) != 64 {
		t.Fatalf("stored reset token metadata = user %q hash %q", st.passwordResetUserID, st.passwordResetHash)
	}
	if st.passwordResetExpiry.Before(startedAt.Add(90*time.Minute)) || st.passwordResetExpiry.After(time.Now().UTC().Add(90*time.Minute)) {
		t.Fatalf("reset token expiry = %s, want approximately 90 minutes after request", st.passwordResetExpiry)
	}
}

func TestUsernameReminderRequestDoesNotRevealAccountExistence(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Username: "known-user", Email: "exists@example.com"}
	h := NewAuthHandler(st)
	delivered := make(chan string, 1)
	h.SetUsernameReminderSender(func(recipient, username string) error {
		delivered <- recipient + ":" + username
		return nil
	})
	for _, email := range []string{"exists@example.com", "nobody@example.com"} {
		request := httptest.NewRequest(http.MethodPost, "/username-forgot", strings.NewReader(`{"email":"`+email+`"}`))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.UsernameReminderRequest(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"ok":true`) {
			t.Fatalf("email %q response = %d %s", email, response.Code, response.Body.String())
		}
	}
	select {
	case got := <-delivered:
		if got != "exists@example.com:known-user" {
			t.Fatalf("username reminder delivery = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("username reminder email was not delivered")
	}
}

func TestUsernameReminderRequestRejectsUnknownAndTrailingJSON(t *testing.T) {
	h := NewAuthHandler(newMockStore())
	for _, body := range []string{`{"email":"user@example.test","extra":true}`, `{"email":"user@example.test"}{}`, `{"email":"user@example.test"} trailing`} {
		request := httptest.NewRequest(http.MethodPost, "/username-forgot", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.UsernameReminderRequest(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("body %q status = %d, want %d", body, response.Code, http.StatusBadRequest)
		}
	}
}

func TestPasswordResetRequest_InvalidJSON(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)

	req := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader("{bad"))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.PasswordResetRequest(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", rr.Code)
	}
}

func TestPasswordResetRequestAcceptsUsernameAndRequiresVerifiedAccount(t *testing.T) {
	st := newMockStore()
	st.users["1"] = &model.User{ID: 1, Username: "reset-user", Email: "exists@example.com", Approved: true, EmailVerified: true}
	st.users["2"] = &model.User{ID: 2, Username: "unverified-user", Email: "unverified@example.com", Approved: true}
	h := NewAuthHandler(st)
	h.SetURLBuilder(func(_ *http.Request, path string) string { return "https://casspeed.test" + path })
	delivered := make(chan string, 2)
	h.SetPasswordResetSender(func(recipient, _ string) error {
		delivered <- recipient
		return nil
	})

	for _, test := range []struct {
		body      string
		wantEmail string
	}{
		{body: `{"username":"reset-user"}`, wantEmail: "exists@example.com"},
		{body: `{"email":"exists@example.com"}`, wantEmail: "exists@example.com"},
	} {
		request := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader(test.body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.PasswordResetRequest(response, request)
		if response.Code != http.StatusAccepted {
			t.Fatalf("request %s status = %d, want %d", test.body, response.Code, http.StatusAccepted)
		}
		select {
		case got := <-delivered:
			if got != test.wantEmail {
				t.Fatalf("reset email recipient = %q, want %q", got, test.wantEmail)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("verified account reset email was not sent")
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader(`{"email":"unverified@example.com"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.PasswordResetRequest(response, request)
	if response.Code != http.StatusAccepted {
		t.Fatalf("unverified request status = %d, want %d", response.Code, http.StatusAccepted)
	}
	select {
	case got := <-delivered:
		t.Fatalf("unexpected reset email to %q", got)
	case <-time.After(25 * time.Millisecond):
	}
}

func TestPasswordResetRequestRejectsInvalidIdentifierShapes(t *testing.T) {
	h := NewAuthHandler(newMockStore())
	for _, body := range []string{
		`{}`, `{"email":"user@example.test","username":"user"}`, `{"email":"user@example.test","extra":true}`,
		`{"email":"user@example.test"}{}`, `{"email":"user@example.test"} trailing`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/password-reset", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		h.PasswordResetRequest(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("body %q status = %d, want %d", body, response.Code, http.StatusBadRequest)
		}
	}
}

func TestPasswordRecoveryBrowserPages(t *testing.T) {
	st := newMockStore()
	h := NewAuthHandler(st)
	for _, page := range []struct {
		name string
		run  func(http.ResponseWriter, *http.Request)
	}{
		{name: "forgot", run: h.PasswordForgotPage},
		{name: "reset", run: h.PasswordResetPage},
	} {
		t.Run(page.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			if page.name == "reset" {
				routeContext := chi.NewRouteContext()
				routeContext.URLParams.Add("token", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
				request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
			}
			page.run(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", recorder.Code)
			}
			if recorder.Header().Get("Cache-Control") != "no-store" || recorder.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
				t.Fatalf("sensitive form headers missing: %v", recorder.Header())
			}
			for _, expected := range []string{"<main id=\"main-content\"", "<h1", "<form", "method=\"post\"", "<label for=\"field\">"} {
				if !strings.Contains(recorder.Body.String(), expected) {
					t.Errorf("page does not contain %q", expected)
				}
			}
			if page.name == "reset" {
				if st.passwordResetChecks != 1 {
					t.Fatalf("GET checked token %d times, want once", st.passwordResetChecks)
				}
				if !strings.Contains(recorder.Body.String(), "/server/auth/password/reset/0123456789abcdef") {
					t.Fatalf("reset form action does not keep token in the path: %s", recorder.Body.String())
				}
			}
		})
	}
}

func TestPasswordResetCompleteBrowserUsesPostRedirectGet(t *testing.T) {
	st := newMockStore()
	st.passwordResetComplete = true
	h := NewAuthHandler(st)
	h.SetPasswordValidator(func(string) error { return nil })
	token := strings.Repeat("a", 64)
	form := url.Values{"password": {"valid-password"}, "csrf_token": {"csrf-value"}}
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/auth/password/reset/"+token, strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: "casspeed_preferences_csrf", Value: "csrf-value"})
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("token", token)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	h.PasswordResetComplete(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("password reset completion status = %d, want %d: %s", response.Code, http.StatusSeeOther, response.Body.String())
	}
	if response.Header().Get("Location") != "/server/auth/login?password_reset=complete" || strings.Contains(response.Header().Get("Location"), token) {
		t.Fatalf("password reset completion location = %q", response.Header().Get("Location"))
	}
	if response.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("password reset completion referrer policy = %q", response.Header().Get("Referrer-Policy"))
	}
}

func TestPasswordResetRequest_BrowserFormRequiresSameOrigin(t *testing.T) {
	h := NewAuthHandler(newMockStore())
	request := httptest.NewRequest(http.MethodPost, "http://example.test/password-reset", strings.NewReader("email=person%40example.test&csrf_token=csrf-value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://example.test")
	request.AddCookie(&http.Cookie{Name: "casspeed_preferences_csrf", Value: "csrf-value"})
	recorder := httptest.NewRecorder()
	h.PasswordResetRequest(recorder, request)
	if recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/server/auth/password/forgot?submitted=1" {
		t.Fatalf("same-origin form status = %d, location = %q", recorder.Code, recorder.Header().Get("Location"))
	}
	request = httptest.NewRequest(http.MethodPost, "http://example.test/password-reset", strings.NewReader("email=person%40example.test"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	h.PasswordResetRequest(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("missing-origin form status = %d, want 403", recorder.Code)
	}
}

func TestUsernameReminderBrowserFormUsesPostRedirectGet(t *testing.T) {
	h := NewAuthHandler(newMockStore())
	request := httptest.NewRequest(http.MethodPost, "https://example.test/server/auth/username/forgot", strings.NewReader("email=person%40example.test&csrf_token=csrf-value"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "https://example.test")
	request.AddCookie(&http.Cookie{Name: "casspeed_preferences_csrf", Value: "csrf-value"})
	response := httptest.NewRecorder()
	h.UsernameReminderRequest(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/auth/username/forgot?submitted=1" {
		t.Fatalf("username reminder form status = %d, location = %q", response.Code, response.Header().Get("Location"))
	}
}

// ---- UserHandler --------------------------------------------------------

func TestRegister_InvalidJSON(t *testing.T) {
	st := newMockStore()
	h := NewUserHandler(st)

	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader("{bad"))
	rr := httptest.NewRecorder()
	h.Register(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Register (bad JSON) status = %d, want 400", rr.Code)
	}
}

func TestRegister_InvalidUsername(t *testing.T) {
	st := newMockStore()
	h := NewUserHandler(st)

	body := `{"username":"ab","email":"ok@x.com","password":"password123"}`
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Register(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Register (short username) status = %d, want 400", rr.Code)
	}
}

func TestRegister_InvalidEmail(t *testing.T) {
	st := newMockStore()
	h := NewUserHandler(st)

	body := `{"username":"alice","email":"notanemail","password":"password123"}`
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Register(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Register (bad email) status = %d, want 400", rr.Code)
	}
}

func TestRegister_ShortPassword(t *testing.T) {
	st := newMockStore()
	h := NewUserHandler(st)

	body := `{"username":"alice","email":"a@b.com","password":"short"}`
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Register(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Errorf("Register (short password) status = %d, want 400", rr.Code)
	}
}

func TestRegister_Success(t *testing.T) {
	st := newMockStore()
	h := NewUserHandler(st)

	body := `{"username":"charlie","email":"charlie@example.com","password":"password123"}`
	req := httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body))
	rr := httptest.NewRecorder()
	h.Register(rr, req)

	if rr.Code != http.StatusOK && rr.Code != http.StatusCreated {
		t.Errorf("Register status = %d, want 200 or 201; body: %s", rr.Code, rr.Body.String())
	}
}
