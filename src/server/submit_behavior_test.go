package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSubmitGuardKeyIncludesIdentityMethodPathAndBody(t *testing.T) {
	base := httptest.NewRequest(http.MethodPost, "/save?tab=account", strings.NewReader("value=one"))
	key := submitGuardKey(base, []byte("value=one"), "session\x00one")
	for name, request := range map[string]*http.Request{
		"identity": httptest.NewRequest(http.MethodPost, "/save?tab=account", nil),
		"method":   httptest.NewRequest(http.MethodPut, "/save?tab=account", nil),
		"path":     httptest.NewRequest(http.MethodPost, "/other?tab=account", nil),
	} {
		identity := "session\x00one"
		body := []byte("value=one")
		if name == "identity" {
			identity = "session\x00two"
		}
		if name == "body" {
			body = []byte("value=two")
		}
		if submitGuardKey(request, body, identity) == key {
			t.Errorf("guard key did not change for %s", name)
		}
	}
	otherBody := httptest.NewRequest(http.MethodPost, "/save?tab=account", nil)
	if submitGuardKey(otherBody, []byte("value=two"), "session\x00one") == key {
		t.Fatal("guard key did not change when the body changed")
	}
	otherQuery := httptest.NewRequest(http.MethodPost, "/save?tab=security", nil)
	if submitGuardKey(otherQuery, []byte("value=one"), "session\x00one") == key {
		t.Fatal("guard key did not change when the request path changed")
	}
}

func TestSubmitGuardIdentityUsesOwnerAndSessionCookies(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/save", nil)
	request.RemoteAddr = "192.0.2.5:1234"
	if got := server.submitGuardIdentity(request); got != "ip\x00192.0.2.5" {
		t.Fatalf("anonymous identity = %q", got)
	}
	request.AddCookie(&http.Cookie{Name: "casspeed_owner", Value: "owner-token"})
	if got := server.submitGuardIdentity(request); got != "casspeed_owner\x00owner-token" {
		t.Fatalf("owner identity = %q", got)
	}
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "user-session"})
	if got := server.submitGuardIdentity(request); got != "user_session\x00user-session" {
		t.Fatalf("session identity = %q", got)
	}
}

func TestSubmitGuardDuplicateWaitsAndReceivesSameResponse(t *testing.T) {
	server := &Server{}
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	handler := server.submitIdempotencyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "value=one" {
			t.Errorf("downstream request body = %q, error = %v", body, err)
		}
		close(started)
		<-release
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Add("X-Result", "saved")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = w.Write([]byte("same response"))
	}))
	request := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/save?tab=account", strings.NewReader("value=one"))
		r.RemoteAddr = "192.0.2.10:1234"
		handler.ServeHTTP(response, r)
		return response
	}
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { firstDone <- request() }()
	<-started
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() { secondDone <- request() }()
	select {
	case response := <-secondDone:
		t.Fatalf("duplicate returned before the first action completed: %d %q", response.Code, response.Body.String())
	case <-time.After(25 * time.Millisecond):
	}
	close(release)
	first, second := <-firstDone, <-secondDone
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if response.Code != http.StatusSeeOther || response.Body.String() != "same response" || response.Header().Get("X-Result") != "saved" {
			t.Fatalf("duplicate response = %d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("action ran %d times, want once", calls.Load())
	}
}

func TestSubmitGuardDropsCompletedKeyAfterFiveSeconds(t *testing.T) {
	server := &Server{}
	var calls atomic.Int32
	handler := server.submitIdempotencyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	request := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("value=one"))
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, request)
	keyRequest := httptest.NewRequest(http.MethodPost, "/save", nil)
	key := submitGuardKey(keyRequest, []byte("value=one"), server.submitGuardIdentity(keyRequest))
	server.submitMu.Lock()
	entry := server.submitGuard[key]
	if entry == nil {
		server.submitMu.Unlock()
		t.Fatal("completed submission was not retained for duplicate requests")
	}
	entry.expiresAt = time.Now().Add(-time.Second)
	server.submitMu.Unlock()
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, httptest.NewRequest(http.MethodPost, "/save", strings.NewReader("value=one")))
	if calls.Load() != 2 || second.Body.String() != "ok" {
		t.Fatalf("expired guard calls=%d response=%q", calls.Load(), second.Body.String())
	}
}

func TestSubmitGuardDoesNotWrapNonPostRequests(t *testing.T) {
	server := &Server{}
	calls := 0
	handler := server.submitIdempotencyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(r.Method))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/page", nil))
	if calls != 1 || response.Body.String() != http.MethodGet {
		t.Fatalf("GET calls=%d response=%q", calls, response.Body.String())
	}
}
