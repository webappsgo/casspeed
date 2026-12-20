package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"
)

func TestAdminInviteAPICreatesAndCompletesSingleUseInvitation(t *testing.T) {
	server := newRouteDriftServer(t)
	create := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/admins/invite", strings.NewReader(`{"expires_at":null,"max_uses":1}`))
	create.Header.Set("Content-Type", "application/json")
	created := httptest.NewRecorder()
	server.handleAdminInvitesAPI(created, create)
	if created.Code != http.StatusCreated {
		t.Fatalf("create invite = %d: %s", created.Code, created.Body.String())
	}
	var createPayload struct {
		Data struct {
			Link string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createPayload); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(strings.TrimRight(createPayload.Data.Link, "/"), "/")
	code := parts[len(parts)-1]
	if len(code) != 64 {
		t.Fatalf("invite code length = %d, want 64", len(code))
	}
	withToken := func(method, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "/api/v1/server/auth/invite/server/"+code, strings.NewReader(body))
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("token", code)
		request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		server.handleAdminInviteAcceptanceAPI(response, request)
		return response
	}
	if response := withToken(http.MethodGet, ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"valid":true`) {
		t.Fatalf("invite lookup = %d: %s", response.Code, response.Body.String())
	}
	acceptBody := `{"username":"new-admin","email":"new-admin@example.test","password":"Correct-Horse-Battery9!"}`
	if err := server.Store.CreateAdmin(context.Background(), &model.Admin{Username: "existing-admin", Email: "existing@example.test", Password: "hash", Role: "admin", Enabled: true}); err != nil {
		t.Fatalf("create existing administrator: %v", err)
	}
	duplicate := withToken(http.MethodPost, `{"username":"existing-admin","email":"new-admin@example.test","password":"Correct-Horse-Battery9!"}`)
	if duplicate.Code != http.StatusConflict || !strings.Contains(duplicate.Body.String(), "ADMIN_ALREADY_EXISTS") {
		t.Fatalf("duplicate administrator response = %d: %s", duplicate.Code, duplicate.Body.String())
	}
	accepted := withToken(http.MethodPost, acceptBody)
	if accepted.Code != http.StatusCreated || strings.Contains(accepted.Body.String(), `"api_token"`) || !strings.Contains(accepted.Body.String(), `"status":"active"`) {
		t.Fatalf("invite acceptance = %d: %s", accepted.Code, accepted.Body.String())
	}
	account, err := server.Store.GetAdminByUsername(context.Background(), "new-admin")
	if err != nil || account == nil || !account.Enabled {
		t.Fatalf("created admin = %+v, err=%v", account, err)
	}
	if response := withToken(http.MethodPost, acceptBody); response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "INVALID_INVITE") {
		t.Fatalf("reused single-use invitation returned %d", response.Code)
	}
}

func TestNoJavaScriptAdminInviteAcceptanceDoesNotEchoCredentials(t *testing.T) {
	server := newRouteDriftServer(t)
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/admins/invite", nil)
	created, err := server.createAdminInvite(request, "", "1h", 1)
	if err != nil {
		t.Fatalf("create administrator invitation: %v", err)
	}
	code := created.Link[strings.LastIndex(created.Link, "/")+1:]
	withCode := func(method string, body *strings.Reader) *http.Request {
		t.Helper()
		path := "/server/auth/invite/server/" + code
		var request *http.Request
		if body == nil {
			request = httptest.NewRequest(method, "http://casspeed.test"+path, nil)
		} else {
			request = httptest.NewRequest(method, "http://casspeed.test"+path, body)
		}
		routeContext := chi.NewRouteContext()
		routeContext.URLParams.Add("token", code)
		return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	}

	page := httptest.NewRecorder()
	server.handleAdminInviteAcceptance(page, withCode(http.MethodGet, nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `method="post"`) || strings.Contains(page.Body.String(), `totp_pending`) || strings.Contains(page.Body.String(), `adm_`) {
		t.Fatalf("invite page response = %d: %s", page.Code, page.Body.String())
	}
	document, err := html.Parse(strings.NewReader(page.Body.String()))
	if err != nil {
		t.Fatalf("parse invite form: %v", err)
	}
	csrf := adminInviteFormValue(document, "csrf_token")
	if csrf == "" {
		t.Fatal("invite form is missing CSRF token")
	}
	postValues := url.Values{
		"csrf_token": {csrf}, "username": {"new-admin"}, "email": {"new-admin@example.test"},
		"password": {"Correct-Horse-Battery9!"}, "confirm_password": {"Correct-Horse-Battery9!"},
	}
	post := withCode(http.MethodPost, strings.NewReader(postValues.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	for _, cookie := range page.Result().Cookies() {
		post.AddCookie(cookie)
	}
	accepted := httptest.NewRecorder()
	server.handleAdminInviteAcceptance(accepted, post)
	if accepted.Code != http.StatusSeeOther || accepted.Header().Get("Location") != "/server/auth/login?registered=1" || strings.Contains(accepted.Body.String(), "Correct-Horse") || strings.Contains(accepted.Body.String(), "adm_") {
		t.Fatalf("invite acceptance response = %d: %s", accepted.Code, accepted.Body.String())
	}
	if !strings.Contains(accepted.Header().Get("Cache-Control"), "no-store") || accepted.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("one-time credential response headers = %#v", accepted.Header())
	}
	account, err := server.Store.GetAdminByUsername(t.Context(), "new-admin")
	if err != nil || account == nil || !account.Enabled {
		t.Fatalf("invited administrator = %#v, %v", account, err)
	}
	if !account.MustChangePassword {
		t.Fatal("invited administrator was not required to change the temporary password")
	}
	reused := httptest.NewRecorder()
	server.handleAdminInviteAcceptance(reused, withCode(http.MethodGet, nil))
	if reused.Code != http.StatusNotFound {
		t.Fatalf("single-use invite GET after completion = %d", reused.Code)
	}
}

func adminInviteFormValue(document *html.Node, name string) string {
	var value string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" {
			inputName, inputValue := "", ""
			for _, attribute := range node.Attr {
				if attribute.Key == "name" {
					inputName = attribute.Val
				}
				if attribute.Key == "value" {
					inputValue = attribute.Val
				}
			}
			if inputName == name {
				value = inputValue
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	return value
}

func TestAdminInviteAPIBoundsRequestsAndRejectsInvalidInvites(t *testing.T) {
	server := newRouteDriftServer(t)
	for _, body := range []string{`{`, `{"username_hint":"admin"}`, `{"expires_in":"soon"}`, `{"max_uses":-1}`, `{"unexpected":true}`} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/admins/invite", strings.NewReader(body))
		response := httptest.NewRecorder()
		server.handleAdminInvitesAPI(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("invalid invite request %s returned %d", body, response.Code)
		}
	}
	method := httptest.NewRecorder()
	server.handleAdminInvitesAPI(method, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/admins/invite", nil))
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("unsupported invite method = %d Allow=%q", method.Code, method.Header().Get("Allow"))
	}
	missing := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/auth/invite/server/"+strings.Repeat("a", 64), nil)
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("token", strings.Repeat("a", 64))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
	server.handleAdminInviteAcceptanceAPI(missing, request)
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "INVALID_INVITE") {
		t.Fatalf("missing invite response = %d: %s", missing.Code, missing.Body.String())
	}
}

func TestAdminInviteAPIRoutesAreOwnerScopedAndPluralForHistory(t *testing.T) {
	server := newRouteDriftServer(t)
	request := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer adm_0123456789abcdefghijklmnopqrstuv")
		response := httptest.NewRecorder()
		server.Router.ServeHTTP(response, req)
		return response
	}
	if response := request(http.MethodPost, "/api/v1/server/administration/admins/invite", `{"max_uses":1}`); response.Code != http.StatusCreated {
		t.Fatalf("singular invite API route = %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodGet, "/api/v1/server/administration/admins/invites", ""); response.Code != http.StatusOK || strings.Contains(response.Body.String(), "invite_url") || strings.Contains(response.Body.String(), "code_hash") {
		t.Fatalf("owner invite list = %d: %s", response.Code, response.Body.String())
	}
	var listed struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.Unmarshal(request(http.MethodGet, "/api/v1/server/administration/admins/invites", "").Body.Bytes(), &listed); err != nil || len(listed.Data) != 1 {
		t.Fatalf("owner invite metadata = %#v, err=%v", listed, err)
	}
	id := int(listed.Data[0]["id"].(float64))
	if response := request(http.MethodDelete, "/api/v1/server/administration/admins/invites/"+strconv.Itoa(id), ""); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"revoked"`) {
		t.Fatalf("owner invite revoke = %d: %s", response.Code, response.Body.String())
	}
	if response := request(http.MethodDelete, "/api/v1/server/administration/admins/invites/"+strconv.Itoa(id), ""); response.Code != http.StatusNotFound {
		t.Fatalf("repeat invite revoke = %d: %s", response.Code, response.Body.String())
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		response := request(method, "/server/administration/admins/invite", "")
		if response.Code == http.StatusNotFound {
			t.Fatalf("web invite history route %s returned 404", method)
		}
	}
	if response := request(http.MethodPost, "/server/administration/admins/invites/1/revoke", ""); response.Code == http.StatusNotFound {
		t.Fatalf("web invite revoke route returned 404")
	}
}

func TestAdminInviteHistoryPageAndCSRFRevoke(t *testing.T) {
	server := newRouteDriftServer(t)
	identity := apiTokenIdentity{ID: "admin-1", Owner: "admin:1", Admin: true}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/admins/invite", nil)
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, identity))
	created, err := server.createAdminInvite(request, "", "1h", 2)
	if err != nil {
		t.Fatalf("create admin invite: %v", err)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/administration/admins/invite", nil)
	pageRequest = pageRequest.WithContext(context.WithValue(pageRequest.Context(), apiTokenContextKey{}, identity))
	page := httptest.NewRecorder()
	server.handleAdminInvitesPage(page, pageRequest)
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), fmt.Sprintf("<td>%d</td>", created.ID)) || !strings.Contains(page.Body.String(), "active") {
		t.Fatalf("admin invite history page = %d: %s", page.Code, page.Body.String())
	}
	csrf := ""
	for _, cookie := range page.Result().Cookies() {
		if cookie.Name == preferenceCSRFCookie {
			csrf = cookie.Value
		}
	}
	if csrf == "" {
		t.Fatal("admin invite history did not issue CSRF cookie")
	}
	values := url.Values{"csrf_token": {csrf}}
	revokeRequest := httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/admins/invites/"+strconv.FormatInt(created.ID, 10)+"/revoke", strings.NewReader(values.Encode()))
	revokeRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRequest.Header.Set("Origin", "http://casspeed.test")
	revokeRequest.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	revokeRequest = revokeRequest.WithContext(context.WithValue(revokeRequest.Context(), apiTokenContextKey{}, identity))
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", strconv.FormatInt(created.ID, 10))
	revokeRequest = revokeRequest.WithContext(context.WithValue(revokeRequest.Context(), chi.RouteCtxKey, routeContext))
	response := httptest.NewRecorder()
	server.handleRevokeAdminInvitePage(response, revokeRequest)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/admins/invite" {
		t.Fatalf("admin invite revoke page = %d Location=%q: %s", response.Code, response.Header().Get("Location"), response.Body.String())
	}
	listed, err := server.Store.(store.AdminInviteStore).ListAdminInvites(context.Background(), 1, time.Now())
	if err != nil || len(listed) != 1 || listed[0].Status != "revoked" || listed[0].RevokedAt == nil {
		t.Fatalf("retained revoked invite = %#v, err=%v", listed, err)
	}
}
