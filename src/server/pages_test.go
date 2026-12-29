package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/i2p"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/service"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/tor"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/html"
)

func TestPublicErrorPagesUseThemedShellForAllRequiredStatuses(t *testing.T) {
	for _, test := range []struct {
		status int
		path   string
	}{{http.StatusBadRequest, "/server/example/missing"}, {http.StatusUnauthorized, "/server/example/missing"}, {http.StatusForbidden, "/server/example/missing"}, {http.StatusNotFound, "/server/example/missing"}, {http.StatusInternalServerError, "/server/example/missing"}, {http.StatusBadGateway, "/server/example/missing"}, {http.StatusServiceUnavailable, "/server/example/missing"}, {http.StatusNotFound, "/server/administration/missing"}} {
		t.Run(http.StatusText(test.status)+" "+test.path, func(t *testing.T) {
			server := minimalServer()
			handler := server.publicErrorShellMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "internal detail that must not be shown", test.status)
			}))
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, test.path, nil)
			request.Header.Set("Accept", "text/html")
			handler.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d", response.Code, test.status)
			}
			body := response.Body.String()
			if !strings.Contains(body, "<html") || !strings.Contains(body, "<nav") || strings.Contains(body, "internal detail") || strings.Contains(body, "errors.http_") {
				t.Fatalf("error response was not themed/safe: %s", body)
			}
			document, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatalf("parse themed error HTML: %v", err)
			}
			assertPageShellStructure(t, document, body)
		})
	}
}

func TestAdminUpdatesPageShowsStatus(t *testing.T) {
	server := minimalServer()
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	server.version = "1.2.3"
	get := httptest.NewRecorder()
	server.handleAdminUpdatesPage(get, httptest.NewRequest(http.MethodGet, "/server/administration/updates", nil).WithContext(context.Background()))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), "Update management") || !strings.Contains(get.Body.String(), "1.2.3") || !strings.Contains(get.Body.String(), "Check for updates") {
		t.Fatalf("GET status/body = %d/%s", get.Code, get.Body.String())
	}
}

func TestAdminNetworkPageLinksConfiguredNetworkSections(t *testing.T) {
	server := minimalServer()
	server.AdminHandler = admin.NewHandler(nil)
	server.AdminHandler.ConfigureChrome(nil, nil)
	response := httptest.NewRecorder()
	server.handleAdminNetworkPage(response, httptest.NewRequest(http.MethodGet, "/server/administration/network", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status/body = %d/%s", response.Code, response.Body.String())
	}
	for _, path := range []string{"/server/administration/network/tor", "/server/administration/network/i2p", "/server/administration/network/geoip", "/server/administration/network/blocklists"} {
		if !strings.Contains(response.Body.String(), path) {
			t.Errorf("network overview is missing link %s", path)
		}
	}
}

func TestPrivateSpeedTestPageRequiresOwnerAndStaysPrivate(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	secret := []byte(strings.Repeat("s", 32))
	hash := sha256.Sum256(secret)
	test := &model.SpeedTest{ID: "private-test", Timestamp: time.Now().UTC(), DownloadMbps: 125.5, UploadMbps: 40.25, PingMs: 8, JitterMs: 1.2, PacketLoss: 0, OwnerTokenHash: hex.EncodeToString(hash[:]), ClientIPHash: "private-ip-hash", UserAgent: "private-agent"}
	if err := st.CreateSpeedTest(context.Background(), test); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.Handler = handlerForPages(st)

	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/speed-tests/private-test", nil)
	request.AddCookie(&http.Cookie{Name: "casspeed_owner", Value: base64.RawURLEncoding.EncodeToString(secret)})
	request = withSpeedTestRouteID(request, test.ID)
	response := httptest.NewRecorder()
	s.handleSpeedTestPage(response, request)
	if response.Code != http.StatusOK || response.Header().Get("X-Robots-Tag") != "noindex, nofollow" {
		t.Fatalf("owner page response = %d headers=%v", response.Code, response.Header())
	}
	for _, expected := range []string{"Download", "125.50", "This result is private", "Create share link"} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("private page is missing %q", expected)
		}
	}
	for _, privateValue := range []string{"private-ip-hash", "private-agent"} {
		if strings.Contains(response.Body.String(), privateValue) {
			t.Errorf("private page exposed %q", privateValue)
		}
	}

	anonymous := httptest.NewRequest(http.MethodGet, "http://casspeed.test/speed-tests/private-test", nil)
	anonymous = withSpeedTestRouteID(anonymous, test.ID)
	denied := httptest.NewRecorder()
	s.handleSpeedTestPage(denied, anonymous)
	if denied.Code != http.StatusNotFound {
		t.Fatalf("anonymous private page status = %d, want 404", denied.Code)
	}
}

func TestHelpPageRegistryDrivesHubAndAPI(t *testing.T) {
	s := minimalServer()
	if pages := registeredPagesForHub("/server/help", s); len(pages) != 1 || pages[0].Path != "/server/help/mcp" || pages[0].DescriptionKey == "" || pages[0].Enabled == nil || !pages[0].Enabled(s) {
		t.Fatalf("registered help pages = %#v", pages)
	}

	hub := httptest.NewRecorder()
	s.handlePublicPage(hub, httptest.NewRequest(http.MethodGet, "/server/help", nil))
	if hub.Code != http.StatusOK || !strings.Contains(hub.Body.String(), `class="hub-link" href="/server/help/mcp"`) || !strings.Contains(hub.Body.String(), `class="hub-desc">Connect an MCP client with a dedicated API bearer token.`) {
		t.Fatalf("help hub did not render its registered page: status=%d body=%s", hub.Code, hub.Body.String())
	}

	api := httptest.NewRecorder()
	s.handlePublicPageAPI(api, httptest.NewRequest(http.MethodGet, "/api/v1/server/help", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"path":"/server/help/mcp"`) || !strings.Contains(api.Body.String(), `"description":"Connect an MCP client with a dedicated API bearer token."`) {
		t.Fatalf("help API did not return the registry: status=%d body=%s", api.Code, api.Body.String())
	}
}

func TestPageRegistryIncludesPublicUserAndAdminPages(t *testing.T) {
	s := newRouteDriftServer(t)
	pages := s.PageRegistry()
	if len(pages) <= len(publicPageRegistry) {
		t.Fatalf("global page registry has %d entries; want public, user, and admin routes", len(pages))
	}

	seen := make(map[string]struct{}, len(pages))
	audiences := make(map[string]int)
	for _, page := range pages {
		if _, exists := seen[page.Path]; exists {
			t.Errorf("duplicate page registry path %q", page.Path)
		}
		seen[page.Path] = struct{}{}
		if page.RouteSummary == "" {
			t.Errorf("page %q has no route summary", page.Path)
		}
		audiences[page.Audience]++
	}
	for _, audience := range []string{"public", "user", "admin"} {
		if audiences[audience] == 0 {
			t.Errorf("page registry has no %s pages", audience)
		}
	}
	for _, page := range publicPageRegistry {
		if _, exists := seen[page.Path]; !exists {
			t.Errorf("public metadata page %q is missing from the global registry", page.Path)
		}
	}
}

func TestPublicPageRegistryOmitsDisabledHubPages(t *testing.T) {
	server := minimalServer()
	registry := []registeredPublicPage{{
		Path: "/server/help/optional", Hub: "/server/help", TitleKey: "page_titles.help",
		DescriptionKey: "page_leads.help", Order: 1, Enabled: func(*Server) bool { return false },
	}}
	if pages := pagesForHub(registry, "/server/help", server); len(pages) != 0 {
		t.Fatalf("disabled pages appeared in hub: %#v", pages)
	}
}

func TestRegisteredPublicPagesConformToSharedShell(t *testing.T) {
	setupComplete := admin.IsSetupComplete()
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(setupComplete) })
	s := newRouteDriftServer(t)
	s.Config.Server.PublicOrigin = "https://casspeed.test"
	admin.SetSetupComplete(true)
	s.Config.Server.Auth.LDAP = config.LDAPAuthConfig{Enabled: true, Providers: []config.LDAPProviderConfig{{Enabled: true, Name: "shell-provider", DisplayName: "Shell LDAP", Server: "ldap.example.test", BaseDN: "dc=example,dc=test", UserFilter: "(uid={username})", TLSMode: "starttls", TLSVerify: true, ConnectTimeout: "5s", RequestTimeout: "10s"}}}
	owner := &model.User{Username: "shell-owner", Email: "shell-owner@example.test", CreatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateSession(t.Context(), &model.Session{ID: "shell-owner-session", UserID: model.UserIDString(owner.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	speedTest := &model.SpeedTest{ID: "shell-test", ShareCode: "shell-share", UserID: model.UserIDString(owner.ID), Timestamp: time.Now().UTC(), DownloadMbps: 25, UploadMbps: 10}
	if err := s.Store.CreateSpeedTest(t.Context(), speedTest); err != nil {
		t.Fatalf("create speed test page fixture: %v", err)
	}
	activationLink, err := s.createAdminUser(httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/users", nil), "shell-activation", "shell-activation@example.test")
	if err != nil {
		t.Fatalf("create activation page fixture: %v", err)
	}
	activationToken := activationLink[strings.LastIndex(activationLink, "/")+1:]
	userInviteLink, _, err := s.createUserInvite(httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/users/invites", nil), "shell-invitee", "user", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create user invite page fixture: %v", err)
	}
	userInviteToken := userInviteLink[strings.LastIndex(userInviteLink, "/")+1:]
	adminInvite, err := s.createAdminInvite(httptest.NewRequest(http.MethodPost, "http://casspeed.test/server/administration/admins/invites", nil), "", "1h", 1)
	if err != nil {
		t.Fatalf("create admin invite page fixture: %v", err)
	}
	adminInviteToken := adminInvite.Link[strings.LastIndex(adminInvite.Link, "/")+1:]
	resetToken := strings.Repeat("a", 64)
	resetHash := sha256.Sum256([]byte(resetToken))
	resetStore, ok := s.Store.(interface {
		CreatePasswordResetToken(context.Context, string, string, time.Time) error
	})
	if !ok {
		t.Fatal("password reset store is unavailable")
	}
	if err := resetStore.CreatePasswordResetToken(t.Context(), model.UserIDString(owner.ID), hex.EncodeToString(resetHash[:]), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create reset page fixture: %v", err)
	}
	verificationToken := strings.Repeat("v", 64)
	verificationHash := sha256.Sum256([]byte(verificationToken))
	verificationStore, ok := s.Store.(store.EmailVerificationStore)
	if !ok {
		t.Fatal("email verification store is unavailable")
	}
	if err := verificationStore.CreateEmailVerification(t.Context(), model.UserIDString(owner.ID), hex.EncodeToString(verificationHash[:]), time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create verification page fixture: %v", err)
	}
	statusToken := strings.Repeat("s", 64)
	statusHash := sha256.Sum256([]byte(statusToken))
	reportStore, ok := s.Store.(interface {
		CreateSecurityReport(context.Context, store.SecurityReportRecord) error
	})
	if !ok {
		t.Fatal("security report store is unavailable")
	}
	now := time.Now().UTC()
	if err := reportStore.CreateSecurityReport(t.Context(), store.SecurityReportRecord{TrackingID: "shell-tracking", IDWindow: now.Unix() / securityIDWindowSeconds, Severity: "low", Component: "page test", Status: "received", BodyEnc: []byte("encrypted"), BodyAlg: "test", ContactEnc: []byte("encrypted"), TokenHash: hex.EncodeToString(statusHash[:]), CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("create security status page fixture: %v", err)
	}
	externalCookies := externalUsernamePageCookies(t, s)
	for _, page := range s.PageRegistry() {
		if page.Audience != "public" || page.Enabled != nil && !page.Enabled(s) {
			continue
		}
		t.Run(page.Path, func(t *testing.T) {
			token := "invalid-token"
			switch {
			case strings.Contains(page.Path, "/auth/activate/"):
				token = activationToken
			case strings.Contains(page.Path, "/auth/invite/user/"):
				token = userInviteToken
			case strings.Contains(page.Path, "/auth/invite/server/"):
				token = adminInviteToken
			case strings.Contains(page.Path, "/auth/password/reset/"):
				token = resetToken
			case strings.Contains(page.Path, "/auth/verify/"):
				token = verificationToken
			}
			pageID := "1"
			if page.Path == "/speed-tests/{id}" {
				pageID = speedTest.ID
			}
			path := strings.NewReplacer(
				"{username}", owner.Username,
				"{id}", pageID,
				"{code}", speedTest.ShareCode,
				"{provider}", "shell-provider",
				"{token}", token,
				"{tracking_id}", "shell-tracking",
			).Replace(page.Path)
			request := httptest.NewRequest(http.MethodGet, path, nil)
			if page.Path == "/server/security/report/{tracking_id}" {
				request.URL.RawQuery = "token=" + statusToken
			}
			request.Header.Set("Accept", "text/html")
			request.RemoteAddr = net.JoinHostPort("1.1.1.1", "43210")
			if strings.Contains(page.Path, "/speed-tests/") {
				request.AddCookie(&http.Cookie{Name: "user_session", Value: "shell-owner-session"})
			}
			if page.Path == "/server/auth/external/username" {
				for _, cookie := range externalCookies {
					request.AddCookie(cookie)
				}
			}
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK || !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("page response = %d %q", response.Code, response.Header().Get("Content-Type"))
			}
			document, err := html.Parse(strings.NewReader(body))
			if err != nil {
				t.Fatalf("parse page HTML: %v", err)
			}
			assertPageShellStructure(t, document, body)
			mainCount, headingCount := 0, 0
			var focusable []string
			var walk func(*html.Node, bool)
			walk = func(node *html.Node, inTableWrapper bool) {
				if node.Type == html.ElementNode {
					attrs := make(map[string]string)
					for _, attr := range node.Attr {
						attrs[strings.ToLower(attr.Key)] = attr.Val
						if strings.EqualFold(attr.Key, "style") || strings.HasPrefix(strings.ToLower(attr.Key), "on") {
							t.Errorf("forbidden inline attribute %q on <%s>", attr.Key, node.Data)
						}
					}
					switch node.Data {
					case "main":
						mainCount++
					case "h1":
						headingCount++
					case "style":
						t.Error("page contains a style element")
					case "script":
						typeValue := strings.ToLower(attrs["type"])
						if attrs["src"] == "" && typeValue != "application/ld+json" && typeValue != "application/json" {
							if node.FirstChild != nil && strings.TrimSpace(node.FirstChild.Data) != "" {
								t.Error("page contains an executable inline script")
							}
						}
					case "a":
						if len(focusable) < 2 {
							focusable = append(focusable, attrs["class"])
						}
						testPageInternalLink(t, s, attrs["href"])
					case "img":
						if _, ok := attrs["alt"]; !ok {
							t.Error("image has no alt attribute")
						}
					case "form":
						if strings.EqualFold(attrs["method"], http.MethodPost) && attrs["id"] != "setup-token-form" && !htmlNodeHasInput(node, "csrf_token") {
							t.Error("POST form has no CSRF token")
						}
					case "table":
						if !inTableWrapper {
							t.Error("table is not inside .table-wrapper")
						}
						if !htmlNodeHasDescendant(node, "thead") {
							t.Error("table has no thead")
						}
					case "input", "select", "textarea":
						typeValue := strings.ToLower(attrs["type"])
						if node.Data == "input" && (typeValue == "hidden" || typeValue == "submit" || typeValue == "button" || typeValue == "reset") {
							break
						}
						if attrs["aria-label"] == "" && !htmlControlHasLabel(document, node, attrs["id"]) {
							t.Errorf("<%s> control has no label", node.Data)
						}
					}
					if node.Data == "section" && strings.Contains(" "+attrs["class"]+" ", " section-card ") {
						if attrs["aria-labelledby"] == "" || !htmlHasID(document, attrs["aria-labelledby"]) {
							t.Error("section card has no labelled heading")
						}
					}
					inTableWrapper = inTableWrapper || strings.Contains(" "+attrs["class"]+" ", " table-wrapper ")
				}
				for child := node.FirstChild; child != nil; child = child.NextSibling {
					walk(child, inTableWrapper)
				}
			}
			walk(document, false)
			if mainCount != 1 || headingCount != 1 {
				t.Errorf("page landmarks: main=%d h1=%d", mainCount, headingCount)
			}
			if len(focusable) < 2 || !strings.Contains(focusable[0], "skip-link") || !strings.Contains(focusable[1], "skip-link") {
				t.Errorf("first focusable links are not the two skip links: %#v", focusable)
			}
			wantBreadcrumb := page.Hub != ""
			breadcrumbLinks := htmlLinksInLandmark(document, "nav", "aria-label", "Breadcrumb")
			if wantBreadcrumb && (len(breadcrumbLinks) != 1 || breadcrumbLinks[0] != page.Hub) {
				t.Errorf("breadcrumb links = %#v, want exactly [%q]", breadcrumbLinks, page.Hub)
			}
			if !wantBreadcrumb && len(breadcrumbLinks) != 0 {
				t.Errorf("hub page has breadcrumb links: %#v", breadcrumbLinks)
			}
		})
	}
}

func externalUsernamePageCookies(t *testing.T, server *Server) []*http.Cookie {
	t.Helper()
	requestID, err := randomOIDCSecret()
	if err != nil {
		t.Fatal(err)
	}
	nonceCipher, err := server.encryptExternalOIDCValue("shell-nonce")
	if err != nil {
		t.Fatal(err)
	}
	pkceCipher, err := server.encryptExternalOIDCValue(externalOIDCFlowState{Verifier: "shell-verifier"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	transaction := &model.ExternalAuthTransaction{
		RequestID: requestID, ProviderKind: "oidc", ProviderName: "shell-provider", State: requestID,
		NonceCiphertext: nonceCipher, PKCEVerifierCiphertext: pkceCipher,
		Status: model.ExternalAuthTransactionPending, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL),
	}
	txStore, ok := server.Store.(store.ExternalAuthTransactionStore)
	if !ok {
		t.Fatal("external authentication transaction storage is unavailable")
	}
	if err := txStore.CreateExternalAuthTransaction(t.Context(), transaction); err != nil {
		t.Fatal(err)
	}
	preauth := &externalOIDCPreAuth{
		RequestID: requestID, State: requestID, Kind: "oidc", Provider: "shell-provider",
		Source: "oidc:shell-provider", ExternalID: "shell-subject", Username: "shell-external-user",
		Email: "shell-external@example.test", EmailValid: true, Name: "Shell External User", Role: "user",
	}
	preAuthCipher, err := server.encryptExternalOIDCValue(preauth)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := txStore.SetExternalAuthTransactionPreAuth(t.Context(), requestID, requestID, preAuthCipher, now); err != nil || !stored {
		t.Fatalf("store external username page fixture: stored=%t err=%v", stored, err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/auth/external/username", nil)
	response := httptest.NewRecorder()
	server.setExternalOIDCPreAuthCookie(response, request, preauth)
	return response.Result().Cookies()
}

func TestAuthenticatedUserAndAdminPagesConformToSharedShell(t *testing.T) {
	setupComplete := admin.IsSetupComplete()
	admin.SetSetupComplete(true)
	t.Cleanup(func() { admin.SetSetupComplete(setupComplete) })
	s := newRouteDriftServer(t)
	admin.SetSetupComplete(true)
	user := &model.User{Username: "shell-owner", Email: "shell-owner@example.test", CreatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateSession(t.Context(), &model.Session{ID: "shell-owner-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateSession(t.Context(), &model.Session{ID: "shell-owner-password-change", UserID: model.UserIDString(user.ID), MustChangePassword: true, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	dataRequests, ok := s.Store.(store.UserDataRequestStore)
	if !ok {
		t.Fatal("user data request store is unavailable")
	}
	if err := dataRequests.CreateUserDataRequest(t.Context(), &model.UserDataRequest{ID: "shell-request", UserID: model.UserIDString(user.ID), Kind: "export", Status: "queued", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create user data request page fixture: %v", err)
	}
	account := &model.Admin{Username: "shell-admin", Password: admin.HashPassword("correct horse battery"), Role: "primary", Enabled: true}
	if err := s.Store.CreateAdmin(t.Context(), account); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateAdminSession(t.Context(), &model.AdminSession{ID: "shell-admin-session", AdminID: account.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	pageCount := 0
	for _, page := range s.PageRegistry() {
		if page.Audience != "user" && page.Audience != "admin" {
			continue
		}
		pageCount++
		username := "shell-owner"
		if page.Audience == "admin" {
			username = "shell-admin"
		}
		path := strings.NewReplacer(
			"{admin_username}", "shell-admin",
			"{username}", username,
			"{request_id}", "shell-request",
			"{id}", "1",
			"{token}", "invalid-token",
			"{tracking_id}", "shell-tracking",
		).Replace(page.Path)
		t.Run(page.Audience+" "+page.Path, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+path, nil)
			request.Header.Set("Accept", "text/html")
			if page.Audience == "user" {
				sessionID := "shell-owner-session"
				if page.Path == "/server/auth/password/change-required" {
					sessionID = "shell-owner-password-change"
				}
				request.AddCookie(&http.Cookie{Name: "user_session", Value: sessionID})
			} else {
				request.AddCookie(&http.Cookie{Name: "admin_session", Value: "shell-admin-session"})
			}
			response := httptest.NewRecorder()
			s.Router.ServeHTTP(response, request)
			if !strings.HasPrefix(response.Header().Get("Content-Type"), "text/html") {
				if response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices || !strings.Contains(strings.ToLower(response.Header().Get("Content-Disposition")), "attachment") {
					t.Fatalf("page response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
				}
				return
			}
			document, err := html.Parse(strings.NewReader(response.Body.String()))
			if err != nil {
				t.Fatalf("parse page HTML: %v", err)
			}
			assertPageShellStructure(t, document, response.Body.String())
		})
	}
	if pageCount == 0 {
		t.Fatal("page registry contains no authenticated user or admin pages")
	}
}

func assertPageShellStructure(t *testing.T, document *html.Node, body string) {
	t.Helper()
	mainCount, headingCount := 0, 0
	themeClassFound := false
	var focusable []string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode {
			attrs := make(map[string]string)
			for _, attr := range node.Attr {
				attrs[strings.ToLower(attr.Key)] = attr.Val
				if strings.EqualFold(attr.Key, "style") || strings.HasPrefix(strings.ToLower(attr.Key), "on") {
					t.Errorf("forbidden inline attribute %q on <%s>", attr.Key, node.Data)
				}
			}
			if node.Data == "html" {
				for _, theme := range []string{"theme-dark", "theme-light", "theme-auto"} {
					themeClassFound = themeClassFound || strings.Contains(" "+attrs["class"]+" ", " "+theme+" ")
				}
			}
			switch node.Data {
			case "main":
				mainCount++
			case "h1":
				headingCount++
			case "style":
				t.Error("page contains a style element")
			case "a":
				if len(focusable) < 2 {
					focusable = append(focusable, attrs["class"])
				}
			case "form":
				if strings.EqualFold(attrs["method"], http.MethodPost) && attrs["id"] != "setup-token-form" && !htmlNodeHasInput(node, "csrf_token") {
					t.Error("POST form has no CSRF token")
				}
			case "input", "select", "textarea":
				typeValue := strings.ToLower(attrs["type"])
				if node.Data == "input" && (typeValue == "hidden" || typeValue == "submit" || typeValue == "button" || typeValue == "reset") {
					break
				}
				if attrs["aria-label"] == "" && !htmlControlHasLabel(document, node, attrs["id"]) {
					t.Errorf("<%s> control has no label", node.Data)
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(document)
	if mainCount != 1 || headingCount != 1 {
		t.Errorf("page landmarks: main=%d h1=%d", mainCount, headingCount)
	}
	if !themeClassFound {
		t.Error("html element has no server-rendered theme class")
	}
	if len(focusable) < 2 || !strings.Contains(focusable[0], "skip-link") || !strings.Contains(focusable[1], "skip-link") {
		t.Errorf("first focusable links are not the two skip links: %#v", focusable)
	}
}

func TestOwnerTokenPageIsRegisteredUnderPreferencesHub(t *testing.T) {
	s := newRouteDriftServer(t)
	user := &model.User{Username: "tokenhub", Email: "tokenhub@example.test", CreatedAt: time.Now().UTC()}
	if err := s.Store.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := s.Store.CreateSession(t.Context(), &model.Session{ID: "token-hub-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/preferences/tokens", nil)
	request.Header.Set("Accept", "text/html")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "token-hub-session"})
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "API tokens") {
		t.Fatalf("owner token preference page status=%d body=%s", response.Code, response.Body.String())
	}
	hub := httptest.NewRecorder()
	s.handlePreferences(hub, httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/preferences", nil))
	if hub.Code != http.StatusOK || strings.Count(hub.Body.String(), `href="/server/preferences/tokens"`) != 1 {
		t.Fatalf("preferences hub does not link to the registered owner token page: status=%d body=%s", hub.Code, hub.Body.String())
	}
}

func htmlLinksInLandmark(root *html.Node, tag, attribute, value string) []string {
	var links []string
	var visit func(*html.Node, bool)
	visit = func(node *html.Node, inLandmark bool) {
		if node.Type == html.ElementNode && node.Data == tag {
			for _, attr := range node.Attr {
				if attr.Key == attribute && attr.Val == value {
					inLandmark = true
					break
				}
			}
		}
		if inLandmark && node.Type == html.ElementNode && node.Data == "a" {
			for _, attr := range node.Attr {
				if attr.Key == "href" {
					links = append(links, attr.Val)
					break
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child, inLandmark)
		}
	}
	visit(root, false)
	return links
}

func testPageInternalLink(t *testing.T, server *Server, href string) {
	t.Helper()
	parsed, err := url.Parse(href)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.Path == "" {
		return
	}
	if strings.HasPrefix(parsed.Path, "/static/") || strings.HasPrefix(parsed.Path, "/locales/") {
		return
	}
	routeContext := chi.NewRouteContext()
	if !server.Router.Match(routeContext, http.MethodGet, parsed.Path) {
		t.Errorf("internal link %q has no GET route", href)
	}
}

func htmlNodeHasDescendant(node *html.Node, tag string) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == tag || htmlNodeHasDescendant(child, tag) {
			return true
		}
	}
	return false
}

func htmlNodeHasInput(node *html.Node, name string) bool {
	if node.Type == html.ElementNode && node.Data == "input" {
		for _, attr := range node.Attr {
			if attr.Key == "name" && attr.Val == name {
				return true
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if htmlNodeHasInput(child, name) {
			return true
		}
	}
	return false
}

func htmlHasID(node *html.Node, id string) bool {
	if node.Type == html.ElementNode {
		for _, attr := range node.Attr {
			if attr.Key == "id" && attr.Val == id {
				return true
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if htmlHasID(child, id) {
			return true
		}
	}
	return false
}

func htmlControlHasLabel(root, control *html.Node, id string) bool {
	for parent := control.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "label" {
			return true
		}
	}
	if id == "" {
		return false
	}
	var search func(*html.Node) bool
	search = func(node *html.Node) bool {
		if node.Type == html.ElementNode && node.Data == "label" {
			for _, attr := range node.Attr {
				if attr.Key == "for" && attr.Val == id {
					return true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if search(child) {
				return true
			}
		}
		return false
	}
	return search(root)
}

func TestSecurityPolicyUsesConfiguredMarkdownForPageAndAPI(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Pages.SecurityPolicy = "## Updated policy\n\nResearch safely."
	page := httptest.NewRecorder()
	s.handlePublicPage(page, httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/security/policy", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Updated policy") || !strings.Contains(page.Body.String(), "Research safely.") {
		t.Fatalf("configured security policy page = %d: %s", page.Code, page.Body.String())
	}
	api := httptest.NewRecorder()
	s.handlePublicPageAPI(api, httptest.NewRequest(http.MethodGet, "http://casspeed.test/api/v1/server/security/policy", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"policy":"## Updated policy\n\nResearch safely."`) {
		t.Fatalf("configured security policy API = %d: %s", api.Code, api.Body.String())
	}
}

func TestConfiguredSecurityPolicyExpandsPlaceholdersForPublicAPI(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Pages.SecurityPolicy = "Policy for {app_name} at {fqdn}."
	s.Config.Server.Branding.Title = "Example Speed"
	s.Config.Server.FQDN = "speed.example.test"
	api := httptest.NewRecorder()
	s.handlePublicPageAPI(api, httptest.NewRequest(http.MethodGet, "https://alias.example.test/api/v1/server/security/policy", nil))
	if api.Code != http.StatusOK || !strings.Contains(api.Body.String(), `"policy":"Policy for Example Speed at speed.example.test."`) {
		t.Fatalf("configured security policy API = %d: %s", api.Code, api.Body.String())
	}
}

func TestDefaultSecurityPolicyIncludesConfiguredAndPublishedHosts(t *testing.T) {
	t.Setenv("DOMAIN", "speed.example.test,api.example.test")
	s := minimalServer()
	s.Config.Server.Branding.Title = "Example Speed"
	s.Config.Server.Tor.Expose = true
	s.torState = tor.State{Running: true, Hostname: "examplehiddenservice.onion"}
	s.Config.Server.I2P.Enabled = true
	s.Config.Server.I2P.Expose = true
	s.i2pState = i2p.State{Status: "running", Provider: i2p.ProviderSAM, EepsiteAddress: "example.i2p"}
	request := httptest.NewRequest(http.MethodGet, "http://speed.example.test/server/security/policy", nil)
	policy := s.publicPageContent(request, "security/policy", "")
	for _, host := range []string{"speed.example.test", "api.example.test", "examplehiddenservice.onion", "example.i2p"} {
		if !strings.Contains(policy, host) {
			t.Errorf("default policy does not include host %q: %s", host, policy)
		}
	}
	if !strings.Contains(policy, "Example Speed") {
		t.Error("default policy does not include configured application name")
	}
	frenchRequest := request.WithContext(contextWithLanguage(request, "fr"))
	frenchPolicy := s.publicPageContent(frenchRequest, "security/policy", "")
	for _, expected := range []string{"Périmètre", "Hors périmètre", "Divulgation coordonnée", "Protection de la recherche de bonne foi"} {
		if !strings.Contains(frenchPolicy, expected) {
			t.Errorf("localized default policy is missing %q: %s", expected, frenchPolicy)
		}
	}
	s.Config.Server.Tor.Expose = false
	s.Config.Server.I2P.Expose = false
	privatePolicy := s.publicPageContent(request, "security/policy", "")
	for _, hidden := range []string{"examplehiddenservice.onion", "example.i2p"} {
		if strings.Contains(privatePolicy, hidden) {
			t.Errorf("default policy disclosed overlay address %q while exposure was disabled", hidden)
		}
	}
}

func TestLanguageMiddlewareUsesCatalogAndConsentForPersistence(t *testing.T) {
	s := minimalServer()
	var renderedLanguage, renderedDirection string
	handler := s.languageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renderedLanguage, renderedDirection = requestLanguage(r)
		s.handlePublicPage(w, r)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/about?lang=ar", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if renderedLanguage != "ar" || renderedDirection != "rtl" {
		t.Fatalf("resolved locale = %s/%s, want ar/rtl", renderedLanguage, renderedDirection)
	}
	if !strings.Contains(response.Body.String(), `<html lang="ar" dir="rtl"`) {
		t.Fatalf("page shell did not apply Arabic direction: %s", response.Body.String())
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == "lang" {
			t.Fatal("language query without preference consent persisted a language cookie")
		}
	}

	consent := url.QueryEscape(`{"preferences":true}`)
	request = httptest.NewRequest(http.MethodGet, "https://casspeed.test/server/about?lang=ar", nil)
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if got := responseCookie(t, response, "lang"); got.Value != "ar" || !got.Secure || got.HttpOnly {
		t.Fatalf("language preference cookie = %#v", got)
	}
}

func TestPrivacyPageUsesLocalizedTitleInSharedShell(t *testing.T) {
	s := minimalServer()
	handler := s.languageMiddleware(http.HandlerFunc(s.handlePublicPage))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/privacy?lang=fr", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("privacy page response status = %d", response.Code)
	}
	if !strings.Contains(body, `<h1 class="page-title">Politique de confidentialité</h1>`) {
		t.Fatalf("privacy shell heading was not localized: %s", body)
	}
}

func TestTermsPageRendersCompleteLocalizedDefaultAndExpandsAppName(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Branding.Title = "Example Speed"
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/terms?lang=en", nil)
	response := httptest.NewRecorder()
	s.languageMiddleware(http.HandlerFunc(s.handlePublicPage)).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("terms page response status = %d", response.Code)
	}
	for _, expected := range []string{
		"Acceptance", "Acceptable use", "Liability", "Changes", "Governing law",
		"Account terms", "Content", "Termination", "By using Example Speed, you agree",
		"/server/security/policy",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("terms page is missing %q", expected)
		}
	}
	if strings.Contains(body, "{app_name}") {
		t.Fatal("terms page exposed the app-name placeholder")
	}
}

func TestAboutPageIncludesConfiguredIdentityVersionFeaturesLinksAndAttribution(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Branding.Title = "Example Speed"
	s.Config.Server.Branding.Tagline = "Measure your connection privately."
	s.version = "2.4.1"
	s.buildDate = "2026-11-30"
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/about?lang=fr", nil)
	response := httptest.NewRecorder()
	s.languageMiddleware(http.HandlerFunc(s.handlePublicPage)).ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("about page response status = %d", response.Code)
	}
	for _, expected := range []string{
		`<h1 class="page-title">Example Speed</h1>`, "Measure your connection privately.",
		"Fonctionnalités", "2.4.1", "2026-11-30", "Liens du projet", "Référence de l’API",
		"DB-IP", "CC BY 4.0", "public routing and network data", "PDDL", "sapics/ip-location-db",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("about page is missing %q", expected)
		}
	}
}

func TestRegistrationPageUsesLocalizedSharedShell(t *testing.T) {
	s := minimalServer()
	handler := s.languageMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.renderUserRegistrationPage(w, r, "csrf-token", "invalid details", http.StatusBadRequest)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/auth/register", nil)
	request.Header.Set("Accept-Language", "fr")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusBadRequest || !strings.Contains(body, `<html lang="fr" dir="ltr"`) || !strings.Contains(body, "Créer un compte") {
		t.Fatalf("registration shell did not use the requested locale: %d %s", response.Code, body)
	}
	if strings.Count(body, "<h1") != 1 || strings.Count(body, "<main") != 1 {
		t.Fatalf("registration page shell landmarks are duplicated: %s", body)
	}
}

func TestPublicProfileFiltersPrivateFieldsAndHidesPrivateProfiles(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "ProfileUser", Email: "private@example.com", EmailVerified: true, DisplayName: "Public Name", Bio: "Public bio", Location: "Public place", Website: "https://example.com", Visibility: "public", CreatedAt: time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)}
	if err := st.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	if _, err := s.publicUserProfile(httptest.NewRequest(http.MethodGet, "/", nil), user.Username); err != nil {
		t.Fatalf("load public profile: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/users/ProfileUser", nil)
	request = withUsernameRouteParam(request, user.Username)
	response := httptest.NewRecorder()
	s.handlePublicUserProfileAPI(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("public profile status = %d, body=%s", response.Code, response.Body.String())
	}
	for _, private := range []string{"private@example.com", "password_hash", "email_verified"} {
		if strings.Contains(response.Body.String(), private) {
			t.Errorf("public profile exposed private field %q: %s", private, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), "Public place") {
		t.Fatal("public profile omitted the public location field")
	}

	settingsStore := store.UserSettingsStore(st)
	settings, err := settingsStore.GetOrCreateUserSettings(context.Background(), model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	settings.ShowEmail = true
	if err := settingsStore.UpdateUserSettings(context.Background(), settings); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	s.handlePublicUserProfileAPI(response, request)
	if !strings.Contains(response.Body.String(), user.Email) {
		t.Fatal("explicitly public email preference was not reflected")
	}
	torRequest := request.WithContext(context.WithValue(request.Context(), overlayRequestKey{}, "tor"))
	response = httptest.NewRecorder()
	s.handlePublicUserProfileAPI(response, torRequest)
	for _, clearnetValue := range []string{user.Email, user.Website, "gravatar.com"} {
		if strings.Contains(response.Body.String(), clearnetValue) {
			t.Errorf("Tor profile response exposed clearnet value %q: %s", clearnetValue, response.Body.String())
		}
	}
	if !strings.Contains(response.Body.String(), `"256":"/static/img/default-avatar.svg"`) {
		t.Errorf("Tor profile response did not use the built-in avatar: %s", response.Body.String())
	}
	torProfile, err := s.publicUserProfile(torRequest, user.Username)
	if err != nil {
		t.Fatalf("load Tor profile: %v", err)
	}
	if torProfile.CreatedAt.Location() != time.UTC {
		t.Errorf("Tor profile timestamp location = %v, want UTC", torProfile.CreatedAt.Location())
	}

	user.Visibility = "private"
	if err := st.UpdateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	s.handlePublicUserProfileAPI(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("private profile status = %d, want 404", response.Code)
	}
	localizedRequest := httptest.NewRequest(http.MethodGet, "/api/v1/users/ProfileUser", nil)
	localizedRequest = withUsernameRouteParam(localizedRequest, user.Username)
	localizedRequest = localizedRequest.WithContext(contextWithLanguage(localizedRequest, "fr"))
	response = httptest.NewRecorder()
	s.handlePublicUserProfileAPI(response, localizedRequest)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "Profil introuvable.") {
		t.Errorf("localized public profile error = %d %s", response.Code, response.Body.String())
	}
}

func TestSecurityAndDPOPagesUseRequestedLocale(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Contact.Security.Email = "security@example.com"
	s.Config.Server.Contact.DPO.Email = ""
	s.Config.Server.Contact.General.Email = ""
	for _, test := range []struct {
		path     string
		expected []string
	}{
		{path: "/server/security", expected: []string{"Signalez les vulnérabilités", "Canaux de signalement", "Écrire au contact de sécurité"}},
		{path: "/server/dpo", expected: []string{"Aucune adresse directe", "page sécurité et signalement", "page de confidentialité"}},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+test.path, nil)
		request = request.WithContext(contextWithLanguage(request, "fr"))
		response := httptest.NewRecorder()
		s.handlePublicPage(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("%s status = %d: %s", test.path, response.Code, response.Body.String())
		}
		for _, expected := range test.expected {
			if !strings.Contains(response.Body.String(), expected) {
				t.Errorf("%s response missing localized text %q: %s", test.path, expected, response.Body.String())
			}
		}
	}
}

func TestUserEmailSettingsUsesSharedShellAndShowsSeparateAddresses(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "emailsettings", Email: "account@example.com", EmailVerified: true, NotificationEmail: "alerts@example.com", NotificationEmailVerified: true, PasswordHash: "hash", Visibility: "public", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.UserHandler = handler.NewUserHandler(st)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/settings/email", nil)
	request = request.WithContext(context.WithValue(request.Context(), pageIdentityContextKey{}, &pageIdentity{User: user, SessionID: "session-id"}))
	response := httptest.NewRecorder()
	s.handleUserEmailSettings(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `<main id="main-content"`) {
		t.Fatalf("email settings page response = %d: %s", response.Code, response.Body.String())
	}
	for _, expected := range []string{"Email settings", "account@example.com", "alerts@example.com", "current-password", `action="/users/settings/email/account"`, `action="/users/settings/email/notification"`, `action="/users/settings/email/use-account"`, `action="/users/settings/email/notification/remove"`} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("email settings page is missing %q", expected)
		}
	}
}

func TestAccessLogRedactsVerificationToken(t *testing.T) {
	for _, path := range []string{"/server/auth/verify/secret-token-value", "/server/auth/password/reset/secret-token-value"} {
		t.Run(path, func(t *testing.T) {
			var loggedURI string
			handler := redactOneTimeTokenInAccessLog(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { loggedURI = r.RequestURI }))
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request.RequestURI = path
			handler.ServeHTTP(httptest.NewRecorder(), request)
			if strings.Contains(loggedURI, "secret-token-value") || !strings.Contains(loggedURI, "[REDACTED]") {
				t.Fatalf("logged request URI = %q, token was not redacted", loggedURI)
			}
		})
	}
}

func withUsernameRouteParam(request *http.Request, username string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("username", username)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestPreferencesPageUsesSharedShellAndSingleEditableForm(t *testing.T) {
	s := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/preferences", nil)
	response := httptest.NewRecorder()
	s.handlePreferences(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("preferences status = %d", response.Code)
	}
	if strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 {
		t.Fatalf("preferences shell has main=%d h1=%d", strings.Count(body, "<main "), strings.Count(body, "<h1 "))
	}
	for _, heading := range []string{`id="appearance"`, `id="language"`, `id="privacy"`, `name="theme"`, `name="lang"`, `value="automatic"`, `name="consent_form"`, `name="consent_preferences"`, `name="consent_analytics"`, `name="csrf_token"`, `popovertarget="reset-preferences"`, `href="/server/preferences/sync"`} {
		if !strings.Contains(body, heading) {
			t.Errorf("preferences page is missing %q", heading)
		}
	}
	if !strings.Contains(body, `class="hub-link" href="/server/preferences/sync"`) || !strings.Contains(body, `class="hub-desc">Move your display preferences to another device.`) {
		t.Fatal("preferences registry card is missing its translated title or description")
	}
	if !strings.Contains(body, `method="post" action="/server/preferences"`) || !strings.Contains(body, `id="appearance" class="section-card" aria-labelledby="appearance-heading"`) {
		t.Fatal("preferences form or labelled card is missing")
	}
	if strings.Contains(body, `name="code"`) || strings.Contains(body, `>Import<`) {
		t.Fatal("preferences page contains sync controls")
	}
	if strings.Index(body, `href="/server/preferences/sync"`) < strings.Index(body, `value="reset"`) {
		t.Fatal("More preferences card appears inside the preferences form")
	}
}

func TestPreferenceSyncPageUsesSharedShellAndOwnImportForm(t *testing.T) {
	s := minimalServer()
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/preferences/sync", nil)
	response := httptest.NewRecorder()
	s.handlePreferenceSync(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("preference sync status = %d", response.Code)
	}
	if strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 || strings.Count(body, `class="section-card"`) != 2 {
		t.Fatalf("preference sync shell/cards are malformed: main=%d h1=%d cards=%d", strings.Count(body, "<main "), strings.Count(body, "<h1 "), strings.Count(body, `class="section-card"`))
	}
	for _, required := range []string{`aria-label="Breadcrumb"`, `id="preference-url"`, `id="preference-code"`, `data-copy="preference-url"`, `data-copy="preference-code"`, `name="code"`, `method="post" action="/server/preferences/sync"`, `name="csrf_token"`, `/static/js/app.js`} {
		if !strings.Contains(body, required) {
			t.Errorf("preference sync page is missing %q", required)
		}
	}
}

func TestPublicErrorShellHidesRawErrorsAndPreservesStatus(t *testing.T) {
	s := minimalServer()
	handler := s.languageMiddleware(s.publicErrorShellMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "panic at /srv/private/path", http.StatusInternalServerError)
	})))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/private-page", nil)
	request.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusInternalServerError {
		t.Fatalf("error page status = %d", response.Code)
	}
	body := response.Body.String()
	if strings.Contains(body, "/srv/private/path") || !strings.Contains(body, "Service error") {
		t.Fatalf("error page exposed internal details or omitted shell: %s", body)
	}
	if strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 || !strings.Contains(body, "name=\"csrf_token\"") {
		t.Fatalf("error page does not satisfy the shared shell")
	}
}

func TestPublicErrorShellLeavesJSONResponsesUntouched(t *testing.T) {
	s := minimalServer()
	handler := s.publicErrorShellMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"NOT_FOUND"}`, http.StatusNotFound)
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/private-page", nil)
	request.Header.Set("Accept", "application/json")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), `"error":"NOT_FOUND"`) {
		t.Fatalf("JSON error response changed: %d %s", response.Code, response.Body.String())
	}
}

func TestDocumentationAndLegacyAuthPagesUseSharedShell(t *testing.T) {
	s := minimalServer()
	checks := []struct {
		name    string
		handler http.Handler
	}{
		{"swagger", http.HandlerFunc(s.handleSwaggerPage)},
		{"graphql", http.HandlerFunc(s.handleGraphQLPage)},
		{"legacy auth", s.pageShellHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><body><main class="container"><h1>Reset password</h1><form><input name="token"></form></main></body></html>`))
		}))},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/docs/"+url.PathEscape(check.name), nil)
			response := httptest.NewRecorder()
			check.handler.ServeHTTP(response, request)
			body := response.Body.String()
			if response.Code != http.StatusOK || strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 {
				t.Fatalf("page does not have one shared main and heading: status=%d main=%d h1=%d", response.Code, strings.Count(body, "<main "), strings.Count(body, "<h1 "))
			}
			for _, fragment := range []string{`class="site-header"`, `id="navigation"`, `class="site-footer"`, `href="/server/preferences#language"`, `name="csrf_token"`} {
				if !strings.Contains(body, fragment) {
					t.Errorf("page is missing common shell element %q", fragment)
				}
			}
		})
	}
}

func TestPreferencesHeaderOmitsItsDuplicateThemeControl(t *testing.T) {
	s := minimalServer()
	handler := s.pageShellHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<main id="main-content"><h1>Preferences</h1></main>`))
	}))
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/preferences", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK {
		t.Fatalf("preferences page status = %d", response.Code)
	}
	if strings.Contains(body, `class="theme-toggle"`) || strings.Contains(body, `name="theme" value=`) {
		t.Fatalf("preferences header duplicated the page's theme control: %s", body)
	}
	if !strings.Contains(body, `class="preferences-link"`) {
		t.Fatal("preferences page header lost its preferences link")
	}
}

func TestDocumentationPagesUseConfiguredAPIVersion(t *testing.T) {
	s := minimalServer()
	s.Config.Server.APIVersion = "v2"
	for _, test := range []struct {
		name     string
		path     string
		endpoint string
		handler  http.HandlerFunc
	}{
		{"swagger", "/server/docs/swagger", "/api/v2/server/swagger", s.handleSwaggerPage},
		{"graphql", "/server/docs/graphql", "/api/v2/server/graphql", s.handleGraphQLPage},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			test.handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://casspeed.test"+test.path, nil))
			if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), test.endpoint) {
				t.Fatalf("configured endpoint %q missing from page: %d %s", test.endpoint, response.Code, response.Body.String())
			}
		})
	}
}

func TestPrivateRegistrationModeHidesPublicRoute(t *testing.T) {
	s := minimalServer()
	s.Config.Server.Users.Registration.Mode = "private"
	handler := s.onlyOpenRegistration(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://casspeed.test/server/auth/register", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("private registration status = %d, want 404", response.Code)
	}
}

func TestSignedInNotificationCenterUsesOwnedPersistentHistory(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "reader", Email: "reader@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(t.Context(), &model.Session{ID: "notification-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUserNotification(t.Context(), &model.Notification{ID: "notification-item", UserID: model.UserIDString(user.ID), Type: "info", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", Link: "/users/tokens", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/notifications", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-session"})
	response := httptest.NewRecorder()
	s.handleUserNotifications(response, request)
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Count(body, "<main ") != 1 || strings.Count(body, "<h1 ") != 1 {
		t.Fatalf("notification page shell status=%d main=%d h1=%d", response.Code, strings.Count(body, "<main "), strings.Count(body, "<h1 "))
	}
	for _, expected := range []string{"notification-bell", "profile-menu", "API token created", `href="/users/notifications"`, `class="skip-link" href="#navigation">Skip to navigation`, `id="toast-container"`, `role="status"`, `aria-label="Notifications"`, `fill="currentColor"`, `data-toast-dismiss=`, `id="site-banner-slot"`, `/static/js/app.js`} {
		if !strings.Contains(body, expected) {
			t.Errorf("signed-in shell is missing %q", expected)
		}
	}
	if got := strings.Count(body, `/static/js/app.js`); got != 1 {
		t.Errorf("first-party app bundle appears %d times, want once", got)
	}
	if !strings.Contains(body, `data-page-scripts="null"`) {
		t.Errorf("page-specific script loader unexpectedly includes its own app bundle: %s", body)
	}
	if strings.Contains(body, `href="/server/auth/register"`) || !strings.Contains(body, "reader") {
		t.Error("signed-in shell still shows guest auth links or omits profile identity")
	}
	jsonRequest := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/notifications?limit=5", nil)
	jsonRequest.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-session"})
	jsonRequest.Header.Set("Accept", "application/json")
	jsonResponse := httptest.NewRecorder()
	s.handleUserNotifications(jsonResponse, jsonRequest)
	if jsonResponse.Code != http.StatusOK || !strings.Contains(jsonResponse.Body.String(), `"unread_count":1`) || !strings.Contains(jsonResponse.Body.String(), `"title":"API token created"`) {
		t.Fatalf("cookie-authenticated notification polling returned %d: %s", jsonResponse.Code, jsonResponse.Body.String())
	}
}

func TestUserTokenPageCreatesAndDisplaysTokenOnce(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "tokenowner", Email: "tokenowner@example.test", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(t.Context(), &model.Session{ID: "token-page-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.UserHandler = handler.NewUserHandler(st)
	form := url.Values{"csrf_token": {"token-page-csrf"}, "name": {"automation"}, "scope": {"read"}}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/tokens", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://casspeed.test")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "token-page-session"})
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "token-page-csrf"})
	response := httptest.NewRecorder()
	s.handleUserTokensPage(response, request)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/users/tokens" {
		t.Fatalf("token creation page status=%d body=%s", response.Code, response.Body.String())
	}
	var deliveryCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == userTokenViewCookie {
			deliveryCookie = cookie
		}
	}
	if deliveryCookie == nil || deliveryCookie.Value == "" || strings.HasPrefix(deliveryCookie.Value, "usr_") || deliveryCookie.Path != "/users/tokens" {
		t.Fatalf("one-time view cookie does not safely name the token: %#v", deliveryCookie)
	}
	storedToken, err := st.GetAPIToken(t.Context(), deliveryCookie.Value)
	if err != nil || storedToken == nil {
		t.Fatalf("one-time view cookie token ID is not a stored token: %+v, %v", storedToken, err)
	}
	view := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/tokens", nil)
	view.AddCookie(&http.Cookie{Name: "user_session", Value: "token-page-session"})
	view.AddCookie(deliveryCookie)
	viewResponse := httptest.NewRecorder()
	s.handleUserTokensPage(viewResponse, view)
	secret := regexp.MustCompile(`usr_[A-Za-z0-9]+`).FindString(viewResponse.Body.String())
	if secret == "" {
		t.Fatal("one-time token was not rendered on its first view")
	}
	masked := storedToken.TokenPrefix[:4] + strings.Repeat("•", 28) + storedToken.TokenLast4
	page := viewResponse.Body.String()
	mainStart := strings.Index(page, "<main")
	main := ""
	if mainStart >= 0 {
		mainEnd := strings.Index(page[mainStart:], "</main>")
		if mainEnd >= 0 {
			main = page[mainStart : mainStart+mainEnd]
		}
	}
	if viewResponse.Code != http.StatusOK || viewResponse.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page, "automation") || !strings.Contains(page, "Shown once, on this page load.") || !strings.Contains(page, `class="copy-value"`) || !strings.Contains(page, masked) || !strings.Contains(page, `action="/users/tokens/`) || strings.Count(main, `data-loading-text="Loading…"`) != 3 {
		t.Fatalf("token was not shown on the no-store result page: status=%d body=%s", viewResponse.Code, viewResponse.Body.String())
	}
	replay := httptest.NewRequest(http.MethodGet, "http://casspeed.test/users/tokens", nil)
	replay.AddCookie(&http.Cookie{Name: "user_session", Value: "token-page-session"})
	replay.AddCookie(deliveryCookie)
	replayResponse := httptest.NewRecorder()
	s.handleUserTokensPage(replayResponse, replay)
	if replayResponse.Code != http.StatusOK || strings.Contains(replayResponse.Body.String(), secret) {
		t.Fatalf("one-time token was exposed on replay: status=%d", replayResponse.Code)
	}
}

func TestMarkAllNotificationsRequiresSameOriginCSRFAndUpdatesOwner(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "owner", Email: "owner@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(t.Context(), &model.Session{ID: "notification-owner-session", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUserNotification(t.Context(), &model.Notification{ID: "owner-notification", UserID: model.UserIDString(user.ID), Type: "info", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", Link: "/users/tokens", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	form := url.Values{"csrf_token": {"csrf-value"}}
	request := httptest.NewRequest(http.MethodPost, "http://casspeed.test/users/notifications/read-all", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", "http://casspeed.test")
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "notification-owner-session"})
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "csrf-value"})
	response := httptest.NewRecorder()
	s.handleMarkAllUserNotificationsRead(response, request)
	if response.Code != http.StatusSeeOther {
		t.Fatalf("mark-all status=%d body=%s", response.Code, response.Body.String())
	}
	if count, err := st.CountUnreadUserNotifications(t.Context(), model.UserIDString(user.ID)); err != nil || count != 0 {
		t.Fatalf("unread count=%d err=%v", count, err)
	}
}

func TestPrivateSpeedTestPageAllowsOwningAccountSession(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	user := &model.User{ID: 0, Username: "owner", Email: "owner@example.test"}
	if err := st.CreateUser(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(context.Background(), &model.Session{ID: "session-1", UserID: model.UserIDString(user.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	test := &model.SpeedTest{ID: "account-test", UserID: model.UserIDString(user.ID), Timestamp: time.Now().UTC(), DownloadMbps: 10}
	if err := st.CreateSpeedTest(context.Background(), test); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.Handler = handlerForPages(st)
	request := httptest.NewRequest(http.MethodGet, "http://casspeed.test/speed-tests/account-test", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-1"})
	request = withSpeedTestRouteID(request, test.ID)
	response := httptest.NewRecorder()
	s.handleSpeedTestPage(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("account owner page status = %d body=%s", response.Code, response.Body.String())
	}
}

func TestSameOriginPageRequest(t *testing.T) {
	for _, test := range []struct {
		name    string
		origin  string
		referer string
		want    bool
	}{
		{name: "same origin", origin: "https://casspeed.test", want: true},
		{name: "same origin referer", referer: "https://casspeed.test/speed-tests/1", want: true},
		{name: "missing origin", want: false},
		{name: "different host", origin: "https://attacker.test", want: false},
		{name: "different scheme", origin: "http://casspeed.test", want: false},
		{name: "invalid origin", origin: "https://", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/speed-tests/1", nil)
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			if test.referer != "" {
				request.Header.Set("Referer", test.referer)
			}
			if got := sameOriginPageRequest(request); got != test.want {
				t.Fatalf("sameOriginPageRequest = %t, want %t", got, test.want)
			}
		})
	}
}

func TestAnonymousOwnerMustExplicitlyCreateShare(t *testing.T) {
	st, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	secret := []byte(strings.Repeat("o", 32))
	hash := sha256.Sum256(secret)
	test := &model.SpeedTest{ID: "share-test", Timestamp: time.Now().UTC(), DownloadMbps: 42, OwnerTokenHash: hex.EncodeToString(hash[:])}
	if err := st.CreateSpeedTest(context.Background(), test); err != nil {
		t.Fatal(err)
	}
	s := minimalServer()
	s.Store = st
	s.Handler = handlerForPages(st)
	csrf := "share-test-csrf"
	request := httptest.NewRequest(http.MethodPost, "https://casspeed.test/speed-tests/share-test", strings.NewReader("csrf_token="+url.QueryEscape(csrf)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: csrf})
	origin, err := url.Parse(BuildURL(request, "/"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", origin.Scheme+"://"+origin.Host)
	request.AddCookie(&http.Cookie{Name: "casspeed_owner", Value: base64.RawURLEncoding.EncodeToString(secret)})
	request = withSpeedTestRouteID(request, test.ID)
	response := httptest.NewRecorder()
	s.createSpeedTestSharePage(response, request)
	if response.Code != http.StatusSeeOther || !strings.HasPrefix(response.Header().Get("Location"), "/shares/") {
		t.Fatalf("explicit share response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	shared, err := st.GetSpeedTest(context.Background(), test.ID)
	if err != nil || shared == nil || shared.ShareCode == "" {
		t.Fatalf("shared result = %#v, %v", shared, err)
	}
	if !strings.Contains(response.Header().Get("Location"), shared.ShareCode) {
		t.Fatalf("redirect %q does not use share code %q", response.Header().Get("Location"), shared.ShareCode)
	}
	if !sameOriginPageRequest(request) {
		t.Fatal("same-origin owner share request was rejected")
	}
	foreign := httptest.NewRequest(http.MethodPost, "https://casspeed.test/speed-tests/share-test", nil)
	foreign.Header.Set("Origin", "https://attacker.test")
	foreign.AddCookie(&http.Cookie{Name: "casspeed_owner", Value: base64.RawURLEncoding.EncodeToString(secret)})
	foreign = withSpeedTestRouteID(foreign, test.ID)
	denied := httptest.NewRecorder()
	s.createSpeedTestSharePage(denied, foreign)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("cross-origin share status = %d, want 403", denied.Code)
	}
}

func handlerForPages(st store.Store) *handler.SpeedTestHandler {
	return handler.NewSpeedTestHandler(st, service.NewSpeedTestService(1, 65536))
}

func withSpeedTestRouteID(request *http.Request, id string) *http.Request {
	routeContext := chi.NewRouteContext()
	routeContext.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, routeContext))
}

func TestNotificationSettingsRenderPresentationOnlyCategoryHeadings(t *testing.T) {
	catalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatalf("resolve English catalog: %v", err)
	}
	server := minimalServer()
	fields := server.userSettingsFields(catalog, &model.User{}, &model.UserSettings{}, "notifications")
	data := map[string]any{
		"Action": "/users/settings/notifications", "CSRF": "csrf", "Fields": fields,
		"Notifications": true, "SMTPReady": true, "SMTPAvailable": "Email is available.",
		"SMTPUnavailable": "Email is unavailable.", "EventLabel": "Event", "WebUILabel": "WebUI",
		"EmailLabel": "Email", "Save": "Save",
	}
	body := executeTemplate(userSettingsPageTemplate, data)
	if got := strings.Count(body, `class="notification-category"`); got != 3 {
		t.Fatalf("category heading count = %d, want 3: %s", got, body)
	}
	security := strings.Index(body, "Security events")
	account := strings.Index(body, "Account activity")
	agents := strings.Index(body, "Agents")
	if security < 0 || account <= security || agents <= account {
		t.Fatalf("notification category headings are missing or out of order: %s", body)
	}
	for _, category := range []string{"Security events", "Account activity", "Agents"} {
		if strings.Contains(body, `name="`+category+`"`) {
			t.Errorf("presentation category %q became a submitted preference", category)
		}
	}
}
