package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestOfflinePageMiddlewareMarksOnlyAnonymousPublicPages(t *testing.T) {
	server := &Server{}
	base := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html lang="en" class="theme-dark"><head></head><body>public</body></html>`))
	})
	handler := server.languageMiddleware(server.offlinePageMiddleware(base))
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "public" {
		t.Fatal("anonymous public page was not marked for offline caching")
	}
	variant := response.Header().Get("X-Offline-Variant")
	if !regexp.MustCompile(`^[a-f0-9]{24}$`).MatchString(variant) || !strings.Contains(response.Body.String(), `<meta name="offline-variant" content="`+variant+`">`) {
		t.Fatalf("public page is missing its opaque offline variant: header=%q body=%s", variant, response.Body.String())
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("offline marker changed Cache-Control")
	}
	vary := strings.Join(response.Header().Values("Vary"), ",")
	if !strings.Contains(vary, "Cookie") || !strings.Contains(vary, "Accept-Language") {
		t.Fatalf("Vary = %q", vary)
	}

	for _, target := range []string{
		"http://example.test/server/about?preview=1",
		"http://example.test/server/preferences",
	} {
		request := httptest.NewRequest(http.MethodGet, target, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Header().Get("X-Offline-Cache") != "" {
			t.Errorf("ineligible path %q was marked", target)
		}
	}

	request = httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "user_session", Value: "session-value"})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "" {
		t.Fatal("session-bearing page was marked for offline caching")
	}
	for _, cookie := range []*http.Cookie{
		{Name: "casspeed_owner", Value: "owner"},
		{Name: "dismissed_announcements", Value: "notice"},
		{Name: "ccpa_opt_out", Value: "true"},
		{Name: "casspeed_pref_sort", Value: "name"},
	} {
		request := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
		request.AddCookie(cookie)
		marked := httptest.NewRecorder()
		handler.ServeHTTP(marked, request)
		if marked.Header().Get("X-Offline-Cache") != "" {
			t.Errorf("visitor-specific cookie %q was eligible for offline storage", cookie.Name)
		}
	}
	english := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	english.Header.Set("Accept-Language", "en")
	englishResponse := httptest.NewRecorder()
	handler.ServeHTTP(englishResponse, english)
	french := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	french.Header.Set("Accept-Language", "fr")
	frenchResponse := httptest.NewRecorder()
	handler.ServeHTTP(frenchResponse, french)
	if englishResponse.Header().Get("X-Offline-Variant") == frenchResponse.Header().Get("X-Offline-Variant") {
		t.Fatal("language rendering inputs did not produce distinct offline variants")
	}
}

func TestServiceWorkerBoundsOfflineCacheAndChecksAvailableQuota(t *testing.T) {
	content, err := staticFS.ReadFile("static/sw.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"MAX_OFFLINE_CACHE_BYTES = 50 * 1024 * 1024",
		"cachedBytes + body.byteLength > MAX_OFFLINE_CACHE_BYTES",
		"navigator.storage.estimate()",
		"free < body.byteLength",
		"X-Offline-Size",
		"deleteOfflineCopies(cache, url)",
		"async function fetchNavigation(request)",
		"return withTimeout(fetch(request), NAV_TIMEOUT_MS);",
		"const offline = self.navigator.onLine === false;",
		"unavailable_heading",
		"<meta name=\"color-scheme\" content=\"dark light\">",
		"<meta http-equiv=\"refresh\" content=\"10\">",
	} {
		if !strings.Contains(string(content), expected) {
			t.Errorf("service worker is missing offline storage safeguard %q", expected)
		}
	}
	if strings.Contains(string(content), "addEventListener('sync'") || strings.Contains(string(content), "addEventListener(\"sync\"") {
		t.Fatal("service worker must not queue or replay offline writes")
	}
}

func TestOfflineStringsIncludeNetworkFailureCopy(t *testing.T) {
	for _, language := range []string{"en", "ar", "de", "es", "fr", "it"} {
		request := httptest.NewRequest(http.MethodGet, "/server/about", nil)
		request.Header.Set("Accept-Language", language)
		response := httptest.NewRecorder()
		server := &Server{Config: config.Default()}
		page := &publicPageTemplateData{}
		if err := server.preparePageChrome(response, request, page); err != nil {
			t.Fatalf("prepare page chrome for %s: %v", language, err)
		}
		var stringsMap map[string]string
		if err := json.Unmarshal([]byte(page.OfflineStrings), &stringsMap); err != nil {
			t.Fatalf("offline strings for %s are invalid JSON: %v", language, err)
		}
		for _, key := range []string{"unavailable_title", "unavailable_heading", "unavailable_message"} {
			if strings.TrimSpace(stringsMap[key]) == "" {
				t.Errorf("offline string %s is empty for %s", key, language)
			}
		}
	}
}

func TestOfflinePageMiddlewareAllowsOnlySharedFormsAndSeparatesConsentVariants(t *testing.T) {
	server := &Server{}
	base := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html lang="en" class="theme-dark"><head></head><body><form class="theme-toggle-form" action="/server/preferences"></form><form class="stack" action="/server/consent"></form>` + r.FormValue("content") + `</body></html>`))
	})
	render := server.offlinePageMiddleware(base)
	request := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	response := httptest.NewRecorder()
	render.ServeHTTP(response, request)
	firstVariant := response.Header().Get("X-Offline-Variant")
	if firstVariant == "" || response.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("shared theme and consent forms were treated as page-specific: %#v", response.Header())
	}
	allowedCookies := httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	for _, cookie := range []*http.Cookie{
		{Name: "theme", Value: "dark"},
		{Name: "lang", Value: "en"},
		{Name: "cookie_consent", Value: "consent"},
		{Name: preferenceCSRFCookie, Value: "csrf"},
		{Name: "casspeed_build", Value: "build"},
	} {
		allowedCookies.AddCookie(cookie)
	}
	allowedResponse := httptest.NewRecorder()
	render.ServeHTTP(allowedResponse, allowedCookies)
	if allowedResponse.Header().Get("X-Offline-Cache") != "public" {
		t.Fatalf("shared rendering cookies prevented offline eligibility: %#v", allowedResponse.Header())
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: url.QueryEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)})
	response = httptest.NewRecorder()
	render.ServeHTTP(response, request)
	if second := response.Header().Get("X-Offline-Variant"); second == "" || second == firstVariant {
		t.Fatalf("theme and consent preferences did not create a distinct offline variant: first=%q second=%q", firstVariant, second)
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil)
	base = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head></head><body><form method="post" action="/account/update"><input name="name"></form></body></html>`))
	})
	response = httptest.NewRecorder()
	server.offlinePageMiddleware(base).ServeHTTP(response, request)
	if response.Header().Get("X-Offline-Cache") != "" || strings.Contains(response.Body.String(), `name="offline-variant"`) {
		t.Fatal("page with its own form was marked for offline caching")
	}
	base = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head></head><body><form method="dialog"><button>Close</button></form></body></html>`))
	})
	response = httptest.NewRecorder()
	server.offlinePageMiddleware(base).ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil))
	if response.Header().Get("X-Offline-Cache") != "public" || !strings.Contains(response.Body.String(), `name="offline-variant"`) {
		t.Fatal("state-free confirmation dialog prevented a public page from being cached")
	}
}

func TestPageAssetMiddlewareStampsStaticAssets(t *testing.T) {
	server := &Server{version: "1.2.3", commitID: "abcdef0123456789"}
	handler := server.pageAssetMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head></head><body><script src="/static/js/app.js"></script><link rel="stylesheet" href="/static/css/old.css?v=old-stamp"></body></html>`))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil))
	if !strings.Contains(response.Body.String(), `/static/js/app.js?v=1.2.3-abcdef0`) {
		t.Fatalf("static asset URL did not use the build stamp: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `<meta name="build-stamp" content="1.2.3-abcdef0">`) {
		t.Fatalf("rendered HTML omitted its build stamp: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `/static/css/old.css?v=1.2.3-abcdef0`) || strings.Contains(response.Body.String(), `old.css?v=old-stamp?v=`) {
		t.Fatalf("existing static asset query was not replaced: %s", response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `rel="manifest"`) {
		t.Fatal("PWA manifest link was not added")
	}
	if response.Header().Get("ETag") != `"1.2.3-abcdef0"` || !strings.Contains(response.Body.String(), `/static/icons/favicon-32.png?v=1.2.3-abcdef0`) || !strings.Contains(response.Body.String(), `/static/icons/icon-180.png?v=1.2.3-abcdef0`) {
		t.Fatalf("HTML cache validator or icon links are missing: headers=%v body=%s", response.Header(), response.Body.String())
	}
	if response.Header().Get("Content-Length") != strconv.Itoa(response.Body.Len()) {
		t.Fatalf("Content-Length = %q, body length = %d", response.Header().Get("Content-Length"), response.Body.Len())
	}
}

func TestPageAssetMiddlewareUsesConfigurationStampForRuntimeCSS(t *testing.T) {
	server := &Server{version: "1.2.3", commitID: "abcdef0", Config: config.Default()}
	server.Config.Server.Notifications.WebUI.Duration = 7
	handler := server.pageAssetMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><link rel="stylesheet" href="/static/css/runtime.css"></head></html>`))
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://example.test/server/about", nil))
	settings, accent := server.runtimeCSSConfig()
	if !strings.Contains(response.Body.String(), `/static/css/runtime.css?v=`+runtimeCSSStamp(settings, accent)) {
		t.Fatalf("runtime CSS URL does not use its configuration stamp: %s", response.Body.String())
	}
}

func TestRuntimeCSSUsesValidatedNotificationSettingsAndETag(t *testing.T) {
	server := &Server{Config: config.Default()}
	server.Config.Server.Notifications.WebUI = config.WebUINotificationConfig{Position: "bottom-left", Duration: 0, WarningDuration: 4}
	server.Config.Web.UI.Accent = "#007bff"
	request := httptest.NewRequest(http.MethodGet, "http://example.test/static/css/runtime.css", nil)
	response := httptest.NewRecorder()
	server.handleRuntimeCSS(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "--toast-inset-block-end:1rem") || !strings.Contains(response.Body.String(), "--toast-inset-inline-start:1rem") || !strings.Contains(response.Body.String(), "--toast-duration:0s") || !strings.Contains(response.Body.String(), "--toast-duration-warning:4s") || !strings.Contains(response.Body.String(), "html.theme-light{--color-primary:") || !strings.Contains(response.Body.String(), "html.theme-auto{") {
		t.Fatalf("runtime CSS response = %d %q", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "http://example.test/static/css/runtime.css", nil)
	request.Header.Set("If-None-Match", response.Header().Get("ETag"))
	notModified := httptest.NewRecorder()
	server.handleRuntimeCSS(notModified, request)
	if notModified.Code != http.StatusNotModified {
		t.Fatalf("matching runtime CSS ETag returned %d", notModified.Code)
	}
	if runtimeCSSStamp(server.Config.Server.Notifications.WebUI, "#7950d8") == runtimeCSSStamp(server.Config.Server.Notifications.WebUI, "#007bff") {
		t.Fatal("runtime CSS stamp did not change with the configured accent")
	}
}

func TestRuntimeCSSMapsEveryNotificationCornerToLogicalInsets(t *testing.T) {
	tests := []struct {
		position string
		want     string
	}{
		{"top-right", "--toast-inset-block-start:1rem;--toast-inset-block-end:auto;--toast-inset-inline-start:auto;--toast-inset-inline-end:1rem"},
		{"top-left", "--toast-inset-block-start:1rem;--toast-inset-block-end:auto;--toast-inset-inline-start:1rem;--toast-inset-inline-end:auto"},
		{"bottom-right", "--toast-inset-block-start:auto;--toast-inset-block-end:1rem;--toast-inset-inline-start:auto;--toast-inset-inline-end:1rem"},
		{"bottom-left", "--toast-inset-block-start:auto;--toast-inset-block-end:1rem;--toast-inset-inline-start:1rem;--toast-inset-inline-end:auto"},
	}
	for _, test := range tests {
		t.Run(test.position, func(t *testing.T) {
			css := runtimeCSS(config.WebUINotificationConfig{Position: test.position, Duration: 3, WarningDuration: 5})
			if !strings.Contains(css, test.want) {
				t.Fatalf("runtime CSS for %s = %q, missing %q", test.position, css, test.want)
			}
			if !strings.Contains(css, "--z-toast:500") {
				t.Fatalf("runtime CSS for %s has wrong toast layer: %q", test.position, css)
			}
		})
	}
}

func TestServiceWorkerAndManifestUseBuildAndBasePath(t *testing.T) {
	server := &Server{version: "1.2.3", commitID: "abcdef0"}
	workerRequest := httptest.NewRequest(http.MethodGet, "http://example.test/sw.js", nil)
	worker := httptest.NewRecorder()
	server.handleServiceWorker(worker, workerRequest)
	if worker.Code != http.StatusOK || !strings.Contains(worker.Body.String(), "const CACHE_VERSION = '1.2.3-abcdef0'") || strings.Contains(worker.Body.String(), "__CACHE_VERSION__") {
		t.Fatalf("service worker response is not build-stamped: status %d body %s", worker.Code, worker.Body.String())
	}
	if worker.Header().Get("Cache-Control") != "no-cache" || worker.Header().Get("ETag") != `"1.2.3-abcdef0"` {
		t.Fatalf("service worker cache headers = %#v", worker.Header())
	}
	workerRequest = httptest.NewRequest(http.MethodGet, "http://example.test/sw.js", nil)
	workerRequest.Header.Set("If-None-Match", `W/"1.2.3-abcdef0"`)
	worker = httptest.NewRecorder()
	server.handleServiceWorker(worker, workerRequest)
	if worker.Code != http.StatusOK || worker.Body.Len() == 0 {
		t.Fatalf("matching service worker ETag returned status %d and %d bytes", worker.Code, worker.Body.Len())
	}

	manifest := httptest.NewRecorder()
	server.handleWebManifest(manifest, httptest.NewRequest(http.MethodGet, "http://example.test/manifest.json", nil))
	if manifest.Code != http.StatusOK || !strings.Contains(manifest.Body.String(), `"start_url": "/"`) || strings.Contains(manifest.Body.String(), "__BASE_PATH__") || strings.Contains(manifest.Body.String(), "__CACHE_VERSION__") {
		t.Fatalf("manifest response is not resolved: status %d body %s", manifest.Code, manifest.Body.String())
	}
	for _, required := range []string{`icon-192.png?v=1.2.3-abcdef0`, `icon-512.png?v=1.2.3-abcdef0`, `"purpose": "maskable"`} {
		if !strings.Contains(manifest.Body.String(), required) {
			t.Errorf("manifest is missing %q: %s", required, manifest.Body.String())
		}
	}
	if manifest.Header().Get("Cache-Control") != "no-cache" || manifest.Header().Get("ETag") != `"1.2.3-abcdef0"` {
		t.Fatalf("manifest cache headers = %#v", manifest.Header())
	}
	manifestRequest := httptest.NewRequest(http.MethodGet, "http://example.test/manifest.json", nil)
	manifestRequest.Header.Set("If-None-Match", `"old", "1.2.3-abcdef0"`)
	manifest = httptest.NewRecorder()
	server.handleWebManifest(manifest, manifestRequest)
	if manifest.Code != http.StatusNotModified || manifest.Body.Len() != 0 {
		t.Fatalf("matching manifest ETag returned status %d and %d bytes", manifest.Code, manifest.Body.Len())
	}
}

func TestServiceWorkerRegistrationChecksForFreshBuilds(t *testing.T) {
	content, err := staticFS.ReadFile("static/js/app.js")
	if err != nil {
		t.Fatal(err)
	}
	source := string(content)
	for _, required := range []string{
		"updateViaCache: 'none'",
		"function isInstalledApp()",
		"function removeServiceWorkers()",
		"name.indexOf('casspeed-') === 0",
		"!isInstalledApp() && !document.querySelector('meta[name=\"service-worker\"][content=\"required\"]')",
		"activateWaitingWorker(registration)",
		"registration.update().catch(function () {})",
		"document.visibilityState === 'visible'",
		"window.addEventListener('online', checkForUpdate)",
		"window.setInterval(checkForUpdate, 60 * 60 * 1000)",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("service worker registration does not implement %q", required)
		}
	}
	for _, required := range []string{
		"window.addEventListener('beforeinstallprompt'",
		"installPrompt.prompt()",
		"window.addEventListener('appinstalled'",
		"button.hidden = false",
	} {
		if !strings.Contains(source, required) {
			t.Errorf("help-page install action does not implement %q", required)
		}
	}
}
