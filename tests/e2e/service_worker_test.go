//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const previousBuildWorker = `const CACHE = 'casspeed-cache-previous-build';
self.addEventListener('install', event => event.waitUntil(caches.open(CACHE)
  .then(cache => cache.put('/previous-build-marker', new Response('previous build')))
  .then(() => self.skipWaiting())));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));
self.addEventListener('fetch', event => {
  if (event.request.mode === 'navigate') event.respondWith(fetch(event.request).catch(() => new Response('previous offline page')));
});`

func TestStaleServiceWorkerUpdatesAndRecovers(t *testing.T) {
	tab, issues := newBrowser(t, false)
	proxyURL, setProxyUnavailable, recoveredProbeCount, setBuildMismatch := previousBuildWorkerProxy(t)
	if err := chromedp.Run(tab, chromedp.ActionFunc(func(ctx context.Context) error {
		_, err := page.AddScriptToEvaluateOnNewDocument(`
		const nativeMatchMedia = window.matchMedia.bind(window);
		window.matchMedia = query => query === '(display-mode: standalone)'
			? { matches: true, media: query, addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {}, dispatchEvent() { return false; } }
			: nativeMatchMedia(query);
		Object.defineProperty(navigator, 'standalone', { configurable: true, get: () => true });
		`).Do(ctx)
		return err
	})); err != nil {
		t.Fatalf("emulate installed app display mode: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Navigate(proxyURL+"/"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("load installed app with previous worker: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Poll(`!!document.querySelector('[data-pwa-update] button.btn-primary')`, new(bool), chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(20*time.Second))); err != nil {
		t.Fatalf("current build did not offer activation of its waiting worker: %v", err)
	}
	var beforeStamp string
	if err := chromedp.Run(tab, chromedp.Evaluate(`new URL(Array.from(document.scripts).find(node => node.src.includes('/static/js/app.js')).src).searchParams.get('v')`, &beforeStamp)); err != nil {
		t.Fatalf("read current app.js build stamp: %v", err)
	}
	if beforeStamp == "" {
		t.Fatal("current app.js has no build stamp")
	}
	if currentStamp := currentServiceWorkerStamp(t); currentStamp != beforeStamp {
		t.Fatalf("page app.js stamp %q does not match current worker stamp %q", beforeStamp, currentStamp)
	}
	var buildHeader string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(async () => (await fetch('/api/v1/health')).headers.get('X-Build'))()`, &buildHeader, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("read API build header: %v", err)
	}
	if buildHeader != beforeStamp {
		t.Fatalf("API build header %q does not match rendered build %q", buildHeader, beforeStamp)
	}
	setBuildMismatch(true)
	var mismatchedBuild string
	if err := chromedp.Run(tab, chromedp.Evaluate(`(async () => {
		const form = document.createElement('form');
		form.action = location.origin + '/server/about';
		const input = document.createElement('input');
		input.defaultValue = 'saved';
		input.value = 'edited';
		form.append(input);
		document.body.append(form);
		input.dispatchEvent(new Event('input', { bubbles: true }));
		const response = await fetch('/api/v1/health');
		return response.headers.get('X-Build');
	})()`, &mismatchedBuild, func(params *runtime.EvaluateParams) *runtime.EvaluateParams {
		return params.WithAwaitPromise(true)
	})); err != nil {
		t.Fatalf("request newer API build with a dirty form: %v", err)
	}
	if mismatchedBuild == "" || mismatchedBuild == beforeStamp {
		t.Fatalf("proxy did not return a different build stamp: %q", mismatchedBuild)
	}
	var updatePrompt bool
	if err := chromedp.Run(tab, chromedp.Poll(`(() => {
		const button = document.querySelector('[role="status"] button');
		return !!button && !button.hidden && /reload/i.test(button.textContent);
	})()`, &updatePrompt, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(5*time.Second))); err != nil || !updatePrompt {
		t.Fatalf("dirty form did not get an update reload button: visible=%t err=%v", updatePrompt, err)
	}
	setBuildMismatch(false)
	if err := chromedp.Run(tab, chromedp.Click("[data-pwa-update] button.btn-primary")); err != nil {
		t.Fatalf("activate current service worker: %v", err)
	}
	time.Sleep(300 * time.Millisecond)
	if err := chromedp.Run(tab, chromedp.WaitReady("body")); err != nil {
		t.Fatalf("wait for page after worker activation: %v", err)
	}
	if err := waitForCurrentBuild(tab, beforeStamp); err != nil {
		var diagnostics string
		_ = chromedp.Run(tab, chromedp.Poll(`(async () => {
			const registrations = navigator.serviceWorker ? await navigator.serviceWorker.getRegistrations() : [];
			return JSON.stringify({href: location.href, secure: isSecureContext, serviceWorker: typeof navigator.serviceWorker, controller: navigator.serviceWorker && navigator.serviceWorker.controller && navigator.serviceWorker.controller.scriptURL, registrations: registrations.map(item => ({scope: item.scope, active: item.active && item.active.scriptURL, waiting: item.waiting && item.waiting.scriptURL, installing: item.installing && item.installing.scriptURL}))});
		})()`, &diagnostics, chromedp.WithPollingTimeout(time.Second)))
		t.Fatalf("first current-build load: %v; browser state: %s", err, diagnostics)
	}
	if err := chromedp.Run(tab, chromedp.Navigate(proxyURL+"/"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("second current-build load: %v", err)
	}
	if err := waitForCurrentBuild(tab, beforeStamp); err != nil {
		t.Fatalf("second load did not retain the current build: %v", err)
	}
	if found := issues.snapshot(); len(found) > 0 {
		t.Fatalf("browser reported errors while replacing a previous worker: %v", found)
	}

	setProxyUnavailable(true)
	if err := chromedp.Run(tab,
		network.EmulateNetworkConditions(true, 0, -1, -1),
		chromedp.Navigate(proxyURL+"/stale-worker-offline-probe"),
		chromedp.WaitVisible("h1"),
	); err != nil {
		t.Fatalf("open uncached page while offline: %v", err)
	}
	var offlineHeading string
	if err := chromedp.Run(tab, chromedp.Text("h1", &offlineHeading)); err != nil || (!strings.Contains(strings.ToLower(offlineHeading), "offline") && !strings.Contains(strings.ToLower(offlineHeading), "could not be loaded")) {
		t.Fatalf("offline navigation heading = %q, err = %v", offlineHeading, err)
	}
	time.Sleep(10 * time.Second)
	if err := chromedp.Run(tab, network.EmulateNetworkConditions(false, 0, -1, -1)); err != nil {
		t.Fatalf("restore network after ten seconds offline: %v", err)
	}
	setProxyUnavailable(false)
	deadline := time.Now().Add(22 * time.Second)
	for recoveredProbeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if recoveredProbeCount() == 0 {
		t.Fatal("offline page did not retry its navigation after network restoration")
	}
	if err := chromedp.Run(tab, chromedp.Navigate(proxyURL+"/"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("open recovered page after automatic retry: %v", err)
	}
	var recoveredHeading string
	if err := chromedp.Run(tab, chromedp.Text("h1", &recoveredHeading)); err != nil || strings.Contains(strings.ToLower(recoveredHeading), "offline") {
		t.Fatalf("page did not recover after network restoration: heading=%q err=%v", recoveredHeading, err)
	}
}

func TestOrdinaryTabRemovesExistingServiceWorkerAndCaches(t *testing.T) {
	tab, _ := newBrowser(t, false)
	proxyURL, _, _, _ := previousBuildWorkerProxy(t)
	if err := chromedp.Run(tab, chromedp.Navigate(proxyURL+"/"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("open ordinary browser tab: %v", err)
	}
	if err := chromedp.Run(tab, chromedp.Evaluate(`navigator.serviceWorker.register('/sw.js').catch(() => {}); true`, new(bool))); err != nil {
		t.Fatalf("start previous service worker registration: %v", err)
	}
	var installed bool
	if err := chromedp.Run(tab, chromedp.Poll(`(async () => {
		const registrations = await navigator.serviceWorker.getRegistrations();
		return registrations.some(registration => registration.active);
	})()`, &installed, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(10*time.Second))); err != nil || !installed {
		t.Fatalf("previous service worker did not activate: installed=%v err=%v", installed, err)
	}
	if err := chromedp.Run(tab, chromedp.Navigate(proxyURL+"/"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("reload site in ordinary browser tab: %v", err)
	}
	var removed bool
	if err := chromedp.Run(tab, chromedp.Poll(`(async () => {
		const registrations = await navigator.serviceWorker.getRegistrations();
		if (!window.caches) return registrations.length === 0;
		const appCaches = (await window.caches.keys()).filter(name => name.startsWith('casspeed-'));
		return registrations.length === 0 && appCaches.length === 0;
	})()`, &removed, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(10*time.Second))); err != nil {
		t.Fatalf("ordinary tab did not remove its previous worker and caches: %v", err)
	}
	if !removed {
		t.Fatal("ordinary tab retained a service worker or app cache")
	}
}

func previousBuildWorkerProxy(t *testing.T) (string, func(bool), func() int32, func(bool)) {
	t.Helper()
	target, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse application URL: %v", err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	var buildMismatch atomic.Bool
	proxy.ModifyResponse = func(response *http.Response) error {
		if response.Request.URL.Path == "/api/v1/health" && buildMismatch.Load() {
			response.Header.Set("X-Build", "next-build")
		}
		return nil
	}
	var servePrevious atomic.Bool
	servePrevious.Store(true)
	var unavailable atomic.Bool
	var recoveredProbes atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stale-worker-offline-probe" {
			if unavailable.Load() {
				if connection, _, err := w.(http.Hijacker).Hijack(); err == nil {
					_ = connection.Close()
				}
				return
			}
			recoveredProbes.Add(1)
		}
		if r.URL.Path == "/sw.js" && servePrevious.CompareAndSwap(true, false) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			_, _ = w.Write([]byte(previousBuildWorker))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	if err := server.Listener.Close(); err != nil {
		t.Fatalf("close local test listener: %v", err)
	}
	listener, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen for test proxy: %v", err)
	}
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	browser, err := url.Parse(browserURL)
	if err != nil {
		t.Fatalf("parse browser URL: %v", err)
	}
	return fmt.Sprintf("https://%s:%d", browser.Hostname(), listener.Addr().(*net.TCPAddr).Port), unavailable.Store, recoveredProbes.Load, buildMismatch.Store
}

func waitForCurrentBuild(tab context.Context, expectedStamp string) error {
	var current bool
	return chromedp.Run(tab, chromedp.Poll(`(async () => {
		const scripts = Array.from(document.scripts).filter(node => node.src.includes('/static/js/app.js'));
		const stamp = scripts.length ? new URL(scripts[scripts.length - 1].src).searchParams.get('v') : '';
		if (!navigator.serviceWorker || !navigator.serviceWorker.controller) return false;
		if (!window.caches) return stamp === `+strconvQuote(expectedStamp)+`;
		const names = (await window.caches.keys()).filter(name => name.startsWith('casspeed-cache-'));
		return stamp === `+strconvQuote(expectedStamp)+` && names.length === 1 && names[0] === 'casspeed-cache-' + stamp;
	})()`, &current, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(15*time.Second)))
}

func currentServiceWorkerStamp(t *testing.T) string {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Get(baseURL + "/sw.js")
	if err != nil {
		t.Fatalf("read current service worker: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatalf("read current service worker body: %v", err)
	}
	match := regexp.MustCompile(`const CACHE_VERSION = '([^']+)'`).FindSubmatch(body)
	if response.StatusCode != http.StatusOK || len(match) != 2 {
		t.Fatalf("current service worker response = %d, no cache version found", response.StatusCode)
	}
	return string(match[1])
}

func strconvQuote(value string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(value, `\`, `\\`), `"`, `\"`) + `"`
}
