//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
	"golang.org/x/net/html"
)

var (
	baseURL       string
	browserURL    string
	chromeURL     string
	setupToken    string
	operatorToken string
	adminUser     string
	adminPassword string
	setupCompleted bool
)

func TestMain(m *testing.M) {
	baseURL = strings.TrimRight(os.Getenv("CASSPEED_E2E_URL"), "/")
	browserURL = strings.TrimRight(os.Getenv("CASSPEED_E2E_BROWSER_URL"), "/")
	chromeURL = os.Getenv("CASSPEED_E2E_CHROME")
	setupToken = os.Getenv("CASSPEED_E2E_SETUP_TOKEN")
	operatorToken = os.Getenv("CASSPEED_E2E_OPERATOR_TOKEN")
	adminUser = "e2e-admin"
	adminPassword = "E2E-Casspeed-Password-9283!"
	if baseURL == "" || browserURL == "" || chromeURL == "" || setupToken == "" || operatorToken == "" {
		fmt.Fprintln(os.Stderr, "E2E server, Chromium, and isolated setup credentials are required")
		os.Exit(2)
	}
	if err := awaitServer(baseURL, 45*time.Second); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if strings.TrimSpace(os.Getenv("CASSPEED_E2E_TEST_REGEX")) != "TestNoJSSetupWizard" {
		if err := completeSetup(baseURL, setupToken); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		setupCompleted = true
	}
	os.Exit(m.Run())
}

func awaitServer(origin string, timeout time.Duration) error {
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := client.Get(origin + "/api/v1/server/healthz")
		if err == nil {
			_ = response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return fmt.Errorf("E2E server did not become ready within %s", timeout)
}

func completeSetup(origin, token string) error {
	endpoint := origin + "/api/v1/server/administration/setup"
	client := &http.Client{Timeout: 10 * time.Second}
	post := func(action string, input any) ([]byte, error) {
		payload, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		request, err := http.NewRequest(http.MethodPost, endpoint+"/"+action, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		defer func() { _ = response.Body.Close() }()
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if readErr != nil {
			return nil, readErr
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return nil, fmt.Errorf("setup action %s returned HTTP %d: %s", action, response.StatusCode, strings.TrimSpace(string(body)))
		}
		return body, nil
	}
	if _, err := post("verify", map[string]any{}); err != nil {
		return fmt.Errorf("verify isolated setup token: %w", err)
	}
	steps := []struct {
		action string
		data   any
	}{
		{"account", map[string]any{"admin_username": adminUser, "admin_email": "e2e@example.test", "admin_password": adminPassword}},
		{"token", map[string]any{}},
		{"config", map[string]any{"app_name": "CasSpeed E2E", "mode": "production", "timezone": "UTC"}},
		{"security", map[string]any{"backup_encryption_password": "", "enable_2fa": false}},
		{"services", map[string]any{"enable_ssl": false, "enable_users": true}},
	}
	for _, step := range steps {
		if _, err := post(step.action, step.data); err != nil {
			return fmt.Errorf("complete setup action %s: %w", step.action, err)
		}
	}
	if _, err := post("complete", map[string]any{}); err != nil {
		return fmt.Errorf("finish setup: %w", err)
	}
	return nil
}

func newBrowser(t *testing.T, noJavaScript bool) (context.Context, *browserIssueLog) {
	return newBrowserWithTimeout(t, noJavaScript, 5*time.Minute)
}

func newBrowserWithTimeout(t *testing.T, noJavaScript bool, timeout time.Duration) (context.Context, *browserIssueLog) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	allocator, cancelAllocator := chromedp.NewRemoteAllocator(ctx, chromeURL)
	tab, cancelTab := chromedp.NewContext(allocator, chromedp.WithNewBrowserContext())
	issues := &browserIssueLog{}
	chromedp.ListenTarget(tab, func(event any) {
		switch value := event.(type) {
		case *network.EventRequestWillBeSent:
			issues.record(value.RequestID, value.Request.URL)
		case *runtime.EventExceptionThrown:
			issues.add(value.ExceptionDetails.Text)
		case *runtime.EventConsoleAPICalled:
			if value.Type == runtime.APITypeError || value.Type == runtime.APITypeWarning {
				if len(value.Args) == 0 {
					issues.add("console " + string(value.Type))
				}
				for _, argument := range value.Args {
					if argument.Value != nil {
						issues.add(fmt.Sprint(argument.Value))
					}
				}
			}
		case *network.EventLoadingFailed:
			requestURL := issues.requestURL(value.RequestID)
			if value.ErrorText != "net::ERR_ABORTED" && !strings.HasPrefix(requestURL, "data:") && !issues.isGravatarRequest(value.RequestID) {
				issues.add(value.ErrorText + " " + string(value.RequestID) + " " + requestURL)
			}
		}
	})
	startup := []chromedp.Action{network.Enable(), runtime.Enable()}
	if noJavaScript {
		startup = append(startup, chromedp.ActionFunc(func(ctx context.Context) error {
			return emulation.SetUserAgentOverride("Lynx/2.9").Do(ctx)
		}))
	}
	if err := chromedp.Run(tab, startup...); err != nil {
		cancelTab()
		cancelAllocator()
		cancel()
		t.Fatalf("start Chromium page: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			captureFailureArtifact(tab, t)
		}
		cancelTab()
		cancelAllocator()
		cancel()
	})
	return tab, issues
}

func navigateAndWaitForPath(ctx context.Context, target, path string) error {
	navigationContext, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return chromedp.Run(navigationContext, chromedp.ActionFunc(func(ctx context.Context) error {
		_, _, errorText, err := page.Navigate(target).Do(ctx)
		if err != nil {
			return err
		}
		if errorText != "" {
			return fmt.Errorf("page navigation failed: %s", errorText)
		}
		return nil
	}), waitForPath(path), chromedp.ActionFunc(func(ctx context.Context) error {
		for {
			var readyState string
			if err := chromedp.Evaluate("document.readyState", &readyState).Do(ctx); err != nil {
				return err
			}
			if readyState == "complete" {
				return nil
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
	}))
}

type browserIssueLog struct {
	mu       sync.Mutex
	values   []string
	requests map[network.RequestID]string
}

func (issues *browserIssueLog) add(issue string) {
	issues.mu.Lock()
	issues.values = append(issues.values, issue)
	issues.mu.Unlock()
}

func (issues *browserIssueLog) record(id network.RequestID, target string) {
	issues.mu.Lock()
	if issues.requests == nil {
		issues.requests = make(map[network.RequestID]string)
	}
	issues.requests[id] = target
	issues.mu.Unlock()
}

func (issues *browserIssueLog) isGravatarRequest(id network.RequestID) bool {
	target := issues.requestURL(id)
	parsed, err := url.Parse(target)
	return err == nil && (parsed.Hostname() == "gravatar.com" || parsed.Hostname() == "www.gravatar.com")
}

func (issues *browserIssueLog) requestURL(id network.RequestID) string {
	issues.mu.Lock()
	target := issues.requests[id]
	issues.mu.Unlock()
	return target
}

func (issues *browserIssueLog) snapshot() []string {
	issues.mu.Lock()
	defer issues.mu.Unlock()
	return append([]string(nil), issues.values...)
}

func captureFailureArtifact(ctx context.Context, t *testing.T) {
	t.Helper()
	artifactCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	root := os.Getenv("CASSPEED_E2E_ARTIFACT_DIR")
	if root == "" {
		return
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Errorf("create E2E artifact directory: %v", err)
		return
	}
	name := regexp.MustCompile(`[^a-zA-Z0-9_.-]+`).ReplaceAllString(t.Name(), "_")
	var htmlText string
	if err := chromedp.Run(artifactCtx, chromedp.OuterHTML("html", &htmlText)); err == nil {
		if err := os.WriteFile(filepath.Join(root, name+".html"), []byte(htmlText), 0600); err != nil {
			t.Errorf("write E2E page artifact: %v", err)
		}
	}
	var screenshot []byte
	if err := chromedp.Run(artifactCtx, chromedp.CaptureScreenshot(&screenshot)); err == nil {
		if err := os.WriteFile(filepath.Join(root, name+".png"), screenshot, 0600); err != nil {
			t.Errorf("write E2E screenshot artifact: %v", err)
		}
	}
}

func validateSSR(t *testing.T, body []byte) {
	t.Helper()
	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("parse server-rendered document: %v", err)
	}
	seen := map[string]bool{}
	var title string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode {
			seen[node.Data] = true
			if node.Data == "title" && node.FirstChild != nil {
				title = strings.TrimSpace(node.FirstChild.Data)
			}
			if node.Data == "html" {
				for _, attribute := range node.Attr {
					if attribute.Key == "lang" && attribute.Val != "" {
						seen["lang"] = true
					}
				}
			}
			if node.Data == "meta" {
				meta := map[string]string{}
				for _, attribute := range node.Attr {
					meta[attribute.Key] = attribute.Val
				}
				if strings.EqualFold(meta["charset"], "utf-8") {
					seen["charset"] = true
				}
				if meta["name"] == "viewport" && strings.Contains(meta["content"], "width=device-width") {
					seen["viewport"] = true
				}
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	for _, item := range []string{"html", "head", "body", "main", "title", "lang", "charset", "viewport"} {
		if !seen[item] {
			t.Errorf("SSR document is missing %s", item)
		}
	}
	if title == "" {
		t.Error("SSR document has an empty title")
	}
	if bytes.Contains(body, []byte(`<div id="app"`)) {
		t.Error("SSR response contains an empty client-rendered app shell")
	}
}

func htmlTextContent(source string) string {
	var output strings.Builder
	var walk func(*html.Node)
	parsed, err := html.Parse(strings.NewReader(source))
	if err != nil {
		return ""
	}
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			output.WriteString(node.Data)
			output.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(parsed)
	return strings.Join(strings.Fields(output.String()), " ")
}
