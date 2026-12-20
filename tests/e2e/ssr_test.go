//go:build e2e

package e2e

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"
)

func TestSSRSpecAndAnonymousSpeedTestShareFlow(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	homeRequest, err := http.NewRequest(http.MethodGet, baseURL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	homeRequest.Header.Set("User-Agent", "Lynx/2.9.0")
	homeResponse, err := client.Do(homeRequest)
	if err != nil {
		t.Fatal(err)
	}
	homeBody, err := io.ReadAll(homeResponse.Body)
	_ = homeResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if homeResponse.StatusCode != http.StatusOK {
		t.Fatalf("SSR home status = %d", homeResponse.StatusCode)
	}
	validateSSR(t, homeBody)
	if !strings.Contains(htmlTextContent(string(homeBody)), "speed") || !strings.Contains(string(homeBody), "speed-test-upload") {
		t.Fatal("SSR home is missing its speed-test content or no-JavaScript upload form")
	}
	csrf := hiddenInputValue(t, homeBody, "csrf_token")

	var payload bytes.Buffer
	writer := multipart.NewWriter(&payload)
	if err := writer.WriteField("csrf_token", csrf); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("payload", "measurement.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(bytes.Repeat([]byte("casspeed-e2e"), 4096)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	startRequest, err := http.NewRequest(http.MethodPost, baseURL+"/speed-tests", &payload)
	if err != nil {
		t.Fatal(err)
	}
	startRequest.Header.Set("User-Agent", "Lynx/2.9.0")
	startRequest.Header.Set("Origin", baseURL)
	startRequest.Header.Set("Content-Type", writer.FormDataContentType())
	startResponse, err := client.Do(startRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = startResponse.Body.Close()
	if startResponse.StatusCode != http.StatusSeeOther {
		t.Fatalf("no-JavaScript speed-test submission returned %d, want 303", startResponse.StatusCode)
	}
	resultURL := startResponse.Header.Get("Location")
	if !strings.HasPrefix(resultURL, "/speed-tests/") {
		t.Fatalf("speed-test redirect location = %q", resultURL)
	}
	resultResponse, err := client.Get(baseURL + resultURL)
	if err != nil {
		t.Fatal(err)
	}
	resultBody, err := io.ReadAll(resultResponse.Body)
	_ = resultResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resultResponse.StatusCode != http.StatusOK {
		t.Fatalf("private result status = %d", resultResponse.StatusCode)
	}
	validateSSR(t, resultBody)
	if !strings.Contains(htmlTextContent(string(resultBody)), "Upload") || !strings.Contains(string(resultBody), `action="/speed-tests/`) {
		t.Fatal("SSR result does not contain the measured upload or share action")
	}
	resultCSRF := hiddenInputValue(t, resultBody, "csrf_token")
	resultPath, err := url.Parse(resultURL)
	if err != nil {
		t.Fatal(err)
	}
	shareRequest, err := http.NewRequest(http.MethodPost, baseURL+resultPath.Path, strings.NewReader(url.Values{"csrf_token": {resultCSRF}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	shareRequest.Header.Set("Origin", baseURL)
	shareRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	shareResponse, err := client.Do(shareRequest)
	if err != nil {
		t.Fatal(err)
	}
	_ = shareResponse.Body.Close()
	if shareResponse.StatusCode != http.StatusSeeOther || !strings.HasPrefix(shareResponse.Header.Get("Location"), "/shares/") {
		t.Fatalf("share creation returned status %d and location %q", shareResponse.StatusCode, shareResponse.Header.Get("Location"))
	}
	sharedResponse, err := client.Get(baseURL + shareResponse.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	sharedBody, err := io.ReadAll(sharedResponse.Body)
	_ = sharedResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if sharedResponse.StatusCode != http.StatusOK || !strings.Contains(htmlTextContent(string(sharedBody)), "Upload") {
		t.Fatalf("shared result page status/content mismatch: %d", sharedResponse.StatusCode)
	}
}

func TestSSRSpeedTestFormRejectsInvalidCSRF(t *testing.T) {
	var payload bytes.Buffer
	writer := multipart.NewWriter(&payload)
	if err := writer.WriteField("csrf_token", "invalid-e2e-csrf-token"); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("payload", "invalid-csrf.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("rejected")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, baseURL+"/speed-tests", &payload)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Origin", baseURL)
	request.Header.Set("Content-Type", writer.FormDataContentType())
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("speed-test form with an invalid CSRF token returned HTTP %d, want 403", response.StatusCode)
	}
}

func hiddenInputValue(t *testing.T, body []byte, name string) string {
	t.Helper()
	document, err := html.Parse(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var value string
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "input" {
			attributes := map[string]string{}
			for _, attribute := range node.Attr {
				attributes[attribute.Key] = attribute.Val
			}
			if attributes["name"] == name {
				value = attributes["value"]
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	visit(document)
	if value == "" {
		t.Fatalf("SSR form is missing hidden input %q", name)
	}
	return value
}
