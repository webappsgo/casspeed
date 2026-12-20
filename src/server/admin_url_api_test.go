package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
	"golang.org/x/net/html"
)

func TestAdminURLDetectionPageHasOnePageTitleAndNestedSectionHeadings(t *testing.T) {
	s := minimalServer()
	s.AdminHandler = admin.NewHandler(nil)
	recorder := httptest.NewRecorder()
	s.handleAdminURLDetectionPage(recorder, httptest.NewRequest(http.MethodGet, "/server/administration/url", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("page status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	root, err := html.Parse(strings.NewReader(recorder.Body.String()))
	if err != nil {
		t.Fatalf("parse rendered page: %v", err)
	}
	var headings []string
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && len(node.Data) == 2 && node.Data[0] == 'h' && node.Data[1] >= '1' && node.Data[1] <= '6' {
			var text strings.Builder
			var collect func(*html.Node)
			collect = func(child *html.Node) {
				if child.Type == html.TextNode {
					text.WriteString(child.Data)
				}
				for nested := child.FirstChild; nested != nil; nested = nested.NextSibling {
					collect(nested)
				}
			}
			collect(node)
			headings = append(headings, strings.ToLower(strings.TrimSpace(text.String())))
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(root)
	if len(headings) == 0 || headings[0] != "url detection" {
		t.Fatalf("heading order = %q, want URL Detection as the page title", headings)
	}
	seen := make(map[string]struct{}, len(headings))
	for _, heading := range headings {
		if _, duplicate := seen[heading]; duplicate {
			t.Fatalf("duplicate heading %q in %q", heading, headings)
		}
		seen[heading] = struct{}{}
	}
	if len(headings) < 4 {
		t.Fatalf("headings = %q, want the page title and three named setting sections", headings)
	}
}

func TestAdminURLDetectionAPIReportsConfiguredOriginAndScheme(t *testing.T) {
	server := minimalServer()
	response := httptest.NewRecorder()
	server.handleAdminURLDetectionAPI(response, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/url/settings", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET status = %d: %s", response.Code, response.Body.String())
	}
	var payload struct {
		OK   bool           `json:"ok"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if !payload.OK {
		t.Fatal("GET response did not report success")
	}
	for _, key := range []string{"public_origin", "url_detection", "detected_domains", "inferred_wildcard", "link_scheme", "http_notice"} {
		if _, ok := payload.Data[key]; !ok {
			t.Errorf("GET response is missing %q: %#v", key, payload.Data)
		}
	}
}

func TestAdminURLDetectionAPIAttributesInvalidPublicOrigin(t *testing.T) {
	server := minimalServer()
	request := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/url/settings", strings.NewReader(`{"public_origin":42}`))
	response := httptest.NewRecorder()
	server.handleAdminURLDetectionAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("PATCH status = %d, want 422: %s", response.Code, response.Body.String())
	}
	var payload struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Key != "server.public_origin" {
		t.Fatalf("validation key = %q, want server.public_origin", payload.Key)
	}
}
