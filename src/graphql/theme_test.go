package graphql

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/theme"
)

func TestThemeCSSUsesSharedPaletteAndAccessibleResponsiveRules(t *testing.T) {
	css := ThemeCSS()
	for _, palette := range []theme.ThemePalette{theme.ThemePaletteDark, theme.ThemePaletteLight} {
		for _, color := range []string{palette.Background, palette.Foreground, palette.Primary, palette.Success, palette.Warning, palette.Error, palette.Info, palette.Surface, palette.SurfaceAlt, palette.Border, palette.Muted} {
			if !strings.Contains(css, color) {
				t.Errorf("generated GraphiQL theme CSS is missing palette color %s", color)
			}
		}
	}
	for _, rule := range []string{"html.theme-dark", "html.theme-light", "html.theme-auto", "prefers-color-scheme:light", ".CodeMirror-scroll", "min-block-size:44px", ".graphiql-session-header{height:auto;min-block-size:52px", ".graphiql-editors{display:flex", "white-space:pre", "flex-direction:column;align-items:stretch"} {
		if !strings.Contains(css, rule) {
			t.Errorf("generated GraphiQL theme CSS is missing rule %q", rule)
		}
	}
}

func TestThemeCSSHandlerSupportsETagGetAndHead(t *testing.T) {
	css := ThemeCSS()
	etag := fmt.Sprintf("\"%x\"", sha256.Sum256([]byte(css)))
	get := httptest.NewRecorder()
	ThemeCSSHandler(get, httptest.NewRequest(http.MethodGet, "/static/css/graphql-theme.css", nil))
	if get.Code != http.StatusOK || get.Header().Get("Content-Type") != "text/css; charset=utf-8" || get.Header().Get("ETag") != etag || get.Body.String() != css {
		t.Fatalf("GET GraphiQL theme CSS = status %d, headers %#v, body matches=%t", get.Code, get.Header(), get.Body.String() == css)
	}

	conditionalRequest := httptest.NewRequest(http.MethodGet, "/static/css/graphql-theme.css", nil)
	conditionalRequest.Header.Set("If-None-Match", "W/"+etag)
	conditional := httptest.NewRecorder()
	ThemeCSSHandler(conditional, conditionalRequest)
	if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
		t.Fatalf("conditional GET = status %d, body %q", conditional.Code, conditional.Body.String())
	}

	head := httptest.NewRecorder()
	ThemeCSSHandler(head, httptest.NewRequest(http.MethodHead, "/static/css/graphql-theme.css", nil))
	if head.Code != http.StatusOK || head.Body.Len() != 0 || head.Header().Get("Content-Length") != fmt.Sprint(len(css)) || head.Header().Get("ETag") != etag {
		t.Fatalf("HEAD GraphiQL theme CSS = status %d, headers %#v, body %q", head.Code, head.Header(), head.Body.String())
	}
}

func TestThemeCSSHandlerRejectsUnsupportedMethods(t *testing.T) {
	response := httptest.NewRecorder()
	ThemeCSSHandler(response, httptest.NewRequest(http.MethodPost, "/static/css/graphql-theme.css", nil))
	if response.Code != http.StatusMethodNotAllowed || response.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST GraphiQL theme CSS = status %d, Allow %q", response.Code, response.Header().Get("Allow"))
	}
}
