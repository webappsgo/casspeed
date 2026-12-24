package graphql

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	commonTheme "github.com/casapps/casspeed/src/common/theme"
	"github.com/casapps/casspeed/src/theme"
)

// DetectTheme uses the shared application theme preference resolver.
func DetectTheme(r *http.Request) string {
	return theme.DetectTheme(r)
}

// GetThemeClass returns a safe class consumed by the shared project stylesheets.
func GetThemeClass(preference string) string {
	switch preference {
	case "light":
		return "theme-light"
	case "auto":
		return "theme-auto"
	default:
		return "theme-dark"
	}
}

// ThemeCSS returns the generated GraphiQL palette and layout overrides.
func ThemeCSS() string {
	dark := commonTheme.ThemePaletteDark
	light := commonTheme.ThemePaletteLight
	palette := func(name string, colors commonTheme.ThemePalette) string {
		return fmt.Sprintf("html.theme-%s,body.theme-%s{--graphiql-bg:%s;--graphiql-surface:%s;--graphiql-surface-alt:%s;--graphiql-text:%s;--graphiql-muted:%s;--graphiql-border:%s;--graphiql-primary:%s;--graphiql-secondary:%s;--graphiql-success:%s;--graphiql-warning:%s;--graphiql-error:%s;--graphiql-info:%s}", name, name, colors.Background, colors.Surface, colors.SurfaceAlt, colors.Foreground, colors.Muted, colors.Border, colors.Primary, colors.Secondary, colors.Success, colors.Warning, colors.Error, colors.Info)
	}
	return palette("dark", dark) + palette("light", light) + palette("auto", dark) +
		"@media(prefers-color-scheme:light){html.theme-auto,body.theme-auto{--graphiql-bg:" + light.Background + ";--graphiql-surface:" + light.Surface + ";--graphiql-surface-alt:" + light.SurfaceAlt + ";--graphiql-text:" + light.Foreground + ";--graphiql-muted:" + light.Muted + ";--graphiql-border:" + light.Border + ";--graphiql-primary:" + light.Primary + ";--graphiql-secondary:" + light.Secondary + ";--graphiql-success:" + light.Success + ";--graphiql-warning:" + light.Warning + ";--graphiql-error:" + light.Error + ";--graphiql-info:" + light.Info + "}}" +
		graphiQLLayoutCSS
}

// ThemeCSSHandler serves the palette-derived stylesheet with revalidation support.
func ThemeCSSHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	css := ThemeCSS()
	etag := fmt.Sprintf("\"%x\"", sha256.Sum256([]byte(css)))
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", etag)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
		if candidate == etag || candidate == "*" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", fmt.Sprint(len(css)))
		return
	}
	_, _ = w.Write([]byte(css))
}

const graphiQLLayoutCSS = `
.graphiql-container{box-sizing:border-box;min-block-size:38rem;max-inline-size:100%;min-inline-size:0;overflow:hidden;color:var(--graphiql-text);background:var(--graphiql-bg)}
.graphiql-container *{box-sizing:border-box;min-inline-size:0}
.graphiql-container .graphiql-sessions,.graphiql-container .graphiql-sidebar,.graphiql-container .graphiql-dialog,.graphiql-container .graphiql-doc-explorer,.graphiql-container .graphiql-response{color:var(--graphiql-text);background:var(--graphiql-surface)}
.graphiql-container button,.graphiql-container input,.graphiql-container textarea,.graphiql-container select{max-inline-size:100%;min-inline-size:44px;min-block-size:44px;color:var(--graphiql-text);background-color:var(--graphiql-surface);border:1px solid var(--graphiql-border)}
.graphiql-container button:disabled{color:var(--graphiql-muted);background:var(--graphiql-surface-alt);opacity:1;cursor:not-allowed}
.graphiql-container button:hover:not(:disabled){background:var(--graphiql-surface-alt);color:var(--graphiql-text)}
.graphiql-container .graphiql-execute-button:hover:not(:disabled){background:var(--graphiql-primary);color:var(--graphiql-bg)}
.graphiql-container button:focus-visible,.graphiql-container a:focus-visible,.graphiql-container [tabindex="0"]:focus-visible{outline:3px solid var(--graphiql-primary);outline-offset:2px}
.graphiql-container .graphiql-tab-button,.graphiql-container .graphiql-tab-add,.graphiql-container .graphiql-toolbar-button,.graphiql-container .graphiql-execute-button{min-inline-size:44px;min-block-size:44px}
.graphiql-container .graphiql-session-header{height:auto;min-block-size:52px;flex-wrap:wrap;align-items:center;flex-shrink:0}
.graphiql-container .graphiql-tab-button{padding-block:0}
.graphiql-container .graphiql-tab-button,.graphiql-container .graphiql-tab-add,.graphiql-container [data-name="headers"],.graphiql-container [data-name="variables"]{color:var(--graphiql-text);background:var(--graphiql-surface-alt);border-color:var(--graphiql-border)}
.graphiql-container .graphiql-tab-button,.graphiql-container .graphiql-execute-button{padding-inline:var(--space-3)}
.graphiql-container .graphiql-execute-button{color:var(--graphiql-bg);background:var(--graphiql-primary);border-color:var(--graphiql-primary)}
.graphiql-container .graphiql-toolbar-button{color:var(--graphiql-text);background:var(--graphiql-surface-alt)}
.graphiql-container .CodeMirror,.graphiql-container .CodeMirror-gutters,.graphiql-container .CodeMirror-scroll,.graphiql-container .CodeMirror-lines{max-inline-size:100%;color:var(--graphiql-text);background:var(--graphiql-bg)}
.graphiql-container .CodeMirror{inline-size:100%!important;min-inline-size:44px;flex:1 1 auto}
.graphiql-container .graphiql-query-editor .graphiql-editor{block-size:18rem;flex:1 1 18rem}
.graphiql-container .graphiql-query-editor .CodeMirror{block-size:100%!important;min-block-size:18rem}
.graphiql-container .CodeMirror-gutters{background:var(--graphiql-surface-alt);border-inline-end:1px solid var(--graphiql-border)}
.graphiql-container .CodeMirror-scroll{min-inline-size:44px;min-block-size:44px;overflow:auto!important;overscroll-behavior:contain;scrollbar-gutter:stable}
.graphiql-container .CodeMirror-sizer{max-inline-size:100%;min-inline-size:0!important}
.graphiql-container .CodeMirror-lines,.graphiql-container .CodeMirror pre{white-space:pre;overflow-wrap:normal;word-break:normal}
.graphiql-container .CodeMirror-linenumber,.graphiql-container .cm-comment{color:var(--graphiql-muted)}
.graphiql-container .cm-property,.graphiql-container .cm-attribute,.graphiql-container .cm-keyword{color:var(--graphiql-primary)}
.graphiql-container .cm-string,.graphiql-container .cm-string-2,.graphiql-container .cm-atom{color:var(--graphiql-success)}
.graphiql-container .cm-number,.graphiql-container .cm-builtin{color:var(--graphiql-warning)}
.graphiql-container .cm-def,.graphiql-container .cm-variable-2{color:var(--graphiql-info)}
.graphiql-container .graphiql-editors{display:flex;flex:1 1 auto;flex-direction:column;max-inline-size:100%;min-inline-size:0}
.graphiql-container .graphiql-query-editor,.graphiql-container .graphiql-editor,.graphiql-container .graphiql-editor-tools,.graphiql-container .graphiql-response{max-inline-size:100%;min-inline-size:0;overflow:auto}
.graphiql-container .graphiql-editor-tools button[data-name="variables"],.graphiql-container .graphiql-editor-tools button[data-name="headers"]{color:var(--graphiql-text);background:var(--graphiql-surface-alt)}
.graphiql-container .CodeMirror textarea{inline-size:1px!important;block-size:1px!important;min-inline-size:1px!important;min-block-size:1px!important;clip-path:inset(50%);overflow:hidden}
.graphiql-container a{min-block-size:44px;display:inline-flex;align-items:center;color:var(--graphiql-primary)}
.graphiql-container .graphiql-logo-link{min-inline-size:44px;min-block-size:44px}
@media(max-width:47.999rem){.graphiql-container{min-block-size:34rem}.graphiql-container .graphiql-query-editor{min-block-size:32rem;flex-direction:column;align-items:stretch}.graphiql-container .graphiql-toolbar{inline-size:100%;flex-direction:row;flex-wrap:wrap}.graphiql-container .graphiql-editor-tools{flex-wrap:wrap;cursor:default}.graphiql-container .graphiql-editor-tool{min-block-size:12rem}.graphiql-container .graphiql-query-editor,.graphiql-container .graphiql-editor,.graphiql-container .graphiql-editor-tools,.graphiql-container .graphiql-response{inline-size:100%;max-inline-size:100%}.graphiql-container .graphiql-tab-button{max-inline-size:calc(100vw - 8rem);overflow:hidden;text-overflow:ellipsis}}
@media(min-width:48rem) and (max-width:63.999rem){.graphiql-container .graphiql-query-editor{min-inline-size:0}.graphiql-container .graphiql-toolbar{flex-shrink:0}}
`
