package server

import (
	"html"
	"html/template"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"

	textutil "github.com/casapps/casspeed/src/common/httputil"
)

func (s *Server) frontendNegotiationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if isAPIRequestPath(path, s.Config.APIBasePath()) {
			next.ServeHTTP(w, r)
			return
		}
		if isAdminWebPath(path, configuredAdminPath(s.Config)) {
			if !isTextBrowserUserAgent(r.UserAgent()) {
				next.ServeHTTP(w, r)
				return
			}
			recorder := httptest.NewRecorder()
			next.ServeHTTP(recorder, r)
			if !strings.HasPrefix(strings.ToLower(recorder.Header().Get("Content-Type")), "text/html") {
				copyResponse(w, recorder)
				return
			}
			copyHTMLResponseHeaders(w, recorder)
			w.WriteHeader(recorder.Code)
			_, _ = w.Write([]byte(renderTextBrowserAdminPage(s, r, recorder.Body.String())))
			return
		}
		accept := strings.TrimSpace(strings.ToLower(r.Header.Get("Accept")))
		cookieNotificationPoll := r.Method == http.MethodGet && path == "/users/notifications"
		if !cookieNotificationPoll && (strings.HasPrefix(strings.ToLower(r.UserAgent()), "casspeed-cli/") || acceptsAPIContentType(accept, "application/json")) {
			if strings.TrimSuffix(strings.TrimPrefix(path, requestPathPrefix(r)), "/") == "/server/preferences/tokens" {
				w.Header().Set("Vary", "Accept")
				http.Error(w, http.StatusText(http.StatusNotAcceptable), http.StatusNotAcceptable)
				return
			}
			request := r.Clone(r.Context())
			urlCopy := *r.URL
			if path == "/" {
				urlCopy.Path = s.Config.APIBasePath()
			} else {
				urlCopy.Path = strings.TrimRight(s.Config.APIBasePath(), "/") + path
			}
			urlCopy.RawPath = ""
			request.URL = &urlCopy
			next.ServeHTTP(w, request)
			return
		}
		textRequested := acceptsAPIContentType(accept, "text/plain")
		if !textRequested && (!isHTTPToolUserAgent(r.UserAgent()) || (accept != "" && accept != "*/*")) {
			next.ServeHTTP(w, r)
			return
		}
		addVary(w.Header(), "User-Agent")
		addVary(w.Header(), "Accept")
		recorder := httptest.NewRecorder()
		next.ServeHTTP(recorder, r)
		if !strings.HasPrefix(strings.ToLower(recorder.Header().Get("Content-Type")), "text/html") {
			copyResponse(w, recorder)
			return
		}
		copyHTMLResponseHeaders(w, recorder)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		status := recorder.Code
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(textutil.HTML2TextConverter(recorder.Body.String(), 80)))
	})
}

var adminHTMLMainPattern = regexp.MustCompile(`(?is)<main\b[^>]*>(.*?)</main\s*>`)
var adminHTMLTitlePattern = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
var adminHTMLHeadingPattern = regexp.MustCompile(`(?is)<h1\b[^>]*>(.*?)</h1\s*>`)
var adminHTMLTagPattern = regexp.MustCompile(`<[^>]+>`)
var textBrowserAdminShell = template.Must(template.New("text-browser-admin").Parse(`<!doctype html><html lang="{{.Lang}}" dir="{{.Dir}}" {{if ne .Theme "auto"}}data-theme="{{.Theme}}"{{end}}><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>{{.Title}}</title><link rel="stylesheet" href="{{.CSS}}"><link rel="stylesheet" href="{{.RuntimeCSS}}"><link rel="stylesheet" href="{{.ComponentsCSS}}"><link rel="stylesheet" href="{{.AdminCSS}}"></head><body><a class="skip-link" href="#admin-main">{{.SkipContent}}</a><a class="skip-link" href="#admin-navigation">{{.SkipNavigation}}</a><header class="site-header"><nav id="admin-navigation" class="nav-links" aria-label="{{.Navigation}}"><a class="nav-link" href="{{.Root}}">{{.Dashboard}}</a><a class="nav-link" href="{{.Root}}settings">{{.Settings}}</a><a class="nav-link" href="{{.Root}}users">{{.Users}}</a><a class="nav-link" href="{{.Root}}logs">{{.Logs}}</a></nav></header><main id="admin-main"><h1>{{.Title}}</h1>{{.Content}}</main><footer class="site-footer"><a href="{{.Root}}">{{.Brand}}</a></footer></body></html>`))

func renderTextBrowserAdminPage(s *Server, r *http.Request, source string) string {
	title := "Administrator"
	if match := adminHTMLTitlePattern.FindStringSubmatch(source); len(match) == 2 {
		title = strings.TrimSpace(html.UnescapeString(adminHTMLTagPattern.ReplaceAllString(match[1], "")))
	}
	content := source
	if match := adminHTMLMainPattern.FindStringSubmatch(source); len(match) == 2 {
		content = match[1]
	} else if body := legacyMainPattern.FindStringSubmatch(source); len(body) == 2 {
		content = body[1]
	}
	if match := adminHTMLHeadingPattern.FindStringSubmatch(content); len(match) == 2 {
		heading := strings.TrimSpace(html.UnescapeString(adminHTMLTagPattern.ReplaceAllString(match[1], "")))
		if heading == title {
			content = adminHTMLHeadingPattern.ReplaceAllString(content, "")
		}
	}
	var rendered strings.Builder
	basePath := requestPathPrefix(r)
	root := prefixPagePath(basePath, "/server/"+configuredAdminPathFromRequest(r)+"/")
	language, direction := requestLanguage(r)
	state := s.readPreferenceState(r)
	catalog := serverAdminCatalog(r)
	_ = textBrowserAdminShell.Execute(&rendered, map[string]any{
		"Title": title, "Root": root, "Theme": state.Theme,
		"CSS":           prefixPagePath(basePath, "/static/css/common.css"),
		"RuntimeCSS":    prefixPagePath(basePath, "/static/css/runtime.css"),
		"ComponentsCSS": prefixPagePath(basePath, "/static/css/components.css"),
		"AdminCSS":      prefixPagePath(basePath, "/static/css/admin.css"),
		"Lang":          language, "Dir": direction,
		"SkipContent":    catalog.T("admin.legacy.skip_content", nil),
		"SkipNavigation": catalog.T("admin.legacy.skip_navigation", nil),
		"Navigation":     catalog.T("admin.legacy.navigation", nil),
		"Dashboard":      catalog.T("admin.legacy.dashboard", nil),
		"Settings":       catalog.T("admin.legacy.settings", nil),
		"Users":          catalog.T("admin.legacy.users", nil),
		"Logs":           catalog.T("admin.legacy.logs", nil),
		"Brand":          catalog.T("admin.legacy.brand", nil),
		"Content":        noJSHTML(template.HTML(content)),
	})
	return rendered.String()
}

func configuredAdminPathFromRequest(r *http.Request) string {
	path := r.URL.Path
	if prefix := requestPathPrefix(r); prefix != "" {
		path = strings.TrimPrefix(path, prefix)
	}
	const prefix = "/server/"
	if !strings.HasPrefix(path, prefix) {
		return "administration"
	}
	remainder := strings.TrimPrefix(path, prefix)
	if index := strings.IndexByte(remainder, '/'); index >= 0 {
		remainder = remainder[:index]
	}
	if remainder == "" {
		return "administration"
	}
	return remainder
}

func copyHTMLResponseHeaders(w http.ResponseWriter, recorder *httptest.ResponseRecorder) {
	for key, values := range recorder.Header() {
		if strings.EqualFold(key, "Content-Length") || strings.EqualFold(key, "Content-Encoding") {
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
}

func isAdminWebPath(path, adminPath string) bool {
	root := "/server/" + adminPath
	return path == root || strings.HasPrefix(path, root+"/")
}
