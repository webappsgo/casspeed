package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"regexp"
	"strings"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
)

var staticAssetPathPattern = regexp.MustCompile(`(/static/[A-Za-z0-9._/-]+)(?:\?[^"'\s]*)?`)
var offlineFormTagPattern = regexp.MustCompile(`(?is)<form\b[^>]*>`)
var consentFormActionPattern = regexp.MustCompile(`(?i)\baction=["'][^"']*/server/consent(?:\?[^"']*)?["']`)

func (s *Server) assetStamp() string {
	version := strings.TrimSpace(s.version)
	commit := strings.TrimSpace(s.commitID)
	if commit == "" {
		commit = strings.TrimSpace(s.buildDate)
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	if version == "" {
		version = "devel"
	}
	if commit == "" {
		commit = "unknown"
	}
	return version + "-" + commit
}

func (s *Server) buildStampMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Build", s.assetStamp())
		next.ServeHTTP(w, r)
	})
}

func (s *Server) pageAssetMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiBasePath := "/api/v1"
		if s.Config != nil {
			apiBasePath = s.Config.APIBasePath()
		}
		if r.Method != http.MethodGet || requestutil.IsHeadRequest(r.Context()) || isAPIRequestPath(r.URL.Path, apiBasePath) || strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
			next.ServeHTTP(w, r)
			return
		}
		recorder := newHeadResponse()
		next.ServeHTTP(recorder, r)
		for key, values := range recorder.header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		body := recorder.body.Bytes()
		if strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") {
			stamp := s.assetStamp()
			if !bytes.Contains(body, []byte(`name="build-stamp"`)) {
				meta := `<meta name="build-stamp" content="` + template.HTMLEscapeString(stamp) + `">`
				body = bytes.Replace(body, []byte("</head>"), []byte(meta+"</head>"), 1)
			}
			body = staticAssetPathPattern.ReplaceAllFunc(body, func(asset []byte) []byte {
				path := strings.SplitN(string(asset), "?", 2)[0]
				if strings.HasSuffix(path, "/static/css/runtime.css") {
					settings, accent := s.runtimeCSSConfig()
					return append([]byte(path), []byte("?v="+runtimeCSSStamp(settings, accent))...)
				}
				return append([]byte(path), []byte("?v="+stamp)...)
			})
			prefix := requestPathPrefix(r)
			links := ""
			if !bytes.Contains(body, []byte("/static/css/runtime.css")) {
				settings, accent := s.runtimeCSSConfig()
				links += fmt.Sprintf(`<link rel="stylesheet" href="%s/static/css/runtime.css?v=%s">`, prefix, runtimeCSSStamp(settings, accent))
			}
			if !bytes.Contains(body, []byte(`rel="manifest"`)) {
				links += fmt.Sprintf(`<link rel="manifest" href="%s/manifest.json">`, prefix)
			}
			if !bytes.Contains(body, []byte(`sizes="32x32"`)) {
				links += fmt.Sprintf(`<link rel="icon" type="image/png" sizes="32x32" href="%s/static/icons/favicon-32.png?v=%s">`, prefix, stamp)
			}
			if !bytes.Contains(body, []byte(`sizes="16x16"`)) {
				links += fmt.Sprintf(`<link rel="icon" type="image/png" sizes="16x16" href="%s/static/icons/favicon-16.png?v=%s">`, prefix, stamp)
			}
			if !bytes.Contains(body, []byte(`sizes="48x48"`)) {
				links += fmt.Sprintf(`<link rel="icon" type="image/png" sizes="48x48" href="%s/static/icons/favicon-48.png?v=%s">`, prefix, stamp)
			}
			if !bytes.Contains(body, []byte(`rel="apple-touch-icon"`)) {
				links += fmt.Sprintf(`<link rel="apple-touch-icon" sizes="180x180" href="%s/static/icons/icon-180.png?v=%s"><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">`, prefix, stamp)
			}
			if links != "" {
				body = bytes.Replace(body, []byte("</head>"), []byte(links+"</head>"), 1)
			}
			w.Header().Set("ETag", `"`+s.assetStamp()+`"`)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(body)))
		}
		if recorder.status != 0 {
			w.WriteHeader(recorder.status)
		}
		_, _ = w.Write(body)
	})
}

func (s *Server) offlinePageMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || requestutil.IsHeadRequest(r.Context()) || !s.offlinePageQueryAllowed(r) || requestIsPrivatePage(r) || !s.offlinePageAllowed(r) {
			next.ServeHTTP(w, r)
			return
		}
		if _, err := r.Cookie(sessionPolicy(s.Config, true).cookieName); err == nil {
			next.ServeHTTP(w, r)
			return
		}
		if _, err := r.Cookie(sessionPolicy(s.Config, false).cookieName); err == nil {
			next.ServeHTTP(w, r)
			return
		}
		if pageIdentityFromRequest(r) != nil || r.Header.Get("Authorization") != "" || hasVisitorSpecificOfflineCookie(r) {
			next.ServeHTTP(w, r)
			return
		}
		recorder := newHeadResponse()
		next.ServeHTTP(recorder, r)
		for key, values := range recorder.header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		body := recorder.body.Bytes()
		if recorder.status == http.StatusOK && strings.HasPrefix(strings.ToLower(w.Header().Get("Content-Type")), "text/html") && !hasPageSpecificForm(body) {
			variant := s.offlinePageVariant(r)
			w.Header().Set("X-Offline-Cache", "public")
			w.Header().Set("X-Offline-Variant", variant)
			addVary(w.Header(), "Cookie")
			addVary(w.Header(), "Accept-Language")
			body = addOfflineVariantMeta(body, variant)
		}
		if recorder.status != 0 {
			w.WriteHeader(recorder.status)
		}
		_, _ = w.Write(body)
	})
}

func hasVisitorSpecificOfflineCookie(r *http.Request) bool {
	for _, cookie := range r.Cookies() {
		switch cookie.Name {
		case "theme", "lang", "cookie_consent", preferenceCSRFCookie, "casspeed_build":
			continue
		default:
			return true
		}
	}
	return false
}

func requestIsPrivatePage(r *http.Request) bool {
	for _, cookie := range r.Cookies() {
		name := strings.ToLower(cookie.Name)
		if strings.Contains(name, "session") || strings.Contains(name, "token") || strings.Contains(name, "owner") {
			return true
		}
	}
	return false
}

func (s *Server) offlinePageAllowed(r *http.Request) bool {
	path := requestRoutePath(r)
	if s != nil {
		for _, page := range s.PageRegistry() {
			if page.Audience == "public" && registeredPathMatches(page.Path, path) {
				return true
			}
		}
	}
	switch path {
	case "/server/about", "/server/terms":
		return true
	default:
		return false
	}
}

func (s *Server) offlinePageQueryAllowed(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	values := r.URL.Query()
	if len(values) == 0 {
		return true
	}
	if len(values) != 1 || len(values["lang"]) != 1 || values.Get("lang") == "" {
		return false
	}
	return s != nil && s.isLanguageAvailable(values.Get("lang"))
}

func hasPageSpecificForm(body []byte) bool {
	for _, tag := range offlineFormTagPattern.FindAll(body, -1) {
		lower := strings.ToLower(string(tag))
		if strings.Contains(lower, `class="theme-toggle-form"`) || strings.Contains(lower, `method="dialog"`) || consentFormActionPattern.MatchString(lower) {
			continue
		}
		return true
	}
	return false
}

func addOfflineVariantMeta(body []byte, variant string) []byte {
	meta := []byte(`<meta name="offline-variant" content="` + template.HTMLEscapeString(variant) + `">`)
	return bytes.Replace(body, []byte("</head>"), append(meta, []byte("</head>")...), 1)
}

func (s *Server) offlinePageVariant(r *http.Request) string {
	theme := s.readPreferenceState(r).Theme
	language, _ := requestLanguage(r)
	consent := readConsent(r)
	bits := fmt.Sprintf("%t%t%t", consent.Essential, consent.Preferences, consent.Analytics)
	digest := sha256.Sum256([]byte(theme + "." + language + "." + bits))
	return hex.EncodeToString(digest[:12])
}

func (s *Server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	content, err := staticFS.ReadFile("static/sw.js")
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	prefix := requestPathPrefix(r)
	content = bytes.ReplaceAll(content, []byte("__CACHE_VERSION__"), []byte(s.assetStamp()))
	content = bytes.ReplaceAll(content, []byte("__BASE_PATH__"), []byte(template.JSEscapeString(prefix)))
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	setBuildStampETag(w, s.assetStamp())
	w.Header().Set("Service-Worker-Allowed", prefix+"/")
	_, _ = w.Write(content)
}

func (s *Server) handleWebManifest(w http.ResponseWriter, r *http.Request) {
	content, err := staticFS.ReadFile("static/manifest.json")
	if err != nil {
		writeLocalizedHTTPError(w, r, http.StatusInternalServerError)
		return
	}
	prefix := requestPathPrefix(r)
	content = bytes.ReplaceAll(content, []byte("__BASE_PATH__"), []byte(template.JSEscapeString(prefix)))
	content = bytes.ReplaceAll(content, []byte("__CACHE_VERSION__"), []byte(s.assetStamp()))
	w.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	setBuildStampETag(w, s.assetStamp())
	if requestMatchesETag(r, w.Header().Get("ETag")) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = io.Copy(w, bytes.NewReader(content))
}

func setBuildStampETag(w http.ResponseWriter, stamp string) {
	etag := `"` + stamp + `"`
	w.Header().Set("ETag", etag)
}

func requestMatchesETag(r *http.Request, etag string) bool {
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			return true
		}
	}
	return false
}
