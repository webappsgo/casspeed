package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"

	"github.com/casapps/casspeed/src/config"
)

func (s *Server) runtimeCSSConfig() (config.WebUINotificationConfig, string) {
	if s.Config == nil {
		defaults := config.Default()
		return defaults.Server.Notifications.WebUI, defaults.Web.UI.Accent
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.Config.Server.Notifications.WebUI, s.Config.Web.UI.Accent
}

func runtimeCSS(settings config.WebUINotificationConfig, accent ...string) string {
	blockStart, blockEnd, inlineStart, inlineEnd := "1rem", "auto", "auto", "1rem"
	switch settings.Position {
	case "top-left":
		inlineStart, inlineEnd = "1rem", "auto"
	case "bottom-right":
		blockStart, blockEnd = "auto", "1rem"
	case "bottom-left":
		blockStart, blockEnd, inlineStart, inlineEnd = "auto", "1rem", "1rem", "auto"
	}
	css := fmt.Sprintf("@layer tokens{:root{--toast-inset-block-start:%s;--toast-inset-block-end:%s;--toast-inset-inline-start:%s;--toast-inset-inline-end:%s;--toast-duration:%ds;--toast-duration-warning:%ds;--z-toast:500}}\n", blockStart, blockEnd, inlineStart, inlineEnd, settings.Duration, settings.WarningDuration)
	if len(accent) == 0 || accent[0] == "" {
		return css
	}
	dark, light, ok := deriveAccentColors(accent[0])
	if !ok {
		return css
	}
	return css + fmt.Sprintf("@layer tokens{:root{--color-primary:%s;--color-primary-bg:%s}html.theme-light{--color-primary:%s;--color-primary-bg:%s}@media(prefers-color-scheme:light){html.theme-auto{--color-primary:%s;--color-primary-bg:%s}}}\n", dark.hex, dark.rgba, light.hex, light.rgba, light.hex, light.rgba)
}

func runtimeCSSStamp(settings config.WebUINotificationConfig, accent ...string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(runtimeCSS(settings, accent...))))
}

func (s *Server) handleRuntimeCSS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	settings, accent := s.runtimeCSSConfig()
	css := runtimeCSS(settings, accent)
	etag := `"` + runtimeCSSStamp(settings, accent) + `"`
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if r.Method == http.MethodHead {
		w.Header().Set("Content-Length", fmt.Sprint(len(css)))
		return
	}
	_, _ = w.Write([]byte(css))
}
