package server

import (
	"encoding/base64"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

func brandingDataURITooLarge(value string) bool {
	if !strings.HasPrefix(value, "data:") || len(value) > 2<<20 {
		return strings.HasPrefix(value, "data:") && len(value) > 2<<20
	}
	comma := strings.IndexByte(value, ',')
	if comma < 0 || !strings.HasSuffix(value[5:comma], ";base64") {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(value[comma+1:])
	return err == nil && len(decoded) > 256<<10
}

var defaultFavicon = []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#172033"/><path d="M12 35h8l6-16 11 29 7-19 4 6h7" fill="none" stroke="#79b8ff" stroke-linecap="round" stroke-linejoin="round" stroke-width="5"/></svg>`)

func validBrandingImage(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return true
	}
	if strings.HasPrefix(value, "https://") {
		parsed, err := url.Parse(value)
		return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil
	}
	if strings.HasPrefix(value, "data:") {
		if brandingDataURITooLarge(value) {
			return false
		}
		comma := strings.IndexByte(value, ',')
		if comma < 0 {
			return false
		}
		metadata := value[5:comma]
		mediaType, _, err := mime.ParseMediaType(strings.Split(metadata, ";")[0])
		if err != nil || !allowedBrandingMediaType(mediaType) || !strings.HasSuffix(metadata, ";base64") {
			return false
		}
		decoded, err := base64.StdEncoding.DecodeString(value[comma+1:])
		return err == nil && len(decoded) <= 256<<10
	}
	if filepath.Base(value) != value || strings.ContainsAny(value, `/\`) {
		return false
	}
	extension := strings.ToLower(filepath.Ext(value))
	return allowedBrandingExtension(extension)
}

func allowedBrandingExtension(extension string) bool {
	switch strings.ToLower(extension) {
	case ".svg", ".png", ".ico", ".webp", ".jpg", ".jpeg":
		return true
	default:
		return false
	}
}

func allowedBrandingMediaType(mediaType string) bool {
	switch mediaType {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/vnd.microsoft.icon", "image/svg+xml":
		return true
	default:
		return false
	}
}

func (s *Server) brandingImageURL(r *http.Request, value string) string {
	value = strings.TrimSpace(value)
	if value == "" || !validBrandingImage(value) {
		return ""
	}
	if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "data:") {
		return value
	}
	if s.DataDir == "" {
		return ""
	}
	path := filepath.Join(s.DataDir, "assets", value)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<10 {
		return ""
	}
	return prefixPagePath(requestPathPrefix(r), "/branding-assets/"+url.PathEscape(value))
}

func (s *Server) handleBrandingAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "" {
		name = strings.TrimPrefix(r.URL.Path, "/branding-assets/")
	}
	if filepath.Base(name) != name || strings.ContainsAny(name, `/\`) || !allowedBrandingExtension(filepath.Ext(name)) || s.DataDir == "" {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.DataDir, "assets", name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 256<<10 {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	mediaType := map[string]string{".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".webp": "image/webp", ".jpg": "image/jpeg", ".jpeg": "image/jpeg"}[strings.ToLower(filepath.Ext(name))]
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	http.ServeContent(w, r, name, info.ModTime(), file)
}

func (s *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	value := s.Config.Server.Branding.Favicon
	s.configMu.RUnlock()
	if strings.HasPrefix(value, "https://") && validBrandingImage(value) {
		http.Redirect(w, r, value, http.StatusFound)
		return
	}
	if strings.HasPrefix(value, "data:") && validBrandingImage(value) {
		media, body := strings.SplitN(value[5:], ",", 2)[0], strings.SplitN(value[5:], ",", 2)[1]
		mediaType := strings.TrimSuffix(media, ";base64")
		decoded, err := base64.StdEncoding.DecodeString(body)
		if err == nil {
			w.Header().Set("Content-Type", mediaType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(decoded)
			return
		}
	}
	if value != "" && !strings.HasPrefix(value, "https://") && !strings.HasPrefix(value, "data:") {
		fake := *r
		fake.URL = &url.URL{Path: "/branding-assets/" + url.PathEscape(value)}
		fake.SetPathValue("name", value)
		s.handleBrandingAsset(w, &fake)
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = fmt.Fprint(w, string(defaultFavicon))
}
