package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/config"
)

var errUnknownBrandingField = errors.New("unknown branding field")

var brandingAdminTemplate = template.Must(template.New("branding-admin").Parse(`<form class="stack" method="post" enctype="multipart/form-data" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{index .Labels "branding"}}</legend><label>{{index .Labels "title"}} <input class="input" name="title" value="{{.Brand.Title}}" required></label><label>{{index .Labels "tagline"}} <input class="input" name="tagline" value="{{.Brand.Tagline}}"></label><label>{{index .Labels "description"}} <textarea class="input" name="description">{{.Brand.Description}}</textarea></label><label>{{index .Labels "logo"}} <input class="input" name="logo" value="{{.Brand.Logo}}"></label><label>{{index .Labels "upload_logo"}} <input class="input" type="file" name="logo_file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></label><label>{{index .Labels "favicon"}} <input class="input" name="favicon" value="{{.Brand.Favicon}}"></label><label>{{index .Labels "upload_favicon"}} <input class="input" type="file" name="favicon_file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></label><label>{{index .Labels "theme"}} <select class="input" name="theme"><option value="dark" {{if eq .Brand.Theme "dark"}}selected{{end}}>{{index .Labels "dark"}}</option><option value="light" {{if eq .Brand.Theme "light"}}selected{{end}}>{{index .Labels "light"}}</option><option value="auto" {{if eq .Brand.Theme "auto"}}selected{{end}}>{{index .Labels "auto"}}</option></select></label><label>{{index .Labels "accent_color"}} <input class="input" type="color" name="accent_color" value="{{.AccentColor}}"></label><label class="check"><input type="checkbox" name="builtin_palette" value="true" {{if .BuiltinPalette}}checked{{end}}> {{index .Labels "builtin_palette"}}</label></fieldset><fieldset><legend>{{index .Labels "seo"}}</legend><label>{{index .Labels "keywords"}} <input class="input" name="keywords" value="{{.Keywords}}"></label><label>{{index .Labels "author"}} <input class="input" name="author" value="{{.SEO.Author}}"></label><label>{{index .Labels "og_image"}} <input class="input" name="og_image" value="{{.SEO.OGImage}}"></label><label>{{index .Labels "upload_og_image"}} <input class="input" type="file" name="og_image_file" accept="image/png,image/jpeg,image/webp,image/x-icon,image/svg+xml"></label><label>{{index .Labels "twitter_handle"}} <input class="input" name="twitter_handle" value="{{.SEO.TwitterHandle}}"></label><label>{{index .Labels "title_separator"}} <input class="input" name="title_separator" value="{{.SEO.TitleSeparator}}" maxlength="8"></label><label>{{index .Labels "canonical"}} <input class="input" type="url" name="canonical" value="{{.SEO.Canonical}}"></label><label>{{index .Labels "meta_tags"}} <textarea class="input" name="meta_tags">{{.MetaTags}}</textarea></label><label class="check"><input type="checkbox" name="noindex" value="true" {{if .SEO.NoIndex}}checked{{end}}> {{index .Labels "noindex"}}</label><label class="check"><input type="checkbox" name="og_enabled" value="true" {{if .SEO.OpenGraph.Enabled}}checked{{end}}> {{index .Labels "og_enabled"}}</label><label>{{index .Labels "og_type"}} <input class="input" name="og_type" value="{{.SEO.OpenGraph.Type}}"></label><label>{{index .Labels "og_site_name"}} <input class="input" name="og_site_name" value="{{.SEO.OpenGraph.SiteName}}"></label><label class="check"><input type="checkbox" name="twitter_enabled" value="true" {{if .SEO.Twitter.Enabled}}checked{{end}}> {{index .Labels "twitter_enabled"}}</label><label>{{index .Labels "twitter_card"}} <select class="input" name="twitter_card"><option value="summary" {{if eq .SEO.Twitter.Card "summary"}}selected{{end}}>{{index .Labels "summary"}}</option><option value="summary_large_image" {{if eq .SEO.Twitter.Card "summary_large_image"}}selected{{end}}>{{index .Labels "summary_large_image"}}</option></select></label><label>{{index .Labels "twitter_creator"}} <input class="input" name="twitter_creator" value="{{.SEO.Twitter.Creator}}"></label></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{index .Labels "loading"}}">{{index .Labels "save"}}</button></form>`))

var brandingAdminLabelKeys = []string{"branding", "title", "tagline", "description", "logo", "upload_logo", "favicon", "upload_favicon", "theme", "dark", "light", "auto", "accent_color", "builtin_palette", "seo", "keywords", "author", "og_image", "upload_og_image", "twitter_handle", "title_separator", "canonical", "meta_tags", "noindex", "og_enabled", "og_type", "og_site_name", "twitter_enabled", "twitter_card", "summary", "summary_large_image", "twitter_creator", "save", "loading"}

func brandingAdminLabels(r *http.Request) map[string]string {
	catalog := serverAdminCatalog(r)
	labels := make(map[string]string, len(brandingAdminLabelKeys))
	for _, key := range brandingAdminLabelKeys {
		labels[key] = catalog.T("branding_admin."+key, nil)
	}
	labels["loading"] = catalog.T("common.loading", nil)
	return labels
}

func (s *Server) handleBrandingAdminPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
		if !sameOriginPageRequest(r) || r.ParseMultipartForm(1<<20) != nil || !validPreferenceCSRF(r) {
			writeLocalizedPageHTTPError(w, r, http.StatusForbidden)
			return
		}
		var tags map[string]string
		if err := json.Unmarshal([]byte(r.FormValue("meta_tags")), &tags); err != nil && strings.TrimSpace(r.FormValue("meta_tags")) != "" {
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		keywords := strings.Split(r.FormValue("keywords"), ",")
		for i := range keywords {
			keywords[i] = strings.TrimSpace(keywords[i])
		}
		seo := config.SEO{Keywords: keywords, Author: r.FormValue("author"), OGImage: r.FormValue("og_image"), TwitterHandle: r.FormValue("twitter_handle"), TitleSeparator: r.FormValue("title_separator"), MetaTags: tags, Canonical: r.FormValue("canonical"), NoIndex: r.FormValue("noindex") == "true", OpenGraph: config.OpenGraphSEO{Enabled: r.FormValue("og_enabled") == "true", Type: r.FormValue("og_type"), SiteName: r.FormValue("og_site_name")}, Twitter: config.TwitterSEO{Enabled: r.FormValue("twitter_enabled") == "true", Card: r.FormValue("twitter_card"), Creator: r.FormValue("twitter_creator")}}
		accent := r.FormValue("accent_color")
		if r.FormValue("builtin_palette") == "true" {
			accent = ""
		}
		brand := config.Branding{Title: r.FormValue("title"), Tagline: r.FormValue("tagline"), Description: r.FormValue("description"), Logo: r.FormValue("logo"), Favicon: r.FormValue("favicon"), Theme: r.FormValue("theme"), AccentColor: accent}
		var created []string
		for _, upload := range []struct {
			Field  string
			Target *string
		}{{"logo_file", &brand.Logo}, {"favicon_file", &brand.Favicon}, {"og_image_file", &seo.OGImage}} {
			if name, err := s.saveBrandingUpload(r, upload.Field); err != nil {
				s.removeBrandingUploads(created)
				writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
				return
			} else if name != "" {
				*upload.Target = name
				created = append(created, name)
			}
		}
		if err := s.saveBranding(brand, seo); err != nil {
			s.removeBrandingUploads(created)
			writeLocalizedPageHTTPError(w, r, http.StatusBadRequest)
			return
		}
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/branding?saved=1"), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		writeLocalizedPageHTTPError(w, r, http.StatusMethodNotAllowed)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	s.configMu.RLock()
	brand, seo := s.Config.Server.Branding, s.Config.Server.SEO
	s.configMu.RUnlock()
	tags, _ := json.MarshalIndent(seo.MetaTags, "", "  ")
	accentColor := brand.AccentColor
	if accentColor == "" {
		accentColor = "#000000"
	}
	data := map[string]any{"Path": prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/branding"), "CSRF": csrf, "Brand": brand, "SEO": seo, "Keywords": strings.Join(seo.Keywords, ", "), "MetaTags": string(tags), "Labels": brandingAdminLabels(r), "AccentColor": accentColor, "BuiltinPalette": brand.AccentColor == ""}
	labels := brandingAdminLabels(r)
	s.AdminHandler.RenderContentPage(w, r, labels["branding"], labels["seo"], executeTemplate(brandingAdminTemplate, data))
}

func (s *Server) saveBrandingUpload(r *http.Request, field string) (string, error) {
	file, header, err := r.FormFile(field)
	if err == http.ErrMissingFile {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	if header.Size < 1 || header.Size > 256<<10 {
		return "", http.ErrContentLength
	}
	extension := strings.ToLower(filepath.Ext(header.Filename))
	allowed := map[string]bool{".svg": true, ".png": true, ".ico": true, ".webp": true, ".jpg": true, ".jpeg": true}
	if !allowed[extension] {
		return "", http.ErrNotSupported
	}
	data, err := io.ReadAll(io.LimitReader(file, (256<<10)+1))
	if err != nil || len(data) == 0 || len(data) > 256<<10 {
		return "", http.ErrContentLength
	}
	return s.saveBrandingAsset(field, extension, data)
}

func (s *Server) saveBrandingAsset(field, extension string, data []byte) (string, error) {
	if s.DataDir == "" {
		return "", http.ErrNotSupported
	}
	directory := filepath.Join(s.DataDir, "assets")
	if err := os.MkdirAll(directory, 0700); err != nil {
		return "", err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return "", err
	}
	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return "", err
	}
	name := field + "-" + hex.EncodeToString(random) + extension
	revision, shared, err := s.saveSharedAsset(name, data)
	if err != nil {
		return "", err
	}
	temporary, err := os.CreateTemp(directory, ".branding-*")
	if err != nil {
		if shared {
			s.warnSharedAssetRemoval(name, revision)
		}
		return "", err
	}
	temporaryName := temporary.Name()
	if err = temporary.Chmod(0600); err == nil {
		_, err = temporary.Write(data)
	}
	if err == nil {
		err = temporary.Sync()
	}
	closeErr := temporary.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporaryName, filepath.Join(directory, name))
	}
	if err != nil {
		_ = os.Remove(temporaryName)
		if shared {
			s.warnSharedAssetRemoval(name, revision)
		}
		return "", err
	}
	return name, nil
}

func applyBrandingPatch(raw json.RawMessage, brand *config.Branding) error {
	fields, err := decodeBrandingPatchFields(raw, map[string]struct{}{"title": {}, "tagline": {}, "description": {}, "favicon": {}, "logo": {}})
	if err != nil {
		return err
	}
	if brand == nil || len(fields) == 0 {
		return http.ErrBodyNotAllowed
	}
	for key, value := range fields {
		var text string
		if len(value) == 0 || string(value) == "null" || json.Unmarshal(value, &text) != nil {
			return http.ErrBodyNotAllowed
		}
		switch key {
		case "title":
			brand.Title = text
		case "tagline":
			brand.Tagline = text
		case "description":
			brand.Description = text
		case "favicon":
			brand.Favicon = text
		case "logo":
			brand.Logo = text
		}
	}
	return nil
}

func applySEOPatch(raw json.RawMessage, seo *config.SEO) error {
	allowed := map[string]struct{}{"keywords": {}, "author": {}, "og_image": {}, "twitter_handle": {}, "title_separator": {}, "meta_tags": {}, "canonical": {}, "noindex": {}, "opengraph": {}, "twitter": {}}
	fields, err := decodeBrandingPatchFields(raw, allowed)
	if err != nil {
		return err
	}
	if seo == nil || len(fields) == 0 {
		return http.ErrBodyNotAllowed
	}
	for key, value := range fields {
		if string(value) == "null" {
			return http.ErrBodyNotAllowed
		}
		var target any
		switch key {
		case "keywords":
			target = &seo.Keywords
		case "author":
			target = &seo.Author
		case "og_image":
			target = &seo.OGImage
		case "twitter_handle":
			target = &seo.TwitterHandle
		case "title_separator":
			target = &seo.TitleSeparator
		case "meta_tags":
			target = &seo.MetaTags
		case "canonical":
			target = &seo.Canonical
		case "noindex":
			target = &seo.NoIndex
		case "opengraph":
			var nested map[string]json.RawMessage
			nested, err = decodeBrandingPatchFields(value, map[string]struct{}{"enabled": {}, "type": {}, "site_name": {}})
			if err != nil || len(nested) == 0 {
				return http.ErrBodyNotAllowed
			}
			encoded, marshalErr := json.Marshal(nested)
			if marshalErr != nil {
				return marshalErr
			}
			current, _ := json.Marshal(seo.OpenGraph)
			merged := mergeJSONObjects(current, encoded)
			err = json.Unmarshal(merged, &seo.OpenGraph)
			if err != nil {
				return err
			}
			continue
		case "twitter":
			var nested map[string]json.RawMessage
			nested, err = decodeBrandingPatchFields(value, map[string]struct{}{"enabled": {}, "card": {}, "creator": {}})
			if err != nil || len(nested) == 0 {
				return http.ErrBodyNotAllowed
			}
			encoded, marshalErr := json.Marshal(nested)
			if marshalErr != nil {
				return marshalErr
			}
			current, _ := json.Marshal(seo.Twitter)
			merged := mergeJSONObjects(current, encoded)
			err = json.Unmarshal(merged, &seo.Twitter)
			if err != nil {
				return err
			}
			continue
		}
		if err := json.Unmarshal(value, target); err != nil {
			return err
		}
	}
	return nil
}

func decodeBrandingPatchFields(raw json.RawMessage, allowed map[string]struct{}) (map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	if len(raw) == 0 || string(raw) == "null" || json.Unmarshal(raw, &fields) != nil {
		return nil, http.ErrBodyNotAllowed
	}
	for key := range fields {
		if _, ok := allowed[key]; !ok {
			return nil, errUnknownBrandingField
		}
		if string(fields[key]) == "null" {
			return nil, http.ErrBodyNotAllowed
		}
	}
	return fields, nil
}

func mergeJSONObjects(current, patch []byte) []byte {
	merged := map[string]json.RawMessage{}
	_ = json.Unmarshal(current, &merged)
	var updates map[string]json.RawMessage
	_ = json.Unmarshal(patch, &updates)
	for key, value := range updates {
		merged[key] = value
	}
	data, _ := json.Marshal(merged)
	return data
}

func (s *Server) removeBrandingUploads(names []string) {
	for _, name := range names {
		if filepath.Base(name) == name && s.DataDir != "" {
			_ = os.Remove(filepath.Join(s.DataDir, "assets", name))
			if revision, shared := s.sharedAssetRevision(name); shared {
				s.warnSharedAssetRemoval(name, revision)
			}
		}
	}
}

func (s *Server) warnSharedAssetRemoval(name string, revision int64) {
	if err := s.removeSharedAsset(name, revision); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("failed to remove shared branding asset %q: %v", name, err)
	}
}

func (s *Server) handleBrandingAdminAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		defer s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "branding": s.Config.Server.Branding, "seo": s.Config.Server.SEO})
	case http.MethodPatch:
		var fields map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
		if decoder.Decode(&fields) != nil || decoder.Decode(&struct{}{}) != io.EOF || len(fields) == 0 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		for key := range fields {
			if key != "branding" && key != "seo" {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		s.configMu.RLock()
		brand, seo := s.Config.Server.Branding, s.Config.Server.SEO
		s.configMu.RUnlock()
		created := []string{}
		if raw, ok := fields["branding"]; ok {
			if err := applyBrandingPatch(raw, &brand); err != nil {
				status := http.StatusUnprocessableEntity
				if errors.Is(err, errUnknownBrandingField) {
					status = http.StatusBadRequest
				}
				writeUserJSON(w, status, map[string]any{"ok": false, "error": "invalid branding patch"})
				return
			}
		}
		if raw, ok := fields["seo"]; ok {
			if err := applySEOPatch(raw, &seo); err != nil {
				s.removeBrandingUploads(created)
				status := http.StatusUnprocessableEntity
				if errors.Is(err, errUnknownBrandingField) {
					status = http.StatusBadRequest
				}
				writeUserJSON(w, status, map[string]any{"ok": false, "error": "invalid branding patch"})
				return
			}
		}
		for _, value := range []string{brand.Logo, brand.Favicon, seo.OGImage} {
			if brandingDataURITooLarge(value) {
				writeUserJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusRequestEntityTooLarge)})
				return
			}
		}
		if err := s.saveBranding(brand, seo); err != nil {
			s.removeBrandingUploads(created)
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "branding": brand, "seo": seo})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) saveBranding(brand config.Branding, seo config.SEO) error {
	if strings.TrimSpace(brand.Title) == "" {
		return http.ErrBodyNotAllowed
	}
	if brand.Theme != "dark" && brand.Theme != "light" && brand.Theme != "auto" {
		return http.ErrBodyNotAllowed
	}
	if brand.AccentColor != "" && !validHexColor(brand.AccentColor) {
		return http.ErrBodyNotAllowed
	}
	if !s.validBrandingAsset(brand.Logo) || !s.validBrandingAsset(brand.Favicon) || !s.validBrandingAsset(seo.OGImage) || len([]rune(seo.TitleSeparator)) > 8 || len(seo.MetaTags) > 20 {
		return http.ErrBodyNotAllowed
	}
	seo.MetaTags = validatedSEOMetaTags(seo.MetaTags)
	if seo.Twitter.Card != "" && seo.Twitter.Card != "summary" && seo.Twitter.Card != "summary_large_image" {
		return http.ErrBodyNotAllowed
	}
	if seo.Canonical != "" {
		u, err := url.Parse(seo.Canonical)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return http.ErrBodyNotAllowed
		}
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := *s.Config
	brand.Content = s.Config.Server.Branding.Content
	s.Config.Server.Branding, s.Config.Server.SEO = brand, seo
	s.Config.Web.UI.Theme = brand.Theme
	s.Config.Web.UI.Accent = brand.AccentColor
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		return err
	}
	return nil
}

func (s *Server) validBrandingAsset(value string) bool {
	if !validBrandingImage(value) {
		return false
	}
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "data:") {
		return true
	}
	if s.DataDir == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(s.DataDir, "assets", value))
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= 256<<10
}

func validHexColor(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	for _, c := range s[1:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
