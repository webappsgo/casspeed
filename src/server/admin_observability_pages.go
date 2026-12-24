package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/metrics"
	"github.com/casapps/casspeed/src/securitydata"
	"github.com/go-chi/chi/v5"
)

type geoIPAdminPageData struct {
	Path, CSRF, Title, Description, DenyCountries, AllowCountries string
	UnknownBehavior, TorBehavior, Restrictions, Presets, Status   string
	SelectedPreset                                                string
	UpdateSchedule, UpdatePath                                    string
	Databases                                                     []geoIPAdminDatabase
	PresetNames                                                   []string
	Text                                                          func(string) string
}

type geoIPAdminDatabase struct {
	ID, File, DatabaseType, BuildEpoch, Size, LastUpdated, Health string
}

var geoIPAdminPageTemplate = template.Must(template.New("admin-geoip").Parse(`{{if .Status}}<p class="alert alert-info" role="status">{{.Status}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><section class="section-card" aria-labelledby="geoip-policy"><h2 id="geoip-policy">{{call .Text "policy"}}</h2><p>{{call .Text "always_active"}}</p><label for="geoip-deny">{{call .Text "deny_countries"}}</label><textarea class="input" id="geoip-deny" name="deny_countries" rows="3">{{.DenyCountries}}</textarea><label for="geoip-allow">{{call .Text "allow_countries"}}</label><textarea class="input" id="geoip-allow" name="allow_countries" rows="3">{{.AllowCountries}}</textarea><label for="geoip-unknown">{{call .Text "unknown_behavior"}}</label><select class="input" id="geoip-unknown" name="unknown_behavior"><option value="allow" {{if eq .UnknownBehavior "allow"}}selected{{end}}>{{call .Text "allow"}}</option><option value="block" {{if eq .UnknownBehavior "block"}}selected{{end}}>{{call .Text "block"}}</option></select><label for="geoip-tor">{{call .Text "tor_behavior"}}</label><select class="input" id="geoip-tor" name="tor_behavior"><option value="allow" {{if eq .TorBehavior "allow"}}selected{{end}}>{{call .Text "allow"}}</option><option value="block" {{if eq .TorBehavior "block"}}selected{{end}}>{{call .Text "block"}}</option></select></section><section class="section-card" aria-labelledby="geoip-content"><h2 id="geoip-content">{{call .Text "content_restrictions"}}</h2><p>{{call .Text "content_help"}}</p><label for="geoip-restrictions">{{call .Text "content_restrictions"}}</label><textarea class="input" id="geoip-restrictions" name="content_restrictions" rows="8">{{.Restrictions}}</textarea></section><section class="section-card" aria-labelledby="geoip-presets"><h2 id="geoip-presets">{{call .Text "presets"}}</h2><p>{{call .Text "preset_help"}}</p><label for="geoip-preset-select">{{call .Text "choose_preset"}}</label><select class="input" id="geoip-preset-select" name="selected_preset"><option value="">{{call .Text "select_preset"}}</option>{{range .PresetNames}}<option value="{{.}}" {{if eq $.SelectedPreset .}}selected{{end}}>{{.}}</option>{{end}}</select><button class="btn btn-secondary" name="action" value="load_deny" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "load_deny"}}</button><button class="btn btn-secondary" name="action" value="load_allow" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "load_allow"}}</button><label for="geoip-preset-name">{{call .Text "save_preset_label"}}</label><input class="input" id="geoip-preset-name" name="preset_name"><label for="geoip-preset-mode">{{call .Text "selection_to_save"}}</label><select class="input" id="geoip-preset-mode" name="preset_source"><option value="deny">{{call .Text "preset_deny_option"}}</option><option value="allow">{{call .Text "preset_allow_option"}}</option></select><button class="btn btn-secondary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "save_preset"}}</button><label for="geoip-presets-list">{{call .Text "presets_json"}}</label><textarea class="input" id="geoip-presets-list" name="presets" rows="6">{{.Presets}}</textarea></section><button class="btn btn-primary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "save_settings"}}</button></form><section class="section-card" aria-labelledby="geoip-schedule"><h2 id="geoip-schedule">{{call .Text "update_schedule"}}</h2><p>{{.UpdateSchedule}}</p><form method="post" action="{{.UpdatePath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "update_now"}}</button></form></section><section class="section-card" aria-labelledby="geoip-databases"><h2 id="geoip-databases">{{call .Text "database_status"}}</h2><p>{{call .Text "database_help"}}</p><div class="table-wrapper" role="region" aria-label="{{call .Text "databases"}}" tabindex="0"><table class="data-table"><caption>{{call .Text "databases"}}</caption><thead><tr><th scope="col">{{call .Text "database"}}</th><th scope="col">{{call .Text "file"}}</th><th scope="col">{{call .Text "database_type"}}</th><th scope="col">{{call .Text "build_epoch"}}</th><th scope="col">{{call .Text "size_bytes"}}</th><th scope="col">{{call .Text "last_updated"}}</th><th scope="col">{{call .Text "health"}}</th></tr></thead><tbody>{{range .Databases}}<tr><th scope="row">{{.ID}}</th><td>{{.File}}</td><td>{{.DatabaseType}}</td><td>{{.BuildEpoch}}</td><td>{{.Size}}</td><td>{{.LastUpdated}}</td><td>{{.Health}}</td></tr>{{end}}</tbody></table></div></section>`))

func (s *Server) handleAdminGeoIPUpdatePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, http.MethodPost)
		return
	}
	if !validAdminPagePost(w, r) {
		return
	}
	if s.Scheduler == nil {
		http.Error(w, serverAdminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
		return
	}
	if err := s.Scheduler.RunTaskNow("geoip_update"); err != nil {
		http.Error(w, serverAdminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
		return
	}
	target := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/network/geoip")
	http.Redirect(w, r, target+"?updated=1", http.StatusSeeOther)
}

func (s *Server) handleAdminGeoIPPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		selectedPreset := strings.TrimSpace(r.FormValue("selected_preset"))
		switch r.FormValue("action") {
		case "load_deny", "load_allow":
			s.configMu.RLock()
			_, exists := s.Config.Server.GeoIP.Presets[selectedPreset]
			adminPath := configuredAdminPath(s.Config)
			s.configMu.RUnlock()
			if !exists {
				http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
				return
			}
			selection := "deny"
			if r.FormValue("action") == "load_allow" {
				selection = "allow"
			}
			target := prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/network/geoip")
			http.Redirect(w, r, target+"?preset_source="+selection+"&preset_name="+url.QueryEscape(selectedPreset), http.StatusSeeOther)
			return
		}
		candidate := config.GeoIPConfig{
			DenyCountries:       splitCountryCodes(r.FormValue("deny_countries")),
			AllowCountries:      splitCountryCodes(r.FormValue("allow_countries")),
			UnknownBehavior:     strings.TrimSpace(r.FormValue("unknown_behavior")),
			TorBehavior:         strings.TrimSpace(r.FormValue("tor_behavior")),
			ContentRestrictions: make(map[string][]string),
			Presets:             make(map[string][]string),
		}
		if err := json.Unmarshal([]byte(r.FormValue("content_restrictions")), &candidate.ContentRestrictions); err != nil {
			http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
			return
		}
		var err error
		candidate.Presets, err = parseGeoIPPresets(r.FormValue("presets"))
		if err != nil {
			http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
			return
		}
		if presetName := strings.TrimSpace(r.FormValue("preset_name")); presetName != "" {
			values := splitCountryCodes(r.FormValue("deny_countries"))
			switch strings.TrimSpace(r.FormValue("preset_source")) {
			case "deny":
			case "allow":
				values = splitCountryCodes(r.FormValue("allow_countries"))
			default:
				http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
				return
			}
			candidate.Presets[presetName] = values
		}
		s.configMu.Lock()
		previous := s.Config.Server.GeoIP
		s.Config.Server.GeoIP = candidate
		if err := s.Config.Validate(); err != nil {
			s.Config.Server.GeoIP = previous
			s.configMu.Unlock()
			http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.GeoIP = previous
			s.configMu.Unlock()
			http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}
		adminPath := configuredAdminPath(s.Config)
		s.configMu.Unlock()
		target := prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/network/geoip")
		http.Redirect(w, r, target+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r, http.MethodGet+", "+http.MethodPost)
		return
	}
	s.configMu.RLock()
	geo := s.Config.Server.GeoIP
	adminPath := configuredAdminPath(s.Config)
	s.configMu.RUnlock()
	data := geoIPAdminPageData{
		Path:            prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/network/geoip"),
		CSRF:            s.issuePreferenceCSRF(w, r),
		Title:           serverAdminText(r, "admin.legacy.page.network-geoip"),
		Description:     serverAdminText(r, "admin.legacy.description.network-geoip"),
		DenyCountries:   strings.Join(geo.DenyCountries, ", "),
		AllowCountries:  strings.Join(geo.AllowCountries, ", "),
		UnknownBehavior: geo.UnknownBehavior,
		TorBehavior:     geo.TorBehavior,
		Status:          "",
		UpdateSchedule:  serverAdminText(r, "admin.geoip.not_available"),
		UpdatePath:      prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/network/geoip/update"),
		Text: func(key string) string {
			if key == "loading" {
				return serverAdminText(r, "common.loading")
			}
			return serverAdminText(r, "admin.geoip."+key)
		},
	}
	if s.Scheduler != nil {
		if task, err := s.Scheduler.GetTask("geoip_update"); err == nil {
			data.UpdateSchedule = task.Schedule
			if !task.Enabled {
				data.UpdateSchedule += " (" + serverAdminText(r, "admin.geoip.disabled") + ")"
			}
		}
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Status = serverAdminText(r, "common.updated")
	}
	if r.URL.Query().Get("updated") == "1" {
		data.Status = serverAdminText(r, "admin.geoip.update_queued")
	}
	restrictions, err := json.MarshalIndent(geo.ContentRestrictions, "", "  ")
	if err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	data.Restrictions, data.Presets = string(restrictions), formatGeoIPPresets(geo.Presets)
	for name := range geo.Presets {
		data.PresetNames = append(data.PresetNames, name)
	}
	sort.Strings(data.PresetNames)
	if presetName := r.URL.Query().Get("preset_name"); presetName != "" {
		if values, exists := geo.Presets[presetName]; exists {
			data.SelectedPreset = presetName
			switch r.URL.Query().Get("preset_source") {
			case "deny":
				data.DenyCountries = strings.Join(values, ", ")
			case "allow":
				data.AllowCountries = strings.Join(values, ", ")
			}
		}
	}
	directory := filepath.Join(s.DataDir, "security", "geoip")
	notAvailable := serverAdminText(r, "admin.geoip.not_available")
	for _, id := range securitydata.GeoIPDatabaseIDs() {
		metadata, _ := securitydata.GeoIPDatabaseMetadata(directory, id)
		buildEpoch, size := notAvailable, notAvailable
		if metadata.BuildEpoch > 0 {
			buildEpoch = formatRequestTime(r, time.Unix(metadata.BuildEpoch, 0))
		}
		if metadata.Size > 0 {
			size = strconv.FormatInt(metadata.Size, 10)
		}
		data.Databases = append(data.Databases, geoIPAdminDatabase{
			ID: id, File: metadata.File, DatabaseType: metadata.DatabaseType,
			BuildEpoch: buildEpoch, Size: size,
			LastUpdated: geoIPAdminLastUpdated(r, directory, id, notAvailable),
			Health:      securitydata.GeoIPDatabaseHealth(directory, id, time.Now().UTC()),
		})
	}
	var content bytes.Buffer
	if err := geoIPAdminPageTemplate.Execute(&content, data); err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content.String())
}

func geoIPAdminLastUpdated(r *http.Request, directory, id, notAvailable string) string {
	marker, err := os.ReadFile(filepath.Join(directory, id+".last_updated"))
	if err != nil {
		return notAvailable
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil {
		return notAvailable
	}
	return formatRequestTime(r, updatedAt)
}

func splitCountryCodes(value string) []string {
	fields := strings.FieldsFunc(value, func(character rune) bool {
		return character == ',' || character == '\n' || character == '\r' || character == '\t' || character == ' '
	})
	return fields
}

func formatGeoIPPresets(presets map[string][]string) string {
	names := make([]string, 0, len(presets))
	for name := range presets {
		names = append(names, name)
	}
	sort.Strings(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		lines = append(lines, name+": "+strings.Join(presets[name], ","))
	}
	return strings.Join(lines, "\n")
}

func parseGeoIPPresets(value string) (map[string][]string, error) {
	presets := make(map[string][]string)
	for lineNumber, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, countries, found := strings.Cut(line, ":")
		name, countries = strings.TrimSpace(name), strings.TrimSpace(countries)
		if !found || name == "" || countries == "" {
			return nil, fmt.Errorf("invalid GeoIP preset on line %d", lineNumber+1)
		}
		if _, exists := presets[name]; exists {
			return nil, fmt.Errorf("duplicate GeoIP preset on line %d", lineNumber+1)
		}
		presets[name] = splitCountryCodes(countries)
	}
	return presets, nil
}

func geoIPContentIsRestricted(restrictions map[string][]string, country, contentID string) bool {
	country = strings.ToUpper(strings.TrimSpace(country))
	contentID = strings.TrimSpace(contentID)
	for _, restrictedID := range restrictions[country] {
		if strings.EqualFold(strings.TrimSpace(restrictedID), contentID) {
			return true
		}
	}
	return false
}

func (s *Server) geoIPShareContentRestriction(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Store == nil {
			next.ServeHTTP(w, r)
			return
		}
		test, err := s.Store.GetSpeedTestByShareCode(r.Context(), chi.URLParam(r, "code"))
		if err != nil {
			http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}
		if test == nil || s.geoIPShareIsRestricted(r, test.ID) {
			http.Error(w, serverAdminText(r, "errors.http_403_message"), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) geoIPShareIsRestricted(r *http.Request, testID string) bool {
	country := "UNKNOWN"
	torHostname := s.currentTorState().Hostname
	isTor := overlayRequestKind(r) == "tor" || torHostname != "" && sameOverlayHost(r.Host, torHostname)
	if isTor {
		country = "TOR"
	} else {
		address := net.ParseIP(resolveClientIP(r, trustedProxyConfig(r)))
		if isGeoIPInternalIP(address) {
			return false
		}
		if s.geoIPCountryLookup != nil {
			code, available, found := s.geoIPCountryLookup(address)
			if !available {
				return false
			}
			if found {
				country = code
			}
		} else if s.GeoIP != nil {
			code, available, found := s.GeoIP.Country(address)
			if !available {
				return false
			}
			if found {
				country = code
			}
		} else {
			return false
		}
	}
	s.configMu.RLock()
	restricted := geoIPContentIsRestricted(s.Config.Server.GeoIP.ContentRestrictions, country, "speedtest:"+testID)
	s.configMu.RUnlock()
	return restricted
}

func withGeoIPShareContentRestriction(s *Server, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.geoIPShareContentRestriction(next).ServeHTTP(w, r)
	}
}

type metricsAdminPageData struct {
	Path, CSRF, Title, Description, Status                                    string
	Enabled, RootEnabled, IncludeSystem, IncludeRuntime, AllowUnauthenticated bool
	PrometheusURL, GrafanaURL, LokiURL                                        string
	Text                                                                      func(string) string
}

var metricsAdminPageTemplate = template.Must(template.New("admin-metrics").Parse(`{{if .Status}}<p class="alert alert-info" role="status">{{.Status}}</p>{{end}}<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><section class="section-card" aria-labelledby="metrics-settings"><h2 id="metrics-settings">{{call .Text "settings"}}</h2><label><input type="checkbox" name="enabled" value="true" {{if .Enabled}}checked{{end}}> {{call .Text "enabled"}}</label><label><input type="checkbox" name="root_enabled" value="true" {{if .RootEnabled}}checked{{end}}> {{call .Text "root_enabled"}}</label><label><input type="checkbox" name="include_system" value="true" {{if .IncludeSystem}}checked{{end}}> {{call .Text "include_system"}}</label><label><input type="checkbox" name="include_runtime" value="true" {{if .IncludeRuntime}}checked{{end}}> {{call .Text "include_runtime"}}</label><label><input type="checkbox" name="allow_unauthenticated" value="true" {{if .AllowUnauthenticated}}checked{{end}}> {{call .Text "allow_unauthenticated"}} ({{call .Text "internal_only"}})</label></section><section class="section-card" aria-labelledby="metrics-services"><h2 id="metrics-services">{{call .Text "endpoints"}}</h2><p>{{call .Text "token_help"}}</p><dl><dt>{{call .Text "prometheus_url"}}</dt><dd><code class="long-string">{{.PrometheusURL}}</code></dd><dt><label for="metrics-token-prometheus">{{call .Text "prometheus_token"}}</label></dt><dd><input class="input" id="metrics-token-prometheus" type="text" name="token_prometheus" value="xxxxx" maxlength="36" autocomplete="off" spellcheck="false"></dd><dt>{{call .Text "grafana_url"}}</dt><dd><code class="long-string">{{.GrafanaURL}}</code></dd><dt><label for="metrics-token-grafana">{{call .Text "grafana_token"}}</label></dt><dd><input class="input" id="metrics-token-grafana" type="text" name="token_grafana" value="xxxxx" maxlength="36" autocomplete="off" spellcheck="false"></dd><dt>{{call .Text "loki_url"}}</dt><dd><code class="long-string">{{.LokiURL}}</code></dd><dt><label for="metrics-token-loki">{{call .Text "loki_token"}}</label></dt><dd><input class="input" id="metrics-token-loki" type="text" name="token_loki" value="xxxxx" maxlength="36" autocomplete="off" spellcheck="false"></dd></dl><button class="btn btn-primary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "save"}}</button></section></form>`))

func (s *Server) handleAdminMetricsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if !validAdminPagePost(w, r) {
			return
		}
		tokenReplacements := make(map[string]string)
		for _, service := range []string{"prometheus", "grafana", "loki"} {
			field := "token_" + service
			if token := r.FormValue(field); r.PostForm.Has(field) && token != "xxxxx" {
				tokenReplacements[service] = token
			}
		}
		s.routeMu.Lock()
		s.configMu.Lock()
		previous := s.Config.Server.Metrics
		s.Config.Server.Metrics.Enabled = r.FormValue("enabled") == "true"
		s.Config.Server.Metrics.Root.Enabled = r.FormValue("root_enabled") == "true"
		s.Config.Server.Metrics.IncludeSystem = r.FormValue("include_system") == "true"
		s.Config.Server.Metrics.IncludeRuntime = r.FormValue("include_runtime") == "true"
		s.Config.Server.Metrics.Auth.AllowUnauthenticated = r.FormValue("allow_unauthenticated") == "true"
		if err := s.Config.Validate(); err != nil {
			s.Config.Server.Metrics = previous
			s.configMu.Unlock()
			s.routeMu.Unlock()
			http.Error(w, serverAdminText(r, "errors.http_400_message"), http.StatusBadRequest)
			return
		}
		var updatedRouter chi.Router
		var updatedRegistry *routeRegistry
		if previous.Enabled != s.Config.Server.Metrics.Enabled || previous.Root.Enabled != s.Config.Server.Metrics.Root.Enabled {
			updatedRouter, updatedRegistry = s.buildRouterForConfig(s.Config)
			if updatedRouter == nil || updatedRegistry == nil {
				s.Config.Server.Metrics = previous
				s.configMu.Unlock()
				s.routeMu.Unlock()
				http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
				return
			}
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Metrics = previous
			s.configMu.Unlock()
			s.routeMu.Unlock()
			http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}
		updatedTokens, tokenErr := config.UpdateMetricsTokens(s.SecretsPath, tokenReplacements)
		if tokenErr != nil {
			s.Config.Server.Metrics = previous
			_ = config.Save(s.Config, s.ConfigPath)
			s.configMu.Unlock()
			s.routeMu.Unlock()
			http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
			return
		}
		if updatedRouter != nil {
			s.Router, s.routeRegistry = updatedRouter, updatedRegistry
		}
		newMetrics := s.Config.Server.Metrics
		adminPath := configuredAdminPath(s.Config)
		s.configMu.Unlock()
		s.routeMu.Unlock()
		s.auditNetworkSecurity(r, "metrics.settings_updated", map[string]any{
			"enabled": newMetrics.Enabled, "root_enabled": newMetrics.Root.Enabled,
			"include_system": newMetrics.IncludeSystem, "include_runtime": newMetrics.IncludeRuntime,
			"allow_unauthenticated": newMetrics.Auth.AllowUnauthenticated,
			"updated_by":            s.adminNetworkActor(r),
		})
		s.metricsTokenMu.Lock()
		for service, token := range updatedTokens {
			s.metricsTokenHashes[service] = sha256.Sum256([]byte(token))
		}
		s.metricsTokenMu.Unlock()
		for service := range updatedTokens {
			s.auditNetworkSecurity(r, "metrics.token_rotated", map[string]any{"service": service, "rotated_by": s.adminNetworkActor(r)})
		}
		sizeBuckets := make([]float64, len(newMetrics.SizeBuckets))
		for index, value := range newMetrics.SizeBuckets {
			sizeBuckets[index] = float64(value)
		}
		metrics.ConfigurePrometheus(metrics.PrometheusConfig{IncludeSystem: newMetrics.IncludeSystem, IncludeRuntime: newMetrics.IncludeRuntime, DurationBuckets: newMetrics.DurationBuckets, SizeBuckets: sizeBuckets})
		target := prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/metrics")
		http.Redirect(w, r, target+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r, http.MethodGet+", "+http.MethodPost)
		return
	}
	s.configMu.RLock()
	metricsConfig := s.Config.Server.Metrics
	adminPath := configuredAdminPath(s.Config)
	s.configMu.RUnlock()
	data := metricsAdminPageData{
		Path:                 prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/metrics"),
		CSRF:                 s.issuePreferenceCSRF(w, r),
		Title:                serverAdminText(r, "admin.legacy.page.metrics"),
		Description:          serverAdminText(r, "admin.legacy.description.metrics"),
		Enabled:              metricsConfig.Enabled,
		RootEnabled:          metricsConfig.Root.Enabled,
		IncludeSystem:        metricsConfig.IncludeSystem,
		IncludeRuntime:       metricsConfig.IncludeRuntime,
		AllowUnauthenticated: metricsConfig.Auth.AllowUnauthenticated,
		Text: func(key string) string {
			if key == "loading" {
				return serverAdminText(r, "common.loading")
			}
			return serverAdminText(r, "admin.metrics_page."+key)
		},
		PrometheusURL: prefixPagePath(requestPathPrefix(r), "/server/metrics/prometheus"),
		GrafanaURL:    prefixPagePath(requestPathPrefix(r), "/server/metrics/grafana"),
		LokiURL:       prefixPagePath(requestPathPrefix(r), "/server/metrics/loki"),
	}
	if r.URL.Query().Get("saved") == "1" {
		data.Status = serverAdminText(r, "common.updated")
	}
	var content bytes.Buffer
	if err := metricsAdminPageTemplate.Execute(&content, data); err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Title, data.Description, content.String())
}

func (s *Server) handleAdminMetricsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		metricsConfig := s.Config.Server.Metrics
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"enabled": metricsConfig.Enabled, "root_enabled": metricsConfig.Root.Enabled,
			"include_system": metricsConfig.IncludeSystem, "include_runtime": metricsConfig.IncludeRuntime,
			"allow_unauthenticated": metricsConfig.Auth.AllowUnauthenticated,
			"token_prometheus":      "xxxxx", "token_grafana": "xxxxx", "token_loki": "xxxxx",
		}})
	case http.MethodPatch:
		var patch struct {
			Enabled              *bool   `json:"enabled"`
			RootEnabled          *bool   `json:"root_enabled"`
			IncludeSystem        *bool   `json:"include_system"`
			IncludeRuntime       *bool   `json:"include_runtime"`
			AllowUnauthenticated *bool   `json:"allow_unauthenticated"`
			TokenPrometheus      *string `json:"token_prometheus"`
			TokenGrafana         *string `json:"token_grafana"`
			TokenLoki            *string `json:"token_loki"`
		}
		if decodeAdminPatch(w, r, &patch) != nil || patch.Enabled == nil && patch.RootEnabled == nil && patch.IncludeSystem == nil && patch.IncludeRuntime == nil && patch.AllowUnauthenticated == nil && patch.TokenPrometheus == nil && patch.TokenGrafana == nil && patch.TokenLoki == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		s.routeMu.Lock()
		s.configMu.Lock()
		previous := s.Config.Server.Metrics
		candidate := previous
		if patch.Enabled != nil {
			candidate.Enabled = *patch.Enabled
		}
		if patch.RootEnabled != nil {
			candidate.Root.Enabled = *patch.RootEnabled
		}
		if patch.IncludeSystem != nil {
			candidate.IncludeSystem = *patch.IncludeSystem
		}
		if patch.IncludeRuntime != nil {
			candidate.IncludeRuntime = *patch.IncludeRuntime
		}
		if patch.AllowUnauthenticated != nil {
			candidate.Auth.AllowUnauthenticated = *patch.AllowUnauthenticated
		}
		s.Config.Server.Metrics = candidate
		if err := s.Config.Validate(); err != nil {
			s.Config.Server.Metrics = previous
			s.configMu.Unlock()
			s.routeMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
			return
		}
		var updatedRouter chi.Router
		var updatedRegistry *routeRegistry
		if previous.Enabled != candidate.Enabled || previous.Root.Enabled != candidate.Root.Enabled {
			updatedRouter, updatedRegistry = s.buildRouterForConfig(s.Config)
			if updatedRouter == nil || updatedRegistry == nil {
				s.Config.Server.Metrics = previous
				s.configMu.Unlock()
				s.routeMu.Unlock()
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "METRICS_SETTINGS_UPDATE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
				return
			}
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Metrics = previous
			s.configMu.Unlock()
			s.routeMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "METRICS_SETTINGS_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
			return
		}
		replacements := make(map[string]string)
		for service, token := range map[string]*string{"prometheus": patch.TokenPrometheus, "grafana": patch.TokenGrafana, "loki": patch.TokenLoki} {
			if token != nil && *token != "xxxxx" {
				replacements[service] = *token
			}
		}
		updatedTokens := map[string]string{}
		if len(replacements) > 0 {
			var err error
			updatedTokens, err = config.UpdateMetricsTokens(s.SecretsPath, replacements)
			if err != nil {
				s.Config.Server.Metrics = previous
				_ = config.Save(s.Config, s.ConfigPath)
				s.configMu.Unlock()
				s.routeMu.Unlock()
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
				return
			}
		}
		if updatedRouter != nil {
			s.Router, s.routeRegistry = updatedRouter, updatedRegistry
		}
		s.configMu.Unlock()
		s.routeMu.Unlock()
		if len(updatedTokens) > 0 {
			s.metricsTokenMu.Lock()
			for service, token := range updatedTokens {
				s.metricsTokenHashes[service] = sha256.Sum256([]byte(token))
			}
			s.metricsTokenMu.Unlock()
		}
		s.auditNetworkSecurity(r, "metrics.settings_updated", map[string]any{"enabled": candidate.Enabled, "root_enabled": candidate.Root.Enabled, "include_system": candidate.IncludeSystem, "include_runtime": candidate.IncludeRuntime, "allow_unauthenticated": candidate.Auth.AllowUnauthenticated, "updated_by": s.adminNetworkActor(r)})
		for service := range updatedTokens {
			s.auditNetworkSecurity(r, "metrics.token_rotated", map[string]any{"service": service, "rotated_by": s.adminNetworkActor(r)})
		}
		sizeBuckets := make([]float64, len(candidate.SizeBuckets))
		for index, value := range candidate.SizeBuckets {
			sizeBuckets[index] = float64(value)
		}
		metrics.ConfigurePrometheus(metrics.PrometheusConfig{IncludeSystem: candidate.IncludeSystem, IncludeRuntime: candidate.IncludeRuntime, DurationBuckets: candidate.DurationBuckets, SizeBuckets: sizeBuckets})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
			"enabled": candidate.Enabled, "root_enabled": candidate.Root.Enabled,
			"include_system": candidate.IncludeSystem, "include_runtime": candidate.IncludeRuntime,
			"allow_unauthenticated": candidate.Auth.AllowUnauthenticated,
			"token_prometheus":      "xxxxx", "token_grafana": "xxxxx", "token_loki": "xxxxx",
		}})
	default:
		methodNotAllowed(w, r, "GET, PATCH")
	}
}
