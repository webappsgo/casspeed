package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
)

const adminLogLimit = 500
const adminLogReadLimit = 16 << 20

var adminLogFiles = map[string]string{
	"access": "access.log", "error": "error.log", "audit": "audit.log",
	"security": "security.log", "debug": "debug.log", "server": "server.log",
}

func (s *Server) handleAdminLogsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case strings.HasSuffix(path, "/logs/settings"):
		s.handleAdminLogSettingsAPI(w, r)
		return
	case strings.HasSuffix(path, "/logs/test-format"):
		s.handleAdminLogFormatTestAPI(w, r)
		return
	case strings.HasSuffix(path, "/logs/security/fail2ban"):
		s.handleAdminFail2BanAPI(w, r)
		return
	case strings.HasSuffix(path, "/export"):
		s.handleAdminLogExportAPI(w, r)
		return
	}
	if r.Method == http.MethodDelete {
		name := chi.URLParam(r, "type")
		if name == "audit" {
			respondError(w, r, http.StatusForbidden)
			return
		}
		if err := s.clearAdminLog(name); err != nil {
			respondError(w, r, http.StatusBadRequest)
			return
		}
		if s.Logger != nil && s.Logger.Audit != nil {
			s.Logger.AuditLog("admin.log_cleared", map[string]interface{}{"type": name})
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		respondError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if chi.URLParam(r, "type") == "" {
		entries := make([]map[string]any, 0, len(adminLogFiles))
		for name, filename := range adminLogFiles {
			info, err := os.Lstat(filepath.Join(s.LogDir, filename))
			if err == nil && info.Mode().IsRegular() {
				entries = append(entries, map[string]any{"type": name, "size": info.Size(), "modified_at": info.ModTime().UTC()})
			}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i]["type"].(string) < entries[j]["type"].(string) })
		respondJSON(w, http.StatusOK, map[string]any{"logs": entries})
		return
	}
	name := chi.URLParam(r, "type")
	filename, ok := adminLogFiles[name]
	if !ok || strings.TrimSpace(s.LogDir) == "" {
		respondError(w, r, http.StatusNotFound)
		return
	}
	logPath := filepath.Join(s.LogDir, filename)
	info, err := os.Lstat(logPath)
	if err != nil || !info.Mode().IsRegular() {
		respondError(w, r, http.StatusNotFound)
		return
	}
	if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/download") {
		f, err := os.Open(logPath)
		if err != nil {
			respondError(w, r, http.StatusNotFound)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		http.ServeContent(w, r, filename, info.ModTime(), f)
		return
	}
	if info.Size() > adminLogReadLimit {
		respondError(w, r, http.StatusRequestEntityTooLarge)
		return
	}
	content, err := os.ReadFile(logPath)
	if err != nil {
		respondError(w, r, http.StatusInternalServerError)
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > adminLogLimit {
		limit = 100
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	if offset < 0 {
		offset = 0
	}
	start := len(lines) - offset - limit
	end := len(lines) - offset
	if end < 0 {
		end = 0
	}
	if start < 0 {
		start = 0
	}
	if start > end {
		start = end
	}
	respondJSON(w, http.StatusOK, map[string]any{"type": name, "entries": lines[start:end], "total": len(lines), "limit": limit, "offset": offset, "modified_at": info.ModTime().UTC().Format(time.RFC3339)})
}

var adminLogAllowedTypes = map[string][]string{
	"access":   {"apache", "nginx", "json", "custom"},
	"server":   {"text", "json"},
	"error":    {"text", "json"},
	"audit":    {"json"},
	"security": {"fail2ban", "syslog", "cef", "json", "text"},
	"debug":    {"text", "json"},
}

func (s *Server) adminLogSettings() map[string]any {
	s.configMu.RLock()
	logs := s.Config.Server.Logs
	s.configMu.RUnlock()
	secretPathName := func(path string) string {
		if strings.TrimSpace(path) == "" {
			return ""
		}
		return filepath.Base(path)
	}
	return map[string]any{
		"log": map[string]any{
			"access":   map[string]any{"type": logs.Access.Format, "custom": logs.Access.Custom},
			"custom":   logs.Defaults.Custom,
			"server":   map[string]any{"type": logs.ServerLog.Format},
			"error":    map[string]any{"type": logs.Error.Format},
			"audit":    map[string]any{"type": logs.Audit.Format},
			"security": map[string]any{"type": logs.Security.Format},
			"debug":    map[string]any{"type": logs.Debug.Format},
			"compress": logs.Audit.Compress,
			"syslog": map[string]any{
				"enabled": logs.Remote.Syslog.Enabled, "address": logs.Remote.Syslog.Address,
				"transport": logs.Remote.Syslog.Transport, "app_name": logs.Remote.Syslog.AppName,
				"facility": logs.Remote.Syslog.Facility,
				"tls": map[string]any{
					"verify_peer":      logs.Remote.Syslog.TLS.VerifyPeer,
					"ca_file":          secretPathName(logs.Remote.Syslog.TLS.CAFile),
					"client_cert_file": secretPathName(logs.Remote.Syslog.TLS.ClientCertFile),
					"client_key_file":  secretPathName(logs.Remote.Syslog.TLS.ClientKeyFile),
				},
			},
		},
		"allowed_types": adminLogAllowedTypes,
	}
}

func (s *Server) handleAdminLogSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminLogSettings()})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		respondError(w, r, http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Log map[string]json.RawMessage `json:"log"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || body.Log == nil || decoder.Decode(new(any)) != io.EOF {
		respondError(w, r, http.StatusBadRequest)
		return
	}
	s.configMu.RLock()
	previous := *s.Config
	candidate := previous
	s.configMu.RUnlock()
	changed := make([]string, 0, len(body.Log))
	decode := func(raw json.RawMessage, target any, key string) bool {
		if err := json.Unmarshal(raw, target); err != nil {
			respondError(w, r, http.StatusUnprocessableEntity)
			return false
		}
		changed = append(changed, key)
		return true
	}
	for name, raw := range body.Log {
		switch name {
		case "access", "server", "error", "audit", "security", "debug":
			var values map[string]json.RawMessage
			if err := json.Unmarshal(raw, &values); err != nil || len(values) == 0 {
				respondError(w, r, http.StatusUnprocessableEntity)
				return
			}
			for field, value := range values {
				if (field != "type") && (name != "access" || field != "custom") {
					respondError(w, r, http.StatusUnprocessableEntity)
					return
				}
				var text string
				if !decode(value, &text, name+"."+field) {
					return
				}
				if field == "custom" {
					candidate.Server.Logs.Access.Custom = text
					continue
				}
				valid := false
				for _, allowed := range adminLogAllowedTypes[name] {
					if text == allowed {
						valid = true
					}
				}
				if !valid {
					respondError(w, r, http.StatusUnprocessableEntity)
					return
				}
				switch name {
				case "access":
					candidate.Server.Logs.Access.Format = text
				case "server":
					candidate.Server.Logs.ServerLog.Format = text
				case "error":
					candidate.Server.Logs.Error.Format = text
				case "audit":
					candidate.Server.Logs.Audit.Format = text
				case "security":
					candidate.Server.Logs.Security.Format = text
				case "debug":
					candidate.Server.Logs.Debug.Format = text
				}
			}
		case "custom":
			var text string
			if !decode(raw, &text, name) {
				return
			}
			candidate.Server.Logs.Defaults.Custom = text
		case "compress":
			var enabled bool
			if !decode(raw, &enabled, name) {
				return
			}
			candidate.Server.Logs.Audit.Compress = enabled
		case "syslog":
			syslog, err := mergeAdminSyslogSettings(candidate.Server.Logs.Remote.Syslog, raw)
			if err != nil {
				respondError(w, r, http.StatusUnprocessableEntity)
				return
			}
			candidate.Server.Logs.Remote.Syslog = syslog
			changed = append(changed, name)
		default:
			respondError(w, r, http.StatusUnprocessableEntity)
			return
		}
	}
	if err := candidate.Validate(); err != nil {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	s.configMu.Lock()
	if !reflect.DeepEqual(*s.Config, previous) {
		s.configMu.Unlock()
		respondError(w, r, http.StatusConflict)
		return
	}
	if s.Logger != nil {
		secrets := []string{candidate.Server.Logs.Remote.Loki.Auth.BearerToken, candidate.Server.Logs.Remote.Loki.Auth.Username, candidate.Server.Logs.Remote.Loki.Auth.Password}
		for _, secret := range candidate.Runtime.LegacyAppSecrets {
			secrets = append(secrets, secret)
		}
		debug := s.Mode != nil && s.Mode.IsDebugEnabled()
		if err := s.Logger.Reconfigure(s.LogDir, candidate.Runtime.ConfigDir, candidate.Server.Logs, secrets, debug); err != nil {
			s.configMu.Unlock()
			respondError(w, r, http.StatusInternalServerError)
			return
		}
	}
	if err := config.Save(&candidate, s.ConfigPath); err != nil {
		if s.Logger != nil {
			secrets := []string{previous.Server.Logs.Remote.Loki.Auth.BearerToken, previous.Server.Logs.Remote.Loki.Auth.Username, previous.Server.Logs.Remote.Loki.Auth.Password}
			for _, secret := range previous.Runtime.LegacyAppSecrets {
				secrets = append(secrets, secret)
			}
			debug := s.Mode != nil && s.Mode.IsDebugEnabled()
			if rollbackErr := s.Logger.Reconfigure(s.LogDir, previous.Runtime.ConfigDir, previous.Server.Logs, secrets, debug); rollbackErr != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("log settings rollback failed after config persistence error: %v", rollbackErr)
			}
		}
		s.configMu.Unlock()
		respondError(w, r, http.StatusInternalServerError)
		return
	}
	*s.Config = candidate
	s.configMu.Unlock()
	sort.Strings(changed)
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("config.updated", map[string]any{"keys": changed})
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.adminLogSettings()})
}

func mergeAdminSyslogSettings(current config.SyslogLogConfig, raw json.RawMessage) (config.SyslogLogConfig, error) {
	var patch map[string]json.RawMessage
	if err := json.Unmarshal(raw, &patch); err != nil || patch == nil {
		return config.SyslogLogConfig{}, fmt.Errorf("invalid syslog settings")
	}
	encoded, err := json.Marshal(current)
	if err != nil {
		return config.SyslogLogConfig{}, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &merged); err != nil {
		return config.SyslogLogConfig{}, err
	}
	for key, value := range patch {
		switch key {
		case "enabled", "address", "transport", "app_name", "facility":
			merged[key] = value
		case "tls":
			var tlsPatch map[string]json.RawMessage
			if err := json.Unmarshal(value, &tlsPatch); err != nil || tlsPatch == nil {
				return config.SyslogLogConfig{}, fmt.Errorf("invalid syslog TLS settings")
			}
			var tlsMerged map[string]json.RawMessage
			if err := json.Unmarshal(merged[key], &tlsMerged); err != nil {
				return config.SyslogLogConfig{}, err
			}
			for tlsKey, tlsValue := range tlsPatch {
				switch tlsKey {
				case "verify_peer", "ca_file", "client_cert_file", "client_key_file":
					tlsMerged[tlsKey] = tlsValue
				default:
					return config.SyslogLogConfig{}, fmt.Errorf("unknown syslog TLS setting")
				}
			}
			merged[key], err = json.Marshal(tlsMerged)
			if err != nil {
				return config.SyslogLogConfig{}, err
			}
		default:
			return config.SyslogLogConfig{}, fmt.Errorf("unknown syslog setting")
		}
	}
	encoded, err = json.Marshal(merged)
	if err != nil {
		return config.SyslogLogConfig{}, err
	}
	var result config.SyslogLogConfig
	if err := json.Unmarshal(encoded, &result); err != nil {
		return config.SyslogLogConfig{}, err
	}
	return result, nil
}

func (s *Server) handleAdminFail2BanAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respondError(w, r, http.StatusMethodNotAllowed)
		return
	}
	s.configMu.RLock()
	format := s.Config.Server.Logs.Security.Format
	s.configMu.RUnlock()
	if format != "fail2ban" {
		respondError(w, r, http.StatusConflict)
		return
	}
	name := "casspeed"
	filter := "[Definition]\nfailregex = ^\\S+ \\[security\\] Failed login attempt from <HOST> for user .*$\n            ^\\S+ \\[security\\] Rate limit exceeded from <HOST>$\n"
	jail := fmt.Sprintf("[%s]\nenabled  = true\nfilter   = %s\nlogpath  = %s\nmaxretry = 5\n", name, name, filepath.Join(s.LogDir, "security.log"))
	part := r.URL.Query().Get("part")
	if part == "filter" || part == "jail" {
		content, filename := filter, name+".conf"
		if part == "jail" {
			content, filename = jail, name+".local"
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
		_, _ = w.Write([]byte(content))
		return
	}
	if part != "" {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"filter": map[string]any{"file": name + ".conf", "install_to": "/etc/fail2ban/filter.d/", "content": filter},
		"jail":   map[string]any{"file": name + ".local", "install_to": "/etc/fail2ban/jail.d/", "content": jail},
	}})
}

func (s *Server) handleAdminFail2BanPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	apiResponse := httptest.NewRecorder()
	s.handleAdminFail2BanAPI(apiResponse, httptest.NewRequest(http.MethodGet, "/logs/security/fail2ban", nil).WithContext(r.Context()))
	if apiResponse.Code != http.StatusOK {
		s.renderPrivatePageError(w, r, apiResponse.Code)
		return
	}
	var result struct {
		Data struct {
			Filter struct {
				File    string `json:"file"`
				Content string `json:"content"`
			} `json:"filter"`
			Jail struct {
				File    string `json:"file"`
				Content string `json:"content"`
			} `json:"jail"`
		} `json:"data"`
	}
	if err := json.Unmarshal(apiResponse.Body.Bytes(), &result); err != nil || result.Data.Filter.File == "" || result.Data.Jail.File == "" {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	adminPath := "/server/" + configuredAdminPath(s.Config) + "/logs/security/fail2ban"
	content := `<p>Copy these generated rules into Fail2ban and enable them there. This page never changes Fail2ban or the firewall.</p>` +
		`<section class="section-card"><h2>Filter</h2><pre id="fail2ban-filter">` + template.HTMLEscapeString(result.Data.Filter.Content) + `</pre><button class="btn" type="button" data-copy-target="fail2ban-filter">Copy filter</button><a class="btn btn-secondary" href="` + adminPath + `/download?part=filter">Download ` + template.HTMLEscapeString(result.Data.Filter.File) + `</a></section>` +
		`<section class="section-card"><h2>Jail</h2><pre id="fail2ban-jail">` + template.HTMLEscapeString(result.Data.Jail.Content) + `</pre><button class="btn" type="button" data-copy-target="fail2ban-jail">Copy jail</button><a class="btn btn-secondary" href="` + adminPath + `/download?part=jail">Download ` + template.HTMLEscapeString(result.Data.Jail.File) + `</a></section>` +
		`<p>Install and enable the filter and jail files with your Fail2ban service.</p>`
	s.AdminHandler.RenderContentPage(w, r, "Fail2ban Rules", "", content)
}

func (s *Server) handleAdminFail2BanDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Query().Get("part") == "" {
		query := r.URL.Query()
		query.Set("part", "filter")
		r.URL.RawQuery = query.Encode()
	}
	s.handleAdminFail2BanAPI(w, r)
}

func (s *Server) handleAdminLogExportAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		respondError(w, r, http.StatusMethodNotAllowed)
		return
	}
	name := chi.URLParam(r, "type")
	filename, ok := adminLogFiles[name]
	if !ok || strings.TrimSpace(s.LogDir) == "" {
		respondError(w, r, http.StatusNotFound)
		return
	}
	path := filepath.Join(s.LogDir, filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		respondError(w, r, http.StatusNotFound)
		return
	}
	if info.Size() > 100<<20 {
		respondError(w, r, http.StatusRequestEntityTooLarge)
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "text"
	}
	if format != "text" && format != "json" && format != "cef" {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	s.configMu.RLock()
	securityFormat := s.Config.Server.Logs.Security.Format
	s.configMu.RUnlock()
	if format == "cef" && (name != "security" || securityFormat != "cef") {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	limit := 100000
	if value := r.URL.Query().Get("limit"); value != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 100000 {
			respondError(w, r, http.StatusUnprocessableEntity)
			return
		}
		limit = parsed
	}
	var since, until time.Time
	if value := r.URL.Query().Get("since"); value != "" {
		since, err = time.Parse(time.RFC3339, value)
		if err != nil {
			respondError(w, r, http.StatusUnprocessableEntity)
			return
		}
	}
	if value := r.URL.Query().Get("until"); value != "" {
		until, err = time.Parse(time.RFC3339, value)
		if err != nil {
			respondError(w, r, http.StatusUnprocessableEntity)
			return
		}
	} else {
		until = time.Now().UTC()
	}
	if !since.IsZero() && since.After(until) {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	content, err := os.ReadFile(path)
	if err != nil {
		respondError(w, r, http.StatusInternalServerError)
		return
	}
	query := r.URL.Query().Get("q")
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}
	matches := make([]string, 0, len(lines))
	for _, line := range lines {
		if query != "" && !strings.Contains(line, query) {
			continue
		}
		stamp := adminLogLineTime(line, info.ModTime())
		if !since.IsZero() && stamp.Before(since) || !until.IsZero() && !stamp.Before(until) {
			continue
		}
		matches = append(matches, line)
	}
	truncated := len(matches) > limit
	if truncated {
		matches = matches[len(matches)-limit:]
	}
	var output strings.Builder
	for _, line := range matches {
		if format == "json" {
			entry := map[string]any{"time": adminLogLineTime(line, info.ModTime()).UTC().Format(time.RFC3339), "line": line}
			var object map[string]any
			if json.Unmarshal([]byte(line), &object) == nil {
				entry = map[string]any{"time": adminLogLineTime(line, info.ModTime()).UTC().Format(time.RFC3339), "entry": object}
			}
			encoded, _ := json.Marshal(entry)
			output.Write(encoded)
		} else {
			output.WriteString(line)
		}
		output.WriteByte('\n')
	}
	if s.Logger != nil && s.Logger.Audit != nil {
		s.Logger.AuditLog("log.exported", map[string]interface{}{"type": name, "format": format, "since": r.URL.Query().Get("since"), "until": r.URL.Query().Get("until"), "q": query, "limit": limit, "count": len(matches)})
	}
	if truncated {
		w.Header().Set("X-Export-Truncated", "true")
	}
	extension, contentType := "log", "text/plain; charset=utf-8"
	if format == "json" {
		extension, contentType = "ndjson", "application/x-ndjson"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "casspeed-"+name+"-"+time.Now().UTC().Format("20060102150405")+"."+extension))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(output.String()))
}

func adminLogLineTime(line string, fallback time.Time) time.Time {
	var entry struct {
		Time string `json:"time"`
	}
	if json.Unmarshal([]byte(line), &entry) == nil && entry.Time != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, entry.Time); err == nil {
			return parsed.UTC()
		}
	}
	if fields := strings.Fields(line); len(fields) > 0 {
		if parsed, err := time.Parse(time.RFC3339Nano, fields[0]); err == nil {
			return parsed.UTC()
		}
	}
	return fallback.UTC()
}

func (s *Server) handleAdminLogFormatTestAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		respondError(w, r, http.StatusMethodNotAllowed)
		return
	}
	var input struct {
		Kind   string `json:"kind"`
		Type   string `json:"type"`
		Custom string `json:"custom"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input) != nil {
		respondError(w, r, http.StatusBadRequest)
		return
	}
	allowed, ok := adminLogAllowedTypes[input.Kind]
	if !ok || !containsString(allowed, input.Type) || input.Type == "custom" && input.Kind != "access" {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	if input.Type == "custom" && !validAdminCustomLogFormat(input.Custom) {
		respondError(w, r, http.StatusUnprocessableEntity)
		return
	}
	now := time.Now().UTC()
	line := ""
	if input.Kind == "access" {
		request, _ := http.NewRequest(http.MethodGet, "https://casspeed.example/api/v1/server/healthz", nil)
		request.RemoteAddr = "192.0.2.1:12345"
		line = formatAccessLog(input.Type, input.Custom, request, "sample-request-id", request.RequestURI, http.StatusOK, 2326, 14*time.Millisecond)
	} else if input.Kind == "security" {
		message := "Failed login attempt from 192.0.2.1 for user sample"
		switch input.Type {
		case "fail2ban":
			line = now.Format(time.RFC3339) + " [security] " + message
		case "json":
			encoded, _ := json.Marshal(map[string]any{"time": now.Format(time.RFC3339), "level": "INFO", "msg": message})
			line = string(encoded)
		case "cef":
			line = "CEF:0|CasSpeed|caspeed|1|auth|Failed login attempt|5|src=192.0.2.1"
		case "syslog":
			line = "<134>1 " + now.Format(time.RFC3339) + " casspeed security - - - " + message
		default:
			line = now.Format(time.RFC3339) + " [security] " + message
		}
	} else if input.Type == "json" {
		encoded, _ := json.Marshal(map[string]any{"time": now.Format(time.RFC3339), "level": "INFO", "msg": "Sample " + input.Kind + " log entry"})
		line = string(encoded)
	} else {
		line = now.Format(time.RFC3339) + " [INFO] Sample " + input.Kind + " log entry"
	}
	respondJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"kind": input.Kind, "type": input.Type, "line": line}})
}

func validAdminCustomLogFormat(value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > 4096 {
		return false
	}
	known := map[string]bool{"time": true, "date": true, "datetime": true, "remote_ip": true, "method": true, "path": true, "query": true, "query_part": true, "status": true, "bytes": true, "latency": true, "latency_ms": true, "user_agent": true, "referer": true, "request_id": true, "fqdn": true, "protocol": true, "tls_version": true, "country": true, "asn": true}
	for _, token := range regexp.MustCompile(`\{([^{}]+)\}`).FindAllStringSubmatch(value, -1) {
		if !known[token[1]] {
			return false
		}
	}
	withoutVariables := regexp.MustCompile(`\{[^{}]+\}`).ReplaceAllString(value, "")
	return !strings.ContainsAny(withoutVariables, "{}")
}

func (s *Server) clearAdminLog(name string) error {
	filename, ok := adminLogFiles[name]
	if !ok || name == "audit" || strings.TrimSpace(s.LogDir) == "" {
		return fmt.Errorf("invalid log type")
	}
	path := filepath.Join(s.LogDir, filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("log file unavailable")
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	return file.Close()
}

func (s *Server) handleAdminLogsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	catalog := serverAdminCatalog(r)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("type"))
	sampleLine := ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusForbidden)
			return
		}
		pagePath := strings.TrimSuffix(r.URL.Path, "/")
		if strings.HasSuffix(pagePath, "/logs/settings") {
			settings := make(map[string]any)
			for _, item := range []struct{ form, kind, field string }{
				{"access_type", "access", "type"}, {"access_custom", "access", "custom"},
				{"server_type", "server", "type"}, {"error_type", "error", "type"},
				{"audit_type", "audit", "type"}, {"security_type", "security", "type"}, {"debug_type", "debug", "type"},
			} {
				if values, found := r.Form[item.form]; found {
					kind, _ := settings[item.kind].(map[string]any)
					if kind == nil {
						kind = make(map[string]any)
					}
					kind[item.field] = values[0]
					settings[item.kind] = kind
				}
			}
			if values, found := r.Form["custom"]; found {
				settings["custom"] = values[0]
			}
			payload, _ := json.Marshal(map[string]any{"log": settings})
			apiRequest := r.Clone(r.Context())
			apiRequest.Method = http.MethodPatch
			apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
			apiRequest.Header.Set("Content-Type", "application/json")
			apiResponse := httptest.NewRecorder()
			s.handleAdminLogSettingsAPI(apiResponse, apiRequest)
			if apiResponse.Code < 200 || apiResponse.Code >= 300 {
				s.renderPrivatePageError(w, r, apiResponse.Code)
				return
			}
			http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/administration/logs"), http.StatusSeeOther)
			return
		}
		if strings.HasSuffix(pagePath, "/logs/test-format") {
			payload, _ := json.Marshal(map[string]string{"kind": r.FormValue("kind"), "type": r.FormValue("type"), "custom": r.FormValue("custom")})
			apiRequest := r.Clone(r.Context())
			apiRequest.Method = http.MethodPost
			apiRequest.Body = io.NopCloser(bytes.NewReader(payload))
			apiRequest.Header.Set("Content-Type", "application/json")
			apiResponse := httptest.NewRecorder()
			s.handleAdminLogFormatTestAPI(apiResponse, apiRequest)
			if apiResponse.Code != http.StatusOK {
				s.renderPrivatePageError(w, r, apiResponse.Code)
				return
			}
			var result struct {
				Data struct {
					Line string `json:"line"`
				} `json:"data"`
			}
			if json.Unmarshal(apiResponse.Body.Bytes(), &result) != nil {
				s.renderPrivatePageError(w, r, http.StatusInternalServerError)
				return
			}
			sampleLine = result.Data.Line
			name = strings.TrimSpace(r.FormValue("log_type"))
		} else {
			name = strings.TrimSpace(chi.URLParam(r, "type"))
			if name == "" {
				name = strings.TrimSpace(r.FormValue("type"))
			}
			if r.FormValue("confirm") != "CLEAR" {
				s.renderPrivatePageError(w, r, http.StatusBadRequest)
				return
			}
			if err := s.clearAdminLog(name); err != nil {
				http.Error(w, catalog.T("admin.legacy.logs_clear_rejected", nil), http.StatusForbidden)
				return
			}
			if s.Logger != nil && s.Logger.Audit != nil {
				s.Logger.AuditLog("admin.log_cleared", map[string]interface{}{"type": name})
			}
			w.Header().Set("Location", prefixPagePath(requestPathPrefix(r), r.URL.Path)+"?type="+url.QueryEscape(name)+"&cleared=1")
			w.WriteHeader(http.StatusSeeOther)
			return
		}
	}
	if r.URL.Query().Get("download") == "1" {
		s.serveAdminLogDownload(w, r, name)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	lines := []string{}
	var pageError string
	if name == "" {
		name = "access"
	}
	if _, ok := adminLogFiles[name]; !ok {
		pageError = catalog.T("admin.legacy.logs_invalid_type", nil)
	} else {
		lines, _ = readAdminLogPageLines(filepath.Join(s.LogDir, adminLogFiles[name]), 100)
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	autoRefresh := strings.HasSuffix(requestRoutePath(r), "/logs") && r.URL.Query().Get("refresh") == "30"
	refreshQuery := url.Values{"type": []string{name}}
	if query != "" {
		refreshQuery.Set("q", query)
	}
	refreshQuery.Set("refresh", "30")
	refreshOnURL := prefixPagePath(requestPathPrefix(r), requestRoutePath(r)) + "?" + refreshQuery.Encode()
	refreshQuery.Del("refresh")
	refreshOffURL := prefixPagePath(requestPathPrefix(r), requestRoutePath(r)) + "?" + refreshQuery.Encode()
	if query != "" {
		filtered := lines[:0]
		for _, line := range lines {
			if strings.Contains(strings.ToLower(line), strings.ToLower(query)) {
				filtered = append(filtered, line)
			}
		}
		lines = filtered
	}
	clearPath := prefixPagePath(requestPathPrefix(r), r.URL.Path)
	if strings.HasSuffix(clearPath, "/logs") {
		clearPath += "/" + url.PathEscape(name) + "/clear"
	}
	pageData := map[string]any{"Loading": catalog.T("common.loading", nil), "CSRF": csrf, "Type": name, "Action": prefixPagePath(requestPathPrefix(r), requestRoutePath(r)), "ClearPath": clearPath, "Types": []string{"access", "error", "audit", "security", "debug", "server"}, "Logs": lines, "Query": query, "AutoRefresh": autoRefresh, "RefreshOnURL": refreshOnURL, "RefreshOffURL": refreshOffURL, "Error": pageError, "SampleLine": sampleLine, "Cleared": r.URL.Query().Get("cleared") == "1", "Title": catalog.T("admin.legacy.recent_logs", nil), "NoLogs": catalog.T("admin.legacy.no_logs", nil), "Search": catalog.T("admin.legacy.logs_search", nil), "Filter": catalog.T("admin.legacy.logs_filter", nil), "LogType": catalog.T("admin.legacy.logs_type", nil), "Clear": catalog.T("admin.legacy.logs_clear", nil), "ClearPrompt": catalog.T("admin.legacy.logs_clear_prompt", nil), "Download": catalog.T("admin.legacy.logs_download", nil), "AuditNotice": catalog.T("admin.legacy.logs_audit_notice", nil), "ClearedMessage": catalog.T("admin.legacy.logs_cleared", nil), "Entries": catalog.T("admin.legacy.logs", nil)}
	content := executeTemplate(adminLogsPageTemplate, pageData)
	if content == "" {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	adminPath := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config))
	csrfValue := template.HTMLEscapeString(csrf)
	loading := template.HTMLEscapeString(catalog.T("common.loading", nil))
	forms := `<form class="stack" method="post" action="` + adminPath + `/logs/settings"><input type="hidden" name="csrf_token" value="` + csrfValue + `"><label>` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_access_format", nil)) + ` <select name="access_type"><option>apache</option><option>nginx</option><option>json</option><option>custom</option></select></label><label>` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_custom_access_format", nil)) + ` <input name="access_custom"></label><button class="btn" type="submit" data-loading-text="` + loading + `">` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_save_settings", nil)) + `</button></form><form class="stack" method="post" action="` + adminPath + `/logs/test-format"><input type="hidden" name="csrf_token" value="` + csrfValue + `"><input type="hidden" name="log_type" value="` + template.HTMLEscapeString(name) + `"><label>` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_kind", nil)) + ` <select name="kind"><option>access</option><option>server</option><option>error</option><option>audit</option><option>security</option><option>debug</option></select></label><label>` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_format", nil)) + ` <input name="type" value="json"></label><label>` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_custom_format", nil)) + ` <input name="custom"></label><button class="btn" type="submit" data-loading-text="` + loading + `">` + template.HTMLEscapeString(catalog.T("admin.legacy.logs_test_format", nil)) + `</button></form>`
	if sampleLine != "" {
		content = `<pre role="status">` + template.HTMLEscapeString(sampleLine) + `</pre>` + content
	}
	content = forms + content
	if strings.HasSuffix(r.URL.Path, "/logs") || strings.HasSuffix(r.URL.Path, "/logs/") {
		refreshURL, refreshLabel := refreshOnURL, "Auto-refresh: ON"
		if autoRefresh {
			refreshURL, refreshLabel = refreshOffURL, "Auto-refresh: OFF"
		}
		refreshLink := `<p><a href="` + template.HTMLEscapeString(refreshURL) + `">` + refreshLabel + `</a></p>`
		content = refreshLink + content
	}
	s.AdminHandler.RenderContentPageWithMetaRefresh(w, r, pageData["Title"].(string), "", content, autoRefresh)
}

func readAdminLogPageLines(path string, limit int) ([]string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > adminLogReadLimit {
		return nil, fmt.Errorf("log file is not a bounded regular file")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return nil, nil
	}
	if limit > 0 && len(lines) > limit {
		lines = lines[len(lines)-limit:]
	}
	return lines, nil
}

func (s *Server) serveAdminLogDownload(w http.ResponseWriter, r *http.Request, name string) {
	filename, ok := adminLogFiles[name]
	if !ok || strings.TrimSpace(s.LogDir) == "" {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(s.LogDir, filename)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	file, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	http.ServeContent(w, r, filename, info.ModTime(), file)
}

var adminLogsPageTemplate = template.Must(template.New("admin-logs").Parse(`<form class="stack" method="get" action="{{.Action}}"><label for="log-type">{{.LogType}}</label><select name="type" id="log-type">{{range .Types}}<option value="{{.}}" {{if eq $.Type .}}selected{{end}}>{{.}}</option>{{end}}</select><label for="log-search">{{.Search}}</label><input id="log-search" name="q" value="{{.Query}}"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.Filter}}</button></form>{{if .Cleared}}<p role="status">{{.ClearedMessage}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}<p><a href="?type={{.Type}}&amp;download=1">{{.Download}}</a></p>{{if eq .Type "audit"}}<p>{{.AuditNotice}}</p>{{else}}<form class="stack" method="post" action="{{.ClearPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="log-clear-confirm">{{.ClearPrompt}} <code translate="no">CLEAR</code></label><input id="log-clear-confirm" name="confirm" required autocomplete="off"><button class="btn" type="submit" data-loading-text="{{$.Loading}}">{{.Clear}}</button></form>{{end}}<section class="section-card" aria-labelledby="log-entries-heading"><h2 id="log-entries-heading">{{.Entries}}</h2><ol class="admin-log-list">{{range .Logs}}<li><code>{{.}}</code></li>{{else}}<li>{{.NoLogs}}</li>{{end}}</ol></section>`))
