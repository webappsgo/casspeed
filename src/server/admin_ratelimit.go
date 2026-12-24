package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
)

var adminRateLimitTemplate = template.Must(template.New("admin-rate-limit").Parse(`<form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><p>{{.T "lead"}}</p><fieldset><legend>{{.T "general_limits"}}</legend>{{range .Limits}}<label for="{{.Name}}-requests">{{.Label}} {{$.T "requests"}}</label><input class="input" id="{{.Name}}-requests" name="{{.Name}}_requests" type="number" min="1" max="1000000" value="{{.Requests}}" required><label for="{{.Name}}-window">{{.Label}} {{$.T "window_seconds"}}</label><input class="input" id="{{.Name}}-window" name="{{.Name}}_window" type="number" min="1" max="31536000" value="{{.Window}}" required>{{end}}<label for="global-burst">{{.T "global_burst"}}</label><input class="input" id="global-burst" name="global_burst" type="number" min="1" max="1000000" value="{{.GlobalBurst}}" required></fieldset><fieldset><legend>{{.T "auth_limits"}}</legend>{{range .AuthLimits}}<label for="auth-{{.Name}}-requests">{{.Label}} {{$.T "requests"}}</label><input class="input" id="auth-{{.Name}}-requests" name="auth_{{.Name}}_requests" type="number" min="1" max="1000000" value="{{.Requests}}" required><label for="auth-{{.Name}}-window">{{.Label}} {{$.T "window_seconds"}}</label><input class="input" id="auth-{{.Name}}-window" name="auth_{{.Name}}_window" type="number" min="1" max="31536000" value="{{.Window}}" required>{{end}}</fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{.T "loading"}}">{{.T "save"}}</button></form>{{if .Status}}<p role="status">{{.Status}}</p>{{end}}{{if .Error}}<p role="alert">{{.Error}}</p>{{end}}`))

type adminRateLimitField struct {
	Name, Label string
	Requests    int
	Window      int
}

type adminRateLimitPageData struct {
	Path, CSRF, Status, Error string
	Limits, AuthLimits        []adminRateLimitField
	GlobalBurst               int
	Labels                    map[string]string
}

func (data adminRateLimitPageData) T(key string) string { return data.Labels[key] }

func (s *Server) handleAdminRateLimitAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		limits := s.Config.Server.RateLimit
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"settings": limits})
	case http.MethodPatch:
		var patch map[string]json.RawMessage
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if err := decoder.Decode(&patch); err != nil || patch == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		for key := range patch {
			switch key {
			case "read", "write", "health", "strict", "auth_failures", "global_burst", "auth":
			default:
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
		}
		s.configMu.Lock()
		previous := s.Config.Server.RateLimit
		encoded, _ := json.Marshal(previous)
		var merged map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &merged)
		for key, value := range patch {
			merged[key] = value
		}
		encoded, _ = json.Marshal(merged)
		var updated config.RateLimit
		strictDecoder := json.NewDecoder(bytes.NewReader(encoded))
		strictDecoder.DisallowUnknownFields()
		if err := strictDecoder.Decode(&updated); err != nil || validateRateLimit(updated) != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.Config.Server.RateLimit = updated
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.RateLimit = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		s.auditNetworkSecurity(r, "security.ratelimit_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": updated})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func validateRateLimit(limits config.RateLimit) error {
	fields := []adminRateLimitField{
		{Name: "read", Requests: limits.Read.Requests, Window: limits.Read.Window},
		{Name: "write", Requests: limits.Write.Requests, Window: limits.Write.Window},
		{Name: "health", Requests: limits.Health.Requests, Window: limits.Health.Window},
		{Name: "strict", Requests: limits.Strict.Requests, Window: limits.Strict.Window},
		{Name: "auth_failures", Requests: limits.AuthFailures.Requests, Window: limits.AuthFailures.Window},
		{Name: "auth.login", Requests: limits.Auth.Login.Requests, Window: limits.Auth.Login.Window},
		{Name: "auth.password_reset", Requests: limits.Auth.PasswordReset.Requests, Window: limits.Auth.PasswordReset.Window},
		{Name: "auth.registration", Requests: limits.Auth.Registration.Requests, Window: limits.Auth.Registration.Window},
	}
	for _, field := range fields {
		if field.Requests < 1 || field.Requests > 1_000_000 || field.Window < 1 || field.Window > 31_536_000 {
			return fmt.Errorf("invalid %s limit", field.Name)
		}
	}
	if limits.GlobalBurst < 1 || limits.GlobalBurst > 1_000_000 {
		return fmt.Errorf("invalid global burst")
	}
	return nil
}

func (s *Server) handleAdminRateLimitPage(w http.ResponseWriter, r *http.Request) {
	path := "/server/" + configuredAdminPath(s.Config) + "/security/ratelimit"
	language, _ := requestLanguage(r)
	catalog, catalogErr := i18n.Resolve(language)
	if catalogErr != nil {
		http.Error(w, serverAdminCatalog(r).T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	status, pageError := "", ""
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, catalog.T("errors.http_403_message", nil), http.StatusForbidden)
			return
		}
		updated, err := parseAdminRateLimitForm(r)
		if err == nil {
			s.configMu.Lock()
			previous := s.Config.Server.RateLimit
			s.Config.Server.RateLimit = updated
			if saveErr := config.Save(s.Config, s.ConfigPath); saveErr != nil {
				s.Config.Server.RateLimit = previous
				err = saveErr
			}
			s.configMu.Unlock()
		}
		if err != nil {
			pageError = catalog.T("admin.ratelimit.save_failed", nil)
		} else {
			status = catalog.T("admin.ratelimit.saved", nil)
			s.auditNetworkSecurity(r, "security.ratelimit_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		}
	}
	s.configMu.RLock()
	limits := s.Config.Server.RateLimit
	s.configMu.RUnlock()
	csrf := s.issuePreferenceCSRF(w, r)
	data := struct {
		Path, CSRF, Status, Error string
		Limits, AuthLimits        []adminRateLimitField
		GlobalBurst               int
	}{Path: path, CSRF: csrf, Status: status, Error: pageError, GlobalBurst: limits.GlobalBurst}
	data.Limits = []adminRateLimitField{{Name: "read", Label: catalog.T("admin.ratelimit.read", nil), Requests: limits.Read.Requests, Window: limits.Read.Window}, {Name: "write", Label: catalog.T("admin.ratelimit.write", nil), Requests: limits.Write.Requests, Window: limits.Write.Window}, {Name: "health", Label: catalog.T("admin.ratelimit.health", nil), Requests: limits.Health.Requests, Window: limits.Health.Window}, {Name: "strict", Label: catalog.T("admin.ratelimit.strict", nil), Requests: limits.Strict.Requests, Window: limits.Strict.Window}, {Name: "auth_failures", Label: catalog.T("admin.ratelimit.auth_failures", nil), Requests: limits.AuthFailures.Requests, Window: limits.AuthFailures.Window}}
	data.AuthLimits = []adminRateLimitField{{Name: "login", Label: catalog.T("admin.ratelimit.login", nil), Requests: limits.Auth.Login.Requests, Window: limits.Auth.Login.Window}, {Name: "password_reset", Label: catalog.T("admin.ratelimit.password_reset", nil), Requests: limits.Auth.PasswordReset.Requests, Window: limits.Auth.PasswordReset.Window}, {Name: "registration", Label: catalog.T("admin.ratelimit.registration", nil), Requests: limits.Auth.Registration.Requests, Window: limits.Auth.Registration.Window}}
	labels := map[string]string{"lead": catalog.T("admin.ratelimit.lead", nil), "general_limits": catalog.T("admin.ratelimit.general_limits", nil), "requests": catalog.T("admin.ratelimit.requests", nil), "window_seconds": catalog.T("admin.ratelimit.window_seconds", nil), "global_burst": catalog.T("admin.ratelimit.global_burst", nil), "auth_limits": catalog.T("admin.ratelimit.auth_limits", nil), "save": catalog.T("admin.ratelimit.save", nil), "loading": catalog.T("common.loading", nil)}
	dataWithLabels := adminRateLimitPageData{Path: data.Path, CSRF: data.CSRF, Status: data.Status, Error: data.Error, Limits: data.Limits, AuthLimits: data.AuthLimits, GlobalBurst: data.GlobalBurst, Labels: labels}
	var content strings.Builder
	if err := adminRateLimitTemplate.Execute(&content, dataWithLabels); err != nil {
		http.Error(w, catalog.T("errors.http_500_message", nil), http.StatusInternalServerError)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.ratelimit.title", nil), catalog.T("admin.ratelimit.description", nil), content.String())
}

func parseAdminRateLimitForm(r *http.Request) (config.RateLimit, error) {
	var limits config.RateLimit
	read := func(name string) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return 0, fmt.Errorf("invalid %s", name)
		}
		return value, nil
	}
	readLimit := func(name string) (config.RateWindowLimit, error) {
		requests, err := read(name + "_requests")
		if err != nil {
			return config.RateWindowLimit{}, err
		}
		window, err := read(name + "_window")
		return config.RateWindowLimit{Requests: requests, Window: window}, err
	}
	var err error
	if limits.Read, err = readLimit("read"); err != nil {
		return limits, err
	}
	if limits.Write, err = readLimit("write"); err != nil {
		return limits, err
	}
	if limits.Health, err = readLimit("health"); err != nil {
		return limits, err
	}
	if limits.Strict, err = readLimit("strict"); err != nil {
		return limits, err
	}
	if limits.AuthFailures, err = readLimit("auth_failures"); err != nil {
		return limits, err
	}
	if limits.Auth.Login, err = readLimit("auth_login"); err != nil {
		return limits, err
	}
	if limits.Auth.PasswordReset, err = readLimit("auth_password_reset"); err != nil {
		return limits, err
	}
	if limits.Auth.Registration, err = readLimit("auth_registration"); err != nil {
		return limits, err
	}
	if limits.GlobalBurst, err = read("global_burst"); err != nil {
		return limits, err
	}
	return limits, validateRateLimit(limits)
}
