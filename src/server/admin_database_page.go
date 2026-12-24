package server

import (
	"bytes"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
)

var adminDatabasePageTemplate = template.Must(template.New("admin-database").Parse(`<section class="section-card" aria-labelledby="database-connection-title">
<h2 id="database-connection-title">{{.Labels.connection}}</h2>
<p>{{.Labels.description}}</p>
<p><strong>{{.Labels.current_driver}}</strong> {{.CurrentDriver}}</p>
{{if .Status}}<p class="alert alert-success" role="status">{{.Status}}</p>{{end}}
{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}
<form class="stack" method="post" action="{{.Path}}">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<label for="database-driver">{{.Labels.driver}}</label>
<select class="input" id="database-driver" name="driver" required>
{{range .Drivers}}<option value="{{.Value}}" {{if eq $.Driver .Value}}selected{{end}}>{{.Label}}</option>{{end}}
</select>
<label for="database-url">{{.Labels.url}}</label><input class="input" id="database-url" name="url" type="url" value="{{.URL}}" autocomplete="url">
<label for="database-token">{{.Labels.token}}</label><input class="input" id="database-token" name="token" type="password" value="" autocomplete="new-password">
<label><input type="checkbox" name="clear_token" value="true"> {{.Labels.clear_token}}</label>
<label for="database-host">{{.Labels.host}}</label><input class="input" id="database-host" name="host" value="{{.Host}}" autocomplete="off">
<label for="database-port">{{.Labels.port}}</label><input class="input" id="database-port" name="port" type="number" min="0" max="65535" value="{{.Port}}">
<label for="database-name">{{.Labels.name}}</label><input class="input" id="database-name" name="name" value="{{.Name}}" autocomplete="off">
<label for="database-username">{{.Labels.username}}</label><input class="input" id="database-username" name="username" value="{{.Username}}" autocomplete="username">
<label for="database-password">{{.Labels.password}}</label><input class="input" id="database-password" name="password" type="password" value="" autocomplete="new-password">
<label><input type="checkbox" name="clear_password" value="true"> {{.Labels.clear_password}}</label>
<label for="database-sslmode">{{.Labels.sslmode}}</label>
<select class="input" id="database-sslmode" name="sslmode">
{{range .SSLModes}}<option value="{{.Value}}" {{if eq $.SSLMode .Value}}selected{{end}}>{{.Label}}</option>{{end}}
</select>
<div class="button-row"><button class="btn btn-secondary" type="submit" formaction="{{.TestPath}}" data-loading-text="{{.Labels.loading}}">{{.Labels.test}}</button><button class="btn btn-primary" type="submit" data-loading-text="{{.Labels.loading}}">{{.Labels.save}}</button></div>
</form></section>`))

type adminDatabasePageOption struct {
	Value string
	Label string
}

type adminDatabasePageData struct {
	Path, TestPath, CSRF, CurrentDriver, Driver, URL, Host, Name, Username, SSLMode, Port, Status, Error string
	Drivers, SSLModes                                                                                    []adminDatabasePageOption
	Labels                                                                                               map[string]string
}

var databaseURLSecretPattern = regexp.MustCompile(`(?i)(password|passwd|token|secret)=([^&\s]+)`)

func (s *Server) handleAdminDatabasePage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	adminPath := configuredAdminPath(s.Config)
	pagePath := prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/database")
	testPath := prefixPagePath(requestPathPrefix(r), "/server/"+adminPath+"/database/test")
	s.configMu.RLock()
	current := s.Config.Server.Database
	s.configMu.RUnlock()
	data := adminDatabasePageData{
		Path: pagePath, TestPath: testPath, CurrentDriver: current.Driver, Driver: current.Driver,
		URL: safeDatabaseURL(current.URL), Host: current.Host, Port: strconv.Itoa(current.Port), Name: current.Name,
		Username: current.Username, SSLMode: current.SSLMode,
		Labels:   adminDatabasePageLabels(catalog),
		Drivers:  []adminDatabasePageOption{{"sqlite", "SQLite"}, {"libsql", "libSQL / Turso"}, {"postgres", "PostgreSQL"}, {"mysql", "MySQL"}, {"mariadb", "MariaDB"}, {"mssql", "Microsoft SQL Server"}},
		SSLModes: []adminDatabasePageOption{{"", catalog.T("admin.database_settings.ssl_default", nil)}, {"disable", "disable"}, {"prefer", "prefer"}, {"require", "require"}, {"verify-ca", "verify-ca"}, {"verify-full", "verify-full"}},
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil || !sameOriginPageRequest(r) || !validPreferenceCSRF(r) {
			data.Error = catalog.T("admin.database_settings.invalid_request", nil)
			w.WriteHeader(http.StatusForbidden)
		} else {
			var port int
			if rawPort := strings.TrimSpace(r.FormValue("port")); rawPort != "" {
				parsed, err := strconv.Atoi(rawPort)
				if err != nil {
					data.Error = catalog.T("admin.database_settings.invalid", nil)
				} else {
					port = parsed
				}
			}
			data.Driver = strings.TrimSpace(r.FormValue("driver"))
			data.URL = strings.TrimSpace(r.FormValue("url"))
			databaseURL := data.URL
			if databaseURL == safeDatabaseURL(current.URL) {
				databaseURL = current.URL
			}
			data.Host = strings.TrimSpace(r.FormValue("host"))
			data.Port = strconv.Itoa(port)
			data.Name = strings.TrimSpace(r.FormValue("name"))
			data.Username = strings.TrimSpace(r.FormValue("username"))
			data.SSLMode = strings.TrimSpace(r.FormValue("sslmode"))
			if data.Error == "" {
				payload := map[string]any{"driver": data.Driver, "url": databaseURL, "host": data.Host, "port": port, "name": data.Name, "username": data.Username, "sslmode": data.SSLMode}
				if password := r.FormValue("password"); password != "" {
					payload["password"] = password
				} else if r.FormValue("clear_password") == "true" {
					payload["password"] = nil
				}
				if token := r.FormValue("token"); token != "" {
					payload["token"] = token
				} else if r.FormValue("clear_token") == "true" {
					payload["token"] = nil
				}
				encoded, err := json.Marshal(payload)
				if err != nil {
					data.Error = catalog.T("admin.database_settings.invalid", nil)
				} else {
					testRequest := strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/database/test")
					status, err := s.runAdminDatabasePageAction(r, encoded, testRequest)
					if err != nil {
						data.Error = catalog.T("admin.database_settings.failed", nil)
					} else if testRequest {
						if status == http.StatusOK {
							data.Status = catalog.T("admin.database_settings.test_succeeded", nil)
						} else {
							data.Error = catalog.T("admin.database_settings.test_failed", nil)
						}
					} else if status == http.StatusOK {
						http.Redirect(w, r, pagePath+"?saved=1", http.StatusSeeOther)
						return
					} else {
						data.Error = catalog.T("admin.database_settings.invalid", nil)
					}
				}
			}
		}
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1" {
		data.Status = catalog.T("admin.database_settings.saved", nil)
	}
	content := executeTemplate(adminDatabasePageTemplate, data)
	title := catalog.T("admin.database_settings.title", nil)
	description := catalog.T("admin.database_settings.description", nil)
	s.AdminHandler.RenderContentPage(w, r, title, description, content)
}

func (s *Server) runAdminDatabasePageAction(original *http.Request, payload []byte, test bool) (int, error) {
	path := "/api/v1/server/" + configuredAdminPath(s.Config) + "/settings/database"
	method := http.MethodPut
	handler := http.HandlerFunc(s.handleAdminDatabaseSettingsAPI)
	if test {
		method = http.MethodPost
		path += "/test"
		handler = http.HandlerFunc(s.handleAdminDatabaseConnectionTestAPI)
	}
	req := original.Clone(original.Context())
	req.Method = method
	req.URL = &url.URL{Path: path}
	req.RequestURI = path
	req.Header = original.Header.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Body = io.NopCloser(bytes.NewReader(payload))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	return response.Code, nil
}

func adminDatabasePageLabels(catalog *i18n.Catalog) map[string]string {
	keys := []string{"title", "connection", "description", "current_driver", "driver", "url", "token", "clear_token", "host", "port", "name", "username", "password", "clear_password", "sslmode", "ssl_default", "test", "save", "saved", "test_succeeded", "test_failed", "invalid_request", "invalid", "failed"}
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("admin.database_settings."+key, nil)
	}
	labels["loading"] = catalog.T("common.loading", nil)
	return labels
}

func safeDatabaseURL(raw string) string {
	raw = databaseURLSecretPattern.ReplaceAllString(strings.TrimSpace(raw), "$1=xxxxx")
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if parsed.User != nil {
		parsed.User = url.User(parsed.User.Username())
	}
	query := parsed.Query()
	for key := range query {
		name := strings.ToLower(key)
		if strings.Contains(name, "password") || strings.Contains(name, "passwd") || strings.Contains(name, "token") || strings.Contains(name, "secret") {
			query.Set(key, "")
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
