package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type adminDatabaseSettingsInput struct {
	Driver   *string         `json:"driver"`
	URL      *string         `json:"url"`
	Host     *string         `json:"host"`
	Port     *int            `json:"port"`
	Name     *string         `json:"name"`
	Username *string         `json:"username"`
	Password json.RawMessage `json:"password"`
	Token    json.RawMessage `json:"token"`
	SSLMode  *string         `json:"sslmode"`
}

// handleAdminDatabaseSettingsAPI saves a validated replacement connection for
// the next process start. It never opens or switches the live database.
func (s *Server) handleAdminDatabaseSettingsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		methodNotAllowed(w, r, http.MethodPut)
		return
	}
	input, ok := decodeAdminDatabaseSettings(w, r)
	if !ok {
		return
	}
	if s.Config == nil || strings.TrimSpace(s.ConfigPath) == "" {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "DATABASE_SETTINGS_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}
	if s.Logger == nil || s.Logger.Audit == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "AUDIT_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}

	s.configMu.Lock()
	previous := *s.Config
	candidate := previous
	database, err := applyAdminDatabaseSettings(previous.Server.Database, input)
	if err != nil {
		s.configMu.Unlock()
		writeAdminDatabaseValidationError(w, r, err)
		return
	}
	candidate.Server.Database = database
	if err := candidate.ValidateDatabase(); err != nil {
		s.configMu.Unlock()
		writeAdminDatabaseValidationError(w, r, err)
		return
	}
	*s.Config = candidate
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "CONFIG_SAVE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
		return
	}
	driver := s.Config.Server.Database.Driver
	s.configMu.Unlock()
	if s.Logger == nil || s.Logger.Audit == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "AUDIT_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}
	if err := s.Logger.AuditLogError("config.updated", map[string]any{
		"section": "server.database", "variables": adminDatabaseUpdatedKeys(input), "updated_by": s.adminNetworkActor(r),
	}); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "AUDIT_WRITE_FAILED", "message": localizedHTTPMessage(r, http.StatusInternalServerError),})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_required": true, "driver": driver})
}

// handleAdminDatabaseConnectionTestAPI checks the submitted database settings
// without saving them or applying schema migrations.
func (s *Server) handleAdminDatabaseConnectionTestAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, r, http.MethodPost)
		return
	}
	input, ok := decodeAdminDatabaseSettings(w, r)
	if !ok {
		return
	}
	if s.Config == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "DATABASE_SETTINGS_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusServiceUnavailable),})
		return
	}
	s.configMu.RLock()
	database, err := applyAdminDatabaseSettings(s.Config.Server.Database, input)
	s.configMu.RUnlock()
	if err != nil {
		writeAdminDatabaseValidationError(w, r, err)
		return
	}
	if database.URL == "" && (database.Driver == "file" || database.Driver == "sqlite" || database.Driver == "sqlite2" || database.Driver == "sqlite3") {
		root := s.Config.Runtime.DBDir
		if strings.TrimSpace(root) == "" {
			root = s.DataDir
		}
		database.URL = (&url.URL{Scheme: "file", Path: filepath.Join(root, "server.db")}).String()
	}
	candidate := config.Default()
	candidate.Server.Database = database
	if err := candidate.ValidateDatabase(); err != nil {
		writeAdminDatabaseValidationError(w, r, err)
		return
	}
	if err := store.TestDatabaseConnection(r.Context(), candidate.Server.Database); err != nil {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": "server.database.connection"})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func decodeAdminDatabaseSettings(w http.ResponseWriter, r *http.Request) (adminDatabaseSettingsInput, bool) {
	var input adminDatabaseSettingsInput
	if err := decodeSetupJSON(w, r, &input); err != nil {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": "server.database"})
		return input, false
	}
	for key, present := range map[string]bool{
		"driver": input.Driver != nil, "url": input.URL != nil, "host": input.Host != nil,
		"port": input.Port != nil, "name": input.Name != nil, "username": input.Username != nil,
		"sslmode": input.SSLMode != nil,
	} {
		if !present {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": "server.database." + key})
			return input, false
		}
	}
	return input, true
}

func applyAdminDatabaseSettings(current config.Database, input adminDatabaseSettingsInput) (config.Database, error) {
	updated := current
	updated.Driver = strings.ToLower(strings.TrimSpace(*input.Driver))
	updated.URL = strings.TrimSpace(*input.URL)
	updated.Host = strings.TrimSpace(*input.Host)
	updated.Port = *input.Port
	updated.Name = strings.TrimSpace(*input.Name)
	updated.Username = strings.TrimSpace(*input.Username)
	updated.SSLMode = strings.ToLower(strings.TrimSpace(*input.SSLMode))
	var err error
	updated.Password, err = mergeAdminDatabaseSecret(updated.Password, input.Password)
	if err != nil {
		return config.Database{}, err
	}
	updated.Token, err = mergeAdminDatabaseSecret(updated.Token, input.Token)
	if err != nil {
		return config.Database{}, err
	}
	return updated, nil
}

func mergeAdminDatabaseSecret(current string, raw json.RawMessage) (string, error) {
	if len(raw) == 0 {
		return current, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return "", nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", err
	}
	if value == "" {
		return current, nil
	}
	return value, nil
}

func writeAdminDatabaseValidationError(w http.ResponseWriter, r *http.Request, err error) {
	message := strings.ToLower(err.Error())
	key := "server.database"
	for _, field := range []string{"driver", "url", "host", "port", "name", "username", "password", "token", "sslmode"} {
		if strings.Contains(message, field) {
			key = "server.database." + field
			break
		}
	}
	writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": localizedHTTPMessage(r, http.StatusUnprocessableEntity), "key": key})
}

func adminDatabaseUpdatedKeys(input adminDatabaseSettingsInput) []string {
	keys := []string{"server.database.driver", "server.database.url", "server.database.host", "server.database.port", "server.database.name", "server.database.username", "server.database.sslmode"}
	if len(input.Password) > 0 {
		keys = append(keys, "server.database.password")
	}
	if len(input.Token) > 0 {
		keys = append(keys, "server.database.token")
	}
	sort.Strings(keys)
	return keys
}
