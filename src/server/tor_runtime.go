package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/swagger"
	"github.com/casapps/casspeed/src/tor"
	"github.com/go-chi/chi/v5"
)

type torCircuitContextKey struct{}

func (s *Server) startTorManager(configDir, dataDir, logDir string, configured config.TorConfig) error {
	runtimeConfig := s.torRuntimeConfig(configDir, dataDir, logDir, configured)
	manager := tor.NewManager(context.Background(), runtimeConfig, func(state tor.State) {
		s.overlayMu.Lock()
		s.torState = state
		startBackend := state.Running && s.torHTTP == nil
		manager := s.torManager
		s.overlayMu.Unlock()
		if startBackend && manager != nil {
			listener := manager.Listener()
			if listener != nil {
				_ = s.serveTorBackend(listener)
			}
		}
	})
	s.overlayMu.Lock()
	s.torManager = manager
	s.torVanity = tor.NewVanityManager(dataDir)
	s.torState = manager.State()
	s.overlayMu.Unlock()
	if s.ContactHandler != nil {
		s.ContactHandler.SetCaptchaHTTPClient(manager.GetHTTPClient(configured.UseNetwork))
	}
	return manager.Start()
}

func (s *Server) registerTorRoutes() {
	adminPath := configuredAdminPath(s.Config)
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodGet, Kind: "page", Path: "/server/{adminPath}/network/tor", RuntimePath: "/server/" + adminPath + "/network/tor",
		Summary: "Read Tor network status and settings", Auth: "operator", OperatorOnly: true,
	}, s.AdminHandler.RequireAuth(s.handleTorAdminPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/tor", RuntimePath: "/server/" + adminPath + "/network/tor",
		Summary: "Update Tor network settings", Auth: "operator", OperatorOnly: true, Listed: false,
	}, s.AdminHandler.RequireAuth(s.handleTorAdminPage))
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/tor/vanity", RuntimePath: "/server/" + adminPath + "/network/tor/vanity",
		Summary: "Create Tor vanity address", Auth: "operator", OperatorOnly: true, Listed: false,
	}, s.AdminHandler.RequireAuth(s.handleTorVanityPageAction))
	s.routeRegistry.Mount(s.Router, swagger.Route{
		Method: http.MethodPost, Kind: "page", Path: "/server/{adminPath}/network/tor/import", RuntimePath: "/server/" + adminPath + "/network/tor/import",
		Summary: "Import Tor vanity address", Auth: "operator", OperatorOnly: true, Listed: false,
	}, s.AdminHandler.RequireAuth(s.handleTorVanityImport))
}

func (s *Server) registerTorAPIRoutes(router chi.Router) {
	adminPath := configuredAdminPath(s.Config)
	basePath := "/server/" + adminPath + "/network/tor"
	for _, route := range []struct {
		method  string
		path    string
		handler http.HandlerFunc
	}{
		{http.MethodGet, basePath, s.requireOperatorAPI(s.handleTorAdminAPI)},
		{http.MethodPatch, basePath, s.requireOperatorAPI(s.handleTorAdminAPI)},
		{http.MethodPost, basePath + "/validate", s.requireOperatorAPI(s.handleTorAdminValidate)},
		{http.MethodPost, basePath + "/regenerate", s.requireOperatorAPI(s.handleTorAdminAction)},
		{http.MethodPost, basePath + "/restart", s.requireOperatorAPI(s.handleTorAdminAction)},
		{http.MethodGet, basePath + "/vanity", s.requireOperatorAPI(s.handleTorVanityAPI)},
		{http.MethodPost, basePath + "/vanity", s.requireOperatorAPI(s.handleTorVanityAPI)},
		{http.MethodDelete, basePath + "/vanity", s.requireOperatorAPI(s.handleTorVanityAPI)},
		{http.MethodPost, basePath + "/vanity/apply", s.requireOperatorAPI(s.handleTorVanityApply)},
		{http.MethodPost, basePath + "/import", s.requireOperatorAPI(s.handleTorVanityImport)},
	} {
		s.routeRegistry.MountOperation(router, route.method, route.path, route.handler)
	}
}

// ReloadTorConfig applies file-based Tor changes without interrupting the main server.
func (s *Server) ReloadTorConfig(configured config.TorConfig) error {
	s.overlayMu.RLock()
	manager := s.torManager
	s.overlayMu.RUnlock()
	if manager == nil {
		return nil
	}
	return manager.UpdateConfig(s.torRuntimeConfig(filepath.Dir(s.ConfigPath), s.DataDir, s.LogDir, configured))
}

// ApplyConfigReload applies hot-reloadable values and returns settings that need a restart.
func (s *Server) ApplyConfigReload(next *config.Config) ([]string, error) {
	if next == nil || s == nil {
		return nil, errors.New("configuration is unavailable")
	}
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	s.configMu.RLock()
	currentConfig := s.Config
	s.configMu.RUnlock()
	if currentConfig == nil {
		return nil, errors.New("configuration is unavailable")
	}
	var loadedSecrets *config.Secrets
	if next.Runtime.SecretsUnreadable {
		preserveExternalAuthSecrets(currentConfig, next)
	} else {
		secrets, err := config.ReadSecrets(s.SecretsPath)
		if err != nil {
			return nil, fmt.Errorf("read secrets during configuration reload: %w", err)
		}
		if secrets.SecretsUnreadable {
			next.Runtime.SecretsUnreadable = true
			preserveExternalAuthSecrets(currentConfig, next)
		} else if secrets.SecretsFilePresent {
			key := s.currentEncryptionKey()
			if len(key) != 32 {
				key = secrets.EncryptionKey
			}
			if err := config.LoadExternalAuthSecrets(next, s.SecretsPath, key); err != nil {
				return nil, fmt.Errorf("reload external authentication secrets: %w", err)
			}
			credentials, err := config.LoadEncryptedACMEDNSCredentials(s.SecretsPath, key)
			if err != nil {
				return nil, fmt.Errorf("reload DNS credentials: %w", err)
			}
			next.Server.SSL.LetsEncrypt.DNSCredentials = credentials
			loadedSecrets = secrets
		} else {
			preserveExternalAuthSecrets(currentConfig, next)
		}
	}
	next.Data.CVE.APIKey = ""
	defer s.invalidateHealthSnapshot()
	s.configMu.Lock()
	defer s.configMu.Unlock()
	current := s.Config
	old := *current
	secretsUnreadable := next.Runtime.SecretsUnreadable
	generatedWebhookSecrets := append([]string(nil), next.Runtime.GeneratedWebhookSecrets...)
	reloadHTTPTimeouts := old.Server.Limits.ReadTimeout != next.Server.Limits.ReadTimeout || old.Server.Limits.WriteTimeout != next.Server.Limits.WriteTimeout || old.Server.Limits.IdleTimeout != next.Server.Limits.IdleTimeout
	restartRequired := make([]string, 0, 8)
	markRestart := func(name string, changed bool) {
		if changed {
			restartRequired = append(restartRequired, name)
		}
	}
	markRestart("server.port", !reflect.DeepEqual(old.Server.Port, next.Server.Port))
	markRestart("server.address", old.Server.Address != next.Server.Address)
	markRestart("server.daemonize", old.Server.Daemonize != next.Server.Daemonize)
	markRestart("server.pidfile", old.Server.PIDFile != next.Server.PIDFile)
	markRestart("server.database", !reflect.DeepEqual(old.Server.Database, next.Server.Database))
	markRestart("server.ssl", old.Server.SSL.Enabled != next.Server.SSL.Enabled || old.Server.SSL.Cert != next.Server.SSL.Cert || old.Server.SSL.Key != next.Server.SSL.Key || old.Server.SSL.MinVersion != next.Server.SSL.MinVersion)
	if s.restartBaseline == nil {
		s.restartBaseline = restartRequiredSettings(&old)
	}
	requestedSettings := restartRequiredSettings(next)
	currentSettings := restartRequiredSettings(&old)
	for _, key := range []string{"server.port", "server.address", "server.daemonize", "server.pidfile", "server.ssl.*", "server.database.*"} {
		marker := "pending:" + key
		if requestedSettings[key] == currentSettings[key] {
			delete(s.restartBaseline, marker)
		} else {
			s.restartBaseline[marker] = requestedSettings[key]
		}
	}

	next.Runtime = old.Runtime
	next.Runtime.SecretsUnreadable = secretsUnreadable
	next.Runtime.GeneratedWebhookSecrets = generatedWebhookSecrets
	if secretsUnreadable {
		next.Server.Backup.Encryption.Password = currentConfig.Server.Backup.Encryption.Password
		next.Server.Backup.Encryption.PasswordUnreadable = currentConfig.Server.Backup.Encryption.PasswordUnreadable
		next.Server.Backup.Encryption.Enabled = currentConfig.Server.Backup.Encryption.Enabled
		next.Server.SSL.LetsEncrypt.DNSCredentials = currentConfig.Server.SSL.LetsEncrypt.DNSCredentials
	}
	next.Server.Port = old.Server.Port
	next.Server.Address = old.Server.Address
	next.Server.Daemonize = old.Server.Daemonize
	next.Server.PIDFile = old.Server.PIDFile
	next.Server.Database = old.Server.Database
	next.Server.SSL.Enabled = old.Server.SSL.Enabled
	next.Server.SSL.Cert = old.Server.SSL.Cert
	next.Server.SSL.Key = old.Server.SSL.Key
	next.Server.SSL.MinVersion = old.Server.SSL.MinVersion
	if !reflect.DeepEqual(old.Server.Tor, next.Server.Tor) {
		if err := s.ReloadTorConfig(next.Server.Tor); err != nil {
			next.Server.Tor = old.Server.Tor
			*current = *next
			return restartRequired, err
		}
	}
	*current = *next
	if !reflect.DeepEqual(old.Server.Auth.SAML, current.Server.Auth.SAML) {
		s.invalidateAllSAMLServiceProviders()
	}
	s.auditGeneratedWebhookSecrets(current)
	if reloadHTTPTimeouts {
		go s.reloadHTTPTimeouts()
	}
	if s.SecurityKeypair != nil {
		s.SecurityKeypair.SetKeyservers(current.Web.Security.Keyservers)
	}
	if s.Router != nil && (old.Server.AdminPath != current.Server.AdminPath || old.Server.APIVersion != current.Server.APIVersion || !reflect.DeepEqual(old.Server.Auth.OIDC, current.Server.Auth.OIDC) || !reflect.DeepEqual(old.Server.Auth.LDAP, current.Server.Auth.LDAP) || !reflect.DeepEqual(old.Server.Auth.SAML, current.Server.Auth.SAML)) {
		router, registry := s.buildRouterForConfig(current)
		if router == nil || registry == nil {
			*current = old
			return restartRequired, errors.New("could not rebuild server routes for configuration")
		}
		s.Router, s.routeRegistry = router, registry
	}
	if retentionStore, ok := s.Store.(interface{ SetAdminNotificationRetentionDays(int) }); ok {
		retentionStore.SetAdminNotificationRetentionDays(current.Server.Notifications.RetentionDays)
	}
	if loadedSecrets != nil {
		current.Data.CVE.APIKey = ""
		if loadedSecrets.ServerToken != "" {
			s.operatorTokenMu.Lock()
			wasInvalid := s.operatorTokenInvalid
			s.operatorTokenHash = sha256.Sum256([]byte(loadedSecrets.ServerToken))
			s.operatorTokenInvalid = loadedSecrets.ServerTokenInvalid
			s.operatorTokenMu.Unlock()
			if loadedSecrets.ServerTokenInvalid && !wasInvalid && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("invalid configuration value server.token; operator authentication is disabled")
			}
		}
		if len(s.currentEncryptionKey()) != 32 && len(loadedSecrets.EncryptionKey) == 32 {
			s.encryptionKeyMu.Lock()
			s.encryptionKey = append([]byte(nil), loadedSecrets.EncryptionKey...)
			s.encryptionKeyMu.Unlock()
			if s.SecurityReports != nil {
				s.SecurityReports.SetEncryptionKeys(loadedSecrets.EncryptionKey, nil, time.Time{})
			}
		} else if len(loadedSecrets.EncryptionKey) == 32 && !bytes.Equal(s.currentEncryptionKey(), loadedSecrets.EncryptionKey) {
			restartRequired = append(restartRequired, "server.security.encryption_key")
		}
		if loadedSecrets.MetricsTokens != nil {
			s.metricsTokenMu.Lock()
			if s.metricsTokenHashes == nil {
				s.metricsTokenHashes = make(map[string][32]byte)
			}
			for service, token := range loadedSecrets.MetricsTokens {
				if token != "" {
					s.metricsTokenHashes[service] = sha256.Sum256([]byte(token))
				}
			}
			s.metricsTokenMu.Unlock()
		}
		s.nvdAPIKeyMu.Lock()
		s.nvdAPIKey = loadedSecrets.NVDAPIKey
		s.nvdAPIKeyMu.Unlock()
		current.Server.Backup.Encryption.Password = loadedSecrets.BackupEncryptionPassword
		current.Server.Backup.Encryption.PasswordUnreadable = loadedSecrets.BackupPasswordUnreadable
		current.Server.Backup.Encryption.Enabled = loadedSecrets.BackupEncryptionPassword != "" || loadedSecrets.BackupPasswordUnreadable
	}
	if !reflect.DeepEqual(old.Server.Notifications.Email, current.Server.Notifications.Email) {
		mail := current.Server.Notifications.Email
		s.EmailService = serviceFromEmailConfig(mail.SMTP, mail.From, current.Server.FQDN)
		go s.probeEmailTransport()
		if s.ContactHandler != nil {
			delivery := s.EmailService
			if delivery == nil {
				s.ContactHandler.SetDelivery(nil)
			} else {
				s.ContactHandler.SetDelivery(func(_ string, to, replyTo, subject, body string) error {
					return delivery.SendMessage(to, replyTo, subject, body)
				})
			}
		}
	}
	return restartRequired, nil
}

func preserveExternalAuthSecrets(current, next *config.Config) {
	if current == nil || next == nil {
		return
	}
	for index := range next.Server.Auth.OIDC.Providers {
		for _, previous := range current.Server.Auth.OIDC.Providers {
			if next.Server.Auth.OIDC.Providers[index].Name == previous.Name {
				next.Server.Auth.OIDC.Providers[index].ClientSecret = previous.ClientSecret
				break
			}
		}
	}
	for index := range next.Server.Auth.LDAP.Providers {
		for _, previous := range current.Server.Auth.LDAP.Providers {
			if next.Server.Auth.LDAP.Providers[index].Name == previous.Name {
				next.Server.Auth.LDAP.Providers[index].BindPassword = previous.BindPassword
				break
			}
		}
	}
	for index := range next.Server.Auth.SAML.Providers {
		for _, previous := range current.Server.Auth.SAML.Providers {
			if next.Server.Auth.SAML.Providers[index].Name == previous.Name {
				next.Server.Auth.SAML.Providers[index].SPPrivateKeyPEM = previous.SPPrivateKeyPEM
				break
			}
		}
	}
}

func (s *Server) serveTorBackend(listener net.Listener) error {
	if listener == nil {
		return errors.New("tor backend listener is nil")
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.overlayMu.RLock()
			manager := s.torManager
			s.overlayMu.RUnlock()
			if manager == nil || !sameOverlayHost(r.Host, manager.OnionAddress()) {
				http.Error(w, "Misdirected request", http.StatusMisdirectedRequest)
				return
			}
			ctx := context.WithValue(r.Context(), overlayRequestKey{}, "tor")
			circuitID := torCircuitIDFromRequest(r)
			if circuitID == "" {
				r.RemoteAddr = "tor"
			} else {
				r.RemoteAddr = "tor:" + circuitID
			}
			s.serveCurrentRouter(w, r.WithContext(ctx))
		}),
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if circuit := tor.CircuitIDFromConn(conn); circuit != "" {
				return context.WithValue(ctx, torCircuitContextKey{}, circuit)
			}
			return ctx
		},
		ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	s.overlayMu.Lock()
	s.torHTTP = server
	s.overlayMu.Unlock()
	go func() {
		err := server.Serve(listener)
		s.overlayMu.Lock()
		if s.torHTTP == server {
			s.torHTTP = nil
		}
		s.overlayMu.Unlock()
		if err != nil && !errors.Is(err, http.ErrServerClosed) && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("Tor backend listener stopped: %v", err)
		}
	}()
	return nil
}

func (s *Server) currentTorState() tor.State {
	s.overlayMu.RLock()
	manager, state := s.torManager, s.torState
	s.overlayMu.RUnlock()
	if manager != nil {
		state = manager.State()
	}
	return state
}

func (s *Server) torHealth() healthTor {
	state := s.currentTorState()
	s.configMu.RLock()
	expose := s.Config != nil && s.Config.Server.Tor.Expose
	s.configMu.RUnlock()
	hostname := ""
	if expose {
		hostname = state.Hostname
	}
	return healthTor{Enabled: state.Enabled, Running: state.Running, Status: state.Status, Hostname: hostname}
}

func (s *Server) handleTorAdminAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		state := s.currentTorState()
		uptime := int64(0)
		if !state.StartedAt.IsZero() && state.Running {
			uptime = int64(time.Since(state.StartedAt).Seconds())
		}
		s.configMu.RLock()
		configured := s.Config.Server.Tor
		s.configMu.RUnlock()
		w.Header().Set("Cache-Control", "no-store")
		status := state.Status
		if status == "healthy" {
			status = "connected"
		}
		writeUserJSON(w, http.StatusOK, model.TorStatusEnvelope{OK: true, Data: model.TorStatusData{
			Status: model.TorRuntimeStatus{State: status, BinaryPath: state.Binary, BinaryVersion: state.Version, OnionAddress: state.Hostname, UptimeSeconds: uptime, CircuitsActive: state.CircuitsActive},
			Config: torSettingsView(configured),
		}})
	case http.MethodPatch:
		var candidate config.TorConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&candidate); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_config", nil)})
			return
		}
		if err := s.validateTorAdminConfig(candidate); err != nil {
			validation := torValidationEnvelope(err)
			writeUserJSON(w, http.StatusOK, model.TorSettingsPatchEnvelope{OK: true, Data: model.TorSettingsPatchData{Valid: &validation.Data.Valid, Errors: validation.Data.Errors}})
			return
		}
		if err := s.updateTorAdminConfig(candidate); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_apply", nil)})
			return
		}
		success := true
		writeUserJSON(w, http.StatusOK, model.TorSettingsPatchEnvelope{OK: true, Data: model.TorSettingsPatchData{
			Success: &success, Message: "Configuration saved. Tor restarting...", Status: &model.TorSettingsUpdateStatus{State: "restarting"},
		}})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": overlayAdminText(r, "common.method_not_allowed", nil)})
	}
}

func torSettingsView(configured config.TorConfig) model.TorSettingsView {
	return model.TorSettingsView{
		UseNetwork: configured.UseNetwork, AllowUserPreference: configured.AllowUserPreference,
		MaxCircuits: configured.MaxCircuits, CircuitTimeout: configured.CircuitTimeout,
		BootstrapTimeout: configured.BootstrapTimeout, SafeLogging: configured.SafeLogging,
		MaxStreamsPerCircuit:      configured.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: configured.CloseCircuitOnStreamLimit,
		BandwidthRate:             configured.BandwidthRate, BandwidthBurst: configured.BandwidthBurst,
		NumIntroPoints: configured.NumIntroPoints, VirtualPort: configured.VirtualPort,
	}
}

func torValidationEnvelope(err error) model.TorValidationEnvelope {
	if err == nil {
		return model.TorValidationEnvelope{OK: true, Data: model.TorValidationData{Valid: true, Errors: []model.TorValidationError{}}}
	}
	validationErrors := make([]model.TorValidationError, 0)
	for _, validationError := range strings.Split(err.Error(), "\n") {
		field, message := "config", "Tor configuration is invalid"
		switch {
		case strings.Contains(validationError, "max circuits"):
			field, message = "max_circuits", "Must be between 1 and 128"
		case strings.Contains(validationError, "bandwidth burst must"):
			field, message = "bandwidth_burst", "Must be greater than or equal to bandwidth_rate"
		case strings.Contains(validationError, "circuit timeout"):
			field, message = "circuit_timeout", "Must be between 10 and 300 seconds"
		case strings.Contains(validationError, "bootstrap timeout"):
			field, message = "bootstrap_timeout", "Must be between 30 and 600 seconds"
		case strings.Contains(validationError, "startup timeout"):
			field, message = "startup_timeout", "Must be between 10 and 300 seconds"
		case strings.Contains(validationError, "intro points"):
			field, message = "num_intro_points", "Must be between 3 and 10"
		case strings.Contains(validationError, "streams"):
			field, message = "max_streams_per_circuit", "Must be between 10 and 500"
		case strings.Contains(validationError, "virtual port"):
			field, message = "virtual_port", "Must be between 1 and 65535"
		case strings.Contains(validationError, "bandwidth rate"):
			field, message = "bandwidth_rate", "Enter a valid bandwidth value"
		case strings.Contains(validationError, "bandwidth burst"):
			field, message = "bandwidth_burst", "Enter a valid bandwidth value"
		case strings.Contains(validationError, "monthly Tor bandwidth"):
			field, message = "max_monthly_bandwidth", "Enter a number with GB or TB, or unlimited"
		case strings.Contains(validationError, "contact email"):
			field, message = "contact_email", "Enter a valid email address"
		case strings.Contains(validationError, "configured Tor binary"):
			field, message = "binary", "Tor binary must exist and be executable"
		case strings.Contains(validationError, "application directories"):
			field, message = "config", "Tor application directories are required"
		}
		validationErrors = append(validationErrors, model.TorValidationError{Field: field, Message: message})
	}
	return model.TorValidationEnvelope{OK: true, Data: model.TorValidationData{Valid: false, Errors: validationErrors}}
}

func (s *Server) torRuntimeConfig(configDir, dataDir, logDir string, configured config.TorConfig) tor.Config {
	return tor.Config{Enabled: true, TorBinary: configured.Binary, ConfigDir: configDir, DataDir: dataDir, LogDir: logDir,
		StartupTimeout: time.Duration(configured.StartupTimeout) * time.Second, BootstrapTimeout: time.Duration(configured.BootstrapTimeout) * time.Second,
		VirtualPort: configured.VirtualPort, MaxCircuits: configured.MaxCircuits, CircuitTimeout: configured.CircuitTimeout,
		SafeLogging: configured.SafeLogging, MaxStreamsPerCircuit: configured.MaxStreamsPerCircuit,
		CloseCircuitOnStreamLimit: configured.CloseCircuitOnStreamLimit, BandwidthRate: configured.BandwidthRate,
		BandwidthBurst: configured.BandwidthBurst, MaxMonthlyBandwidth: configured.MaxMonthlyBandwidth,
		NumIntroPoints: configured.NumIntroPoints, ContactEmail: configured.ContactEmail,
		UseNetwork: configured.UseNetwork, AllowUserPreference: configured.AllowUserPreference}
}

func (s *Server) handleTorAdminValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": overlayAdminText(r, "common.method_not_allowed", nil)})
		return
	}
	var candidate config.TorConfig
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&candidate); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_config", nil)})
		return
	}
	if err := s.validateTorAdminConfig(candidate); err != nil {
		writeUserJSON(w, http.StatusOK, torValidationEnvelope(err))
		return
	}
	writeUserJSON(w, http.StatusOK, model.TorValidationEnvelope{OK: true, Data: model.TorValidationData{Valid: true, Errors: []model.TorValidationError{}}})
}

func (s *Server) handleTorAdminAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": overlayAdminText(r, "common.method_not_allowed", nil)})
		return
	}
	s.overlayMu.RLock()
	manager := s.torManager
	s.overlayMu.RUnlock()
	if manager == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_unavailable", nil)})
		return
	}
	switch r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:] {
	case "restart":
		if err := manager.Restart(); err != nil {
			writeUserJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_restart", nil)})
			return
		}
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "state": "starting"})
	case "regenerate":
		go func() {
			if _, err := manager.RegenerateAddress(); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("Tor address regeneration failed: %v", err)
			}
		}()
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "state": "starting"})
	default:
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": overlayAdminText(r, "tor.error_action", nil)})
	}
}

func (s *Server) validateTorAdminConfig(candidate config.TorConfig) error {
	return tor.ValidateConfig(s.torRuntimeConfig(filepath.Dir(s.ConfigPath), s.DataDir, s.LogDir, candidate))
}

func (s *Server) updateTorAdminConfig(candidate config.TorConfig) error {
	s.configMu.Lock()
	previous := s.Config.Server.Tor
	s.Config.Server.Tor = candidate
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Tor = previous
		s.configMu.Unlock()
		return err
	}
	s.configMu.Unlock()
	s.overlayMu.RLock()
	manager := s.torManager
	s.overlayMu.RUnlock()
	if manager != nil {
		if err := manager.UpdateConfig(s.torRuntimeConfig(filepath.Dir(s.ConfigPath), s.DataDir, s.LogDir, candidate)); err != nil {
			s.configMu.Lock()
			s.Config.Server.Tor = previous
			_ = config.Save(s.Config, s.ConfigPath)
			s.configMu.Unlock()
			return err
		}
	}
	return nil
}

func torCircuitIDFromRequest(r *http.Request) string {
	value, _ := r.Context().Value(torCircuitContextKey{}).(string)
	return strings.TrimSpace(value)
}

func requestRateIdentity(r *http.Request) string {
	switch overlayRequestKind(r) {
	case "tor":
		if circuit := torCircuitIDFromRequest(r); circuit != "" {
			return "tor:" + circuit
		}
		return "tor"
	case "i2p":
		return "i2p"
	default:
		return "ip:" + peerIP(r.RemoteAddr)
	}
}
