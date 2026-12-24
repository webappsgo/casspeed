package server

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/supatype/saml"
)

type cachedSAMLServiceProvider struct {
	fingerprint [32]byte
	provider    *externalSAMLServiceProvider
}

func (s *Server) samlProvider(name string) (config.SAMLProviderConfig, bool) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.Config == nil || !s.Config.Server.Auth.SAML.Enabled {
		return config.SAMLProviderConfig{}, false
	}
	for _, provider := range s.Config.Server.Auth.SAML.Providers {
		if provider.Name == name && provider.Enabled {
			return provider, true
		}
	}
	return config.SAMLProviderConfig{}, false
}

func (s *Server) newSAMLServiceProvider(ctx context.Context, provider config.SAMLProviderConfig) (*externalSAMLServiceProvider, error) {
	if err := s.hydrateExternalProviderSecret("saml", &provider); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(provider)
	if err != nil {
		return nil, err
	}
	fingerprint := sha256.Sum256(encoded)
	s.samlServiceMu.Lock()
	defer s.samlServiceMu.Unlock()
	if s.samlServices == nil {
		s.samlServices = make(map[string]cachedSAMLServiceProvider)
	}
	if cached, ok := s.samlServices[provider.Name]; ok && cached.fingerprint == fingerprint && cached.provider != nil {
		return cached.provider, nil
	}
	serviceProvider, err := newExternalSAMLServiceProvider(ctx, provider, nil, externalSAMLReplayCache)
	if err != nil {
		delete(s.samlServices, provider.Name)
		return nil, err
	}
	s.samlServices[provider.Name] = cachedSAMLServiceProvider{fingerprint: fingerprint, provider: serviceProvider}
	return serviceProvider, nil
}

func (s *Server) invalidateSAMLServiceProvider(name string) {
	if s == nil {
		return
	}
	s.samlServiceMu.Lock()
	delete(s.samlServices, name)
	s.samlServiceMu.Unlock()
}

func (s *Server) invalidateAllSAMLServiceProviders() {
	if s == nil {
		return
	}
	s.samlServiceMu.Lock()
	s.samlServices = make(map[string]cachedSAMLServiceProvider)
	s.samlServiceMu.Unlock()
}

func (s *Server) initializeSAMLProviders(ctx context.Context) {
	if s == nil || s.Config == nil || s.Config.Runtime.SecretsUnreadable || !s.Config.Server.Auth.SAML.Enabled {
		return
	}
	s.recoverSAMLProviderRotations(ctx)
	s.configMu.RLock()
	providers := append([]config.SAMLProviderConfig(nil), s.Config.Server.Auth.SAML.Providers...)
	s.configMu.RUnlock()
	for _, provider := range providers {
		if !provider.Enabled {
			continue
		}
		zeroConfigCertificate := provider.SPCertPath == "" && provider.SPKeyPath == ""
		if (provider.AutoGenerateCert || zeroConfigCertificate) && strings.TrimSpace(provider.SPPrivateKeyPEM) == "" && provider.SPKeyPath == "" {
			stored, err := s.ensureSAMLProviderKeypair(provider.Name)
			if err != nil {
				s.logSAMLProviderStartupFailure(provider.Name, err)
				continue
			}
			provider = *stored
		}
		if err := s.ensureSAMLProviderCertificateConfig(provider); err != nil {
			s.logSAMLProviderStartupFailure(provider.Name, err)
			continue
		}
		if _, err := s.newSAMLServiceProvider(ctx, provider); err != nil {
			s.logSAMLProviderStartupFailure(provider.Name, err)
		}
	}
}

func (s *Server) ensureSAMLProviderCertificateConfig(provider config.SAMLProviderConfig) error {
	if !provider.AutoGenerateCert || provider.SPCertificatePEM != "" {
		return nil
	}
	path := provider.SPCertPath
	if path == "" {
		path = s.samlManagedCertificatePath(provider.Name)
	}
	certificatePEM, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read generated SAML certificate for configuration migration: %w", err)
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if s.Config == nil || s.ConfigPath == "" {
		return fmt.Errorf("SAML configuration is unavailable")
	}
	for i := range s.Config.Server.Auth.SAML.Providers {
		current := &s.Config.Server.Auth.SAML.Providers[i]
		if current.Name != provider.Name || current.SPCertificatePEM != "" {
			continue
		}
		previous := *current
		current.SPCertificatePEM = string(certificatePEM)
		if current.SPCertPath == "" {
			current.SPCertPath = path
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			*current = previous
			return err
		}
		s.invalidateSAMLServiceProvider(provider.Name)
		return nil
	}
	return nil
}

func (s *Server) ensureSAMLProviderKeypair(name string) (*config.SAMLProviderConfig, error) {
	if s == nil || s.ConfigPath == "" || len(s.currentEncryptionKey()) != 32 || !externalProviderNamePattern.MatchString(name) {
		return nil, fmt.Errorf("SAML key storage is unavailable")
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	if s.Config == nil || s.Config.Runtime.SecretsUnreadable {
		return nil, fmt.Errorf("SAML secrets are unavailable")
	}
	index := -1
	for i := range s.Config.Server.Auth.SAML.Providers {
		if s.Config.Server.Auth.SAML.Providers[i].Name == name {
			index = i
			break
		}
	}
	if index < 0 || !s.Config.Server.Auth.SAML.Providers[index].Enabled {
		return nil, fmt.Errorf("SAML provider is unavailable")
	}
	provider := s.Config.Server.Auth.SAML.Providers[index]
	secretPath := config.ExternalAuthSecretsPath(s.ConfigPath)
	oldSecret, err := config.ReadExternalAuthSecretsWithFallback(secretPath, s.currentEncryptionKey(), s.previousEncryptionKeyForRead(), "saml", name, providerSecretField("saml"))
	if err != nil {
		return nil, err
	}
	if oldSecret != "" {
		provider.SPPrivateKeyPEM = oldSecret
		s.Config.Server.Auth.SAML.Providers[index].SPPrivateKeyPEM = oldSecret
		return &provider, nil
	}
	if provider.SPPrivateKeyPEM != "" {
		return &provider, nil
	}
	if provider.SPKeyPath != "" || (provider.SPCertPath != "" && provider.SPCertPath != s.samlManagedCertificatePath(name)) {
		return nil, fmt.Errorf("operator-supplied SAML keypair is incomplete")
	}
	certificatePath := s.samlManagedCertificatePath(name)
	if _, err := os.Lstat(certificatePath); err == nil {
		return nil, fmt.Errorf("managed SAML certificate exists without its private key")
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	certificatePEM, privateKeyPEM, err := generateExternalSAMLKeypair(time.Now().UTC(), samlCertificateValidity(provider.CertExpiryDays))
	if err != nil {
		return nil, err
	}
	provider.SPPrivateKeyPEM = string(privateKeyPEM)
	provider.SPCertificatePEM = string(certificatePEM)
	provider.SPCertPath = certificatePath
	provider.SPKeyPath = ""
	provider.AutoGenerateCert = true
	provider.CertExpiryDays = samlCertificateDays(provider.CertExpiryDays)
	if _, _, err := loadExternalSAMLKeypair(provider, certificatePEM); err != nil {
		return nil, err
	}
	previous := s.Config.Server.Auth.SAML.Providers[index]
	if err := writeSAMLManagedCertificate(certificatePath, certificatePEM); err != nil {
		return nil, err
	}
	s.Config.Server.Auth.SAML.Providers[index] = provider
	rollback := func() {
		s.Config.Server.Auth.SAML.Providers[index] = previous
		_ = config.UpdateExternalAuthSecrets(secretPath, s.currentEncryptionKey(), "saml", name, providerSecretField("saml"), oldSecret)
		removeSAMLManagedCertificate(certificatePath)
	}
	if err := config.UpdateExternalAuthSecrets(secretPath, s.currentEncryptionKey(), "saml", name, providerSecretField("saml"), string(privateKeyPEM)); err != nil {
		rollback()
		return nil, err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		rollback()
		return nil, err
	}
	return &provider, nil
}

func (s *Server) logSAMLProviderStartupFailure(name string, err error) {
	if s != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("SAML provider %s is unavailable: %v", name, err)
	}
}

func (s *Server) handleSAMLLoginStart(w http.ResponseWriter, r *http.Request, providerName string, apiMode bool) {
	providerConfig, ok := s.samlProvider(providerName)
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusNotFound, apiMode)
		return
	}
	provider, err := s.newSAMLServiceProvider(r.Context(), providerConfig)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, apiMode)
		return
	}
	requestID, err := randomOIDCSecret()
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	redirect, samlRequestID, err := provider.begin(requestID)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, apiMode)
		return
	}
	requestCipher, err := s.encryptExternalOIDCValue(samlRequestID)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	modeCipher, err := s.encryptExternalOIDCValue(apiMode)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, apiMode)
		return
	}
	now := time.Now().UTC()
	tx := &model.ExternalAuthTransaction{RequestID: requestID, ProviderKind: "saml", ProviderName: providerName, State: requestID, NonceCiphertext: modeCipher, PKCEVerifierCiphertext: requestCipher, Status: model.ExternalAuthTransactionPending, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL)}
	if err := txStore.CreateExternalAuthTransaction(r.Context(), tx); err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	if apiMode {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"redirect_url": redirect, "request_id": requestID}})
		return
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request, providerName string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.renderExternalAuthFailure(w, r, http.StatusMethodNotAllowed, false)
		return
	}
	providerConfig, ok := s.samlProvider(providerName)
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusNotFound, false)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes))
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	request := r.Clone(r.Context())
	request.Body = io.NopCloser(bytes.NewReader(body))
	if err := request.ParseForm(); err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	relayState := strings.TrimSpace(request.Form.Get("RelayState"))
	var transaction *model.ExternalAuthTransaction
	var samlRequestIDs []string
	apiMode := false
	var txStore store.ExternalAuthTransactionStore
	if relayState != "" {
		if !validOIDCSecret(relayState) {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
		var ok bool
		txStore, ok = s.oidcTransactionStore()
		if !ok {
			s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
			return
		}
		transaction, err = txStore.GetExternalAuthTransaction(r.Context(), relayState, time.Now().UTC())
		if err != nil || transaction == nil || transaction.Status != model.ExternalAuthTransactionPending || transaction.ProviderKind != "saml" || transaction.ProviderName != providerName {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
		var requestID string
		if s.decryptExternalOIDCValue(transaction.PKCEVerifierCiphertext, &requestID) != nil || requestID == "" {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
		samlRequestIDs = []string{requestID}
		if s.decryptExternalOIDCValue(transaction.NonceCiphertext, &apiMode) != nil {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
	} else if !providerConfig.AllowIDPInitiated {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	provider, err := s.newSAMLServiceProvider(r.Context(), providerConfig)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	request.Body = io.NopCloser(bytes.NewReader(body))
	identity, err := provider.parseResponse(request, samlRequestIDs)
	if err != nil {
		reason := "assertion_invalid"
		if errors.Is(err, errSAMLExternalIDUnavailable) {
			reason = "external_id_unavailable"
		}
		s.auditSAMLLoginFailure(providerConfig.Name, r.RemoteAddr, reason)
		if transaction != nil && txStore != nil {
			_, _ = txStore.FailExternalAuthTransaction(r.Context(), transaction.RequestID, time.Now().UTC())
		}
		s.renderExternalAuthFailure(w, r, http.StatusUnauthorized, false)
		return
	}
	result, preauth, err := s.resolveExternalSAMLIdentity(r, providerConfig, identity)
	if err != nil {
		s.auditSAMLLoginFailure(providerConfig.Name, r.RemoteAddr, "identity_unavailable")
		if transaction != nil && txStore != nil {
			_, _ = txStore.FailExternalAuthTransaction(r.Context(), transaction.RequestID, time.Now().UTC())
		}
		s.renderExternalAuthFailure(w, r, http.StatusForbidden, false)
		return
	}
	if preauth != nil {
		preauth.RequestID = relayState
		preauth.State = relayState
		preauth.APIMode = apiMode
		if transaction == nil {
			if err := s.persistExternalPreAuth(r, preauth); err != nil {
				s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
				return
			}
		} else {
			ciphertext, err := s.encryptExternalOIDCValue(preauth)
			if err != nil {
				s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
				return
			}
			if stored, err := txStore.SetExternalAuthTransactionPreAuth(r.Context(), relayState, relayState, ciphertext, time.Now().UTC()); err != nil || !stored {
				s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
				return
			}
		}
		s.setExternalOIDCPreAuthCookie(w, r, preauth)
		http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
		return
	}
	if transaction != nil && txStore != nil {
		if err := s.completeExternalLoginTransaction(r, &externalOIDCPreAuth{RequestID: relayState, State: relayState}, result); err != nil {
			s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
			return
		}
	}
	s.auditSAMLLogin(providerConfig.Name, r.RemoteAddr, result)
	if !apiMode {
		s.issueExternalOIDCSession(w, r, result)
		return
	}
	s.renderExternalUsernameComplete(w, r)
}

func (s *Server) auditSAMLLoginFailure(provider, remoteAddr, reason string) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	entry, err := json.Marshal(map[string]string{"event": "saml.login_failed", "provider": provider, "ip": samlRemoteIP(remoteAddr), "reason": reason, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		s.Logger.Audit.Printf("%s\n", entry)
	}
}

func (s *Server) auditSAMLLogin(provider, remoteAddr string, result externalOIDCLoginResult) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	userID := result.UserID
	if result.IsAdmin {
		userID = strconv.Itoa(result.AdminID)
	}
	entry, err := json.Marshal(map[string]string{"event": "saml.login", "user_id": userID, "provider": provider, "ip": samlRemoteIP(remoteAddr), "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
	if err == nil {
		s.Logger.Audit.Printf("%s\n", entry)
	}
}

func samlRemoteIP(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func (s *Server) resolveExternalSAMLIdentity(r *http.Request, provider config.SAMLProviderConfig, identity *externalSAMLIdentity) (externalOIDCLoginResult, *externalOIDCPreAuth, error) {
	identities, ok := s.Store.(store.ExternalIdentityStore)
	if !ok || identity == nil || identity.ExternalID == "" {
		return externalOIDCLoginResult{}, nil, fmt.Errorf("external identity storage is unavailable")
	}
	source, now := "saml:"+provider.Name, time.Now().UTC()
	adminAccess := intersectsExact(identity.Groups, provider.AdminGroups)
	role := mapExternalOIDCRole(identity.Groups, provider.RoleMapping)
	admin, err := identities.GetAdminByExternalIdentity(r.Context(), source, identity.ExternalID)
	if err != nil {
		return externalOIDCLoginResult{}, nil, err
	}
	if admin != nil {
		if !admin.Enabled {
			return externalOIDCLoginResult{}, nil, fmt.Errorf("administrator is disabled")
		}
		if err := identities.UpdateAdminExternalSync(r.Context(), admin.ID, identity.Groups, now); err != nil {
			return externalOIDCLoginResult{}, nil, err
		}
		adminSAMLIdentity, supported := s.Store.(interface {
			UpdateAdminSAMLIdentity(context.Context, int, string, string) error
		})
		if !supported {
			return externalOIDCLoginResult{}, nil, fmt.Errorf("SAML identity storage is unavailable")
		}
		if err := adminSAMLIdentity.UpdateAdminSAMLIdentity(r.Context(), admin.ID, identity.NameID, identity.SessionIndex); err != nil {
			return externalOIDCLoginResult{}, nil, err
		}
		return externalOIDCLoginResult{Status: "authenticated", IsAdmin: true, AdminID: admin.ID, SAMLProvider: provider.Name, SAMLNameID: identity.NameID, SAMLSessionIndex: identity.SessionIndex}, nil, nil
	}
	user, err := identities.GetUserByExternalIdentity(r.Context(), source, identity.ExternalID)
	if err != nil {
		return externalOIDCLoginResult{}, nil, err
	}
	if user != nil {
		if user.Disabled || !user.Approved {
			return externalOIDCLoginResult{}, nil, fmt.Errorf("user is disabled or pending approval")
		}
		user.Groups, user.Role, user.LastSync = identity.Groups, role, &now
		if identity.Email != "" {
			user.Email = identity.Email
		}
		if identity.EmailVerified {
			user.EmailVerified = true
		}
		if identity.DisplayName != "" {
			user.DisplayName = identity.DisplayName
		}
		user.SAMLNameID, user.SAMLSessionIndex = identity.NameID, identity.SessionIndex
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			return externalOIDCLoginResult{}, nil, err
		}
		return externalOIDCLoginResult{Status: "authenticated", UserID: model.UserIDString(user.ID), SAMLProvider: provider.Name, SAMLNameID: identity.NameID, SAMLSessionIndex: identity.SessionIndex}, nil, nil
	}
	if !adminAccess && (s.Config == nil || !s.Config.Server.Users.Enabled || !provider.AutoRegister) {
		return externalOIDCLoginResult{}, nil, fmt.Errorf("external account is not provisioned")
	}
	candidate := normalizeExternalOIDCUsername(identity.Username)
	if candidate == "" {
		candidate = normalizeExternalOIDCUsername(identity.Email)
	}
	if candidate == "" {
		candidate = normalizeExternalOIDCUsername(identity.ExternalID)
	}
	if candidate == "" {
		candidate = "user"
	}
	preauth := &externalOIDCPreAuth{Kind: "saml", Provider: provider.Name, Source: source, ExternalID: identity.ExternalID, SAMLNameID: identity.NameID, SAMLSessionIndex: identity.SessionIndex, Username: candidate, Email: identity.Email, EmailValid: identity.EmailVerified, Name: identity.DisplayName, Groups: identity.Groups, Role: role, Admin: adminAccess}
	return externalOIDCLoginResult{}, preauth, nil
}

func (s *Server) handleSAMLLoginExchange(w http.ResponseWriter, r *http.Request, providerName string) {
	s.handleExternalAuthExchange(w, r, "saml", providerName)
}

func (s *Server) handleSAMLLogoutAPI(w http.ResponseWriter, r *http.Request, providerName string) {
	provider, ok := s.samlProvider(providerName)
	if !ok || !provider.SLOEnabled || r.Method != http.MethodPost {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	token, identity, valid := s.validateBearerToken(r.Context(), strings.TrimSpace(strings.TrimPrefix(header, "Bearer ")))
	if !valid || token == nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	var nameID, sessionIndex string
	if identity.Admin {
		adminID, err := strconv.Atoi(identity.ID)
		usernames, supported := s.Store.(store.AdminUsernameStore)
		if err != nil || !supported {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		username, err := usernames.GetAdminUsername(r.Context(), adminID)
		account, accountErr := s.Store.GetAdminByUsername(r.Context(), username)
		if err != nil || accountErr != nil || account == nil || account.Source != "saml:"+providerName {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		nameID = account.SAMLNameID
		sessionIndex = account.SAMLSessionIndex
		adminTokens, ok := s.Store.(store.AdminAPITokenStore)
		if !ok || token.ID == "operator" || strings.HasPrefix(token.ID, "admin-") {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		if err := adminTokens.DeleteAdminAPIToken(r.Context(), token.ID); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	} else {
		account, err := s.Store.GetUser(r.Context(), identity.UserID)
		if err != nil || account == nil || account.Source != "saml:"+providerName {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		nameID, sessionIndex = account.SAMLNameID, account.SAMLSessionIndex
		if err := s.Store.DeleteAPIToken(r.Context(), token.ID); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	}
	if provider.IDPSLOURL == "" || nameID == "" {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"logged_out": true}})
		return
	}
	redirect, err := s.startSAMLLogout(r, provider, nameID, sessionIndex, true)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"redirect_url": redirect}})
}

func (s *Server) handleSAMLLogoutPage(w http.ResponseWriter, r *http.Request, providerName string) {
	provider, ok := s.samlProvider(providerName)
	if !ok || !provider.SLOEnabled {
		s.renderExternalAuthFailure(w, r, http.StatusNotFound, false)
		return
	}
	nameID, sessionIndex, revoke, err := s.browserSAMLIdentity(r, providerName)
	if err != nil || nameID == "" {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	if provider.IDPSLOURL == "" {
		revoke()
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	redirect, err := s.startSAMLLogout(r, provider, nameID, sessionIndex, false)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	revoke()
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (s *Server) browserSAMLIdentity(r *http.Request, providerName string) (string, string, func(), error) {
	if cookie, err := r.Cookie("user_session"); err == nil {
		session, sessionErr := s.Store.GetSession(r.Context(), cookie.Value)
		if sessionErr == nil && session != nil {
			user, userErr := s.Store.GetUser(r.Context(), session.UserID)
			if userErr == nil && user != nil && user.Source == "saml:"+providerName && session.SAMLProvider == providerName {
				return session.SAMLNameID, session.SAMLSessionIndex, func() { _ = s.Store.DeleteSession(r.Context(), cookie.Value) }, nil
			}
		}
	}
	if cookie, err := r.Cookie("admin_session"); err == nil {
		session, sessionErr := s.Store.GetAdminSession(r.Context(), cookie.Value)
		if sessionErr == nil && session != nil {
			usernames, supported := s.Store.(store.AdminUsernameStore)
			if supported {
				username, usernameErr := usernames.GetAdminUsername(r.Context(), session.AdminID)
				if usernameErr == nil {
					account, accountErr := s.Store.GetAdminByUsername(r.Context(), username)
					if accountErr == nil && account != nil && account.Source == "saml:"+providerName && session.SAMLProvider == providerName {
						return session.SAMLNameID, session.SAMLSessionIndex, func() { _ = s.Store.DeleteAdminSession(r.Context(), cookie.Value) }, nil
					}
				}
			}
		}
	}
	return "", "", func() {}, fmt.Errorf("SAML session is not active")
}

func (s *Server) startSAMLLogout(r *http.Request, providerConfig config.SAMLProviderConfig, nameID, sessionIndex string, apiMode bool) (string, error) {
	if !validHTTPSURL(providerConfig.IDPSLOURL) {
		return "", fmt.Errorf("SAML IdP SLO URL is unavailable")
	}
	provider, err := s.newSAMLServiceProvider(r.Context(), providerConfig)
	if err != nil {
		return "", err
	}
	relayState, err := randomOIDCSecret()
	if err != nil {
		return "", err
	}
	request, err := provider.sp.MakeLogoutRequest(providerConfig.IDPSLOURL, nameID)
	if err != nil {
		return "", err
	}
	if sessionIndex != "" {
		request.SessionIndex = &saml.SessionIndex{Value: sessionIndex}
	}
	redirect := request.Redirect(relayState)
	parsed, err := url.Parse(redirect.String())
	if err != nil {
		return "", err
	}
	encodedRequest := parsed.Query().Get("SAMLRequest")
	requestID, err := decodeSAMLRequestID(encodedRequest)
	if err != nil {
		return "", err
	}
	requestCipher, err := s.encryptExternalOIDCValue(requestID)
	if err != nil {
		return "", err
	}
	modeCipher, err := s.encryptExternalOIDCValue(apiMode)
	if err != nil {
		return "", err
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		return "", fmt.Errorf("SAML transaction store is unavailable")
	}
	now := time.Now().UTC()
	tx := &model.ExternalAuthTransaction{RequestID: relayState, ProviderKind: "saml", ProviderName: providerConfig.Name, State: relayState, NonceCiphertext: modeCipher, PKCEVerifierCiphertext: requestCipher, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL)}
	if err := txStore.CreateExternalAuthTransaction(r.Context(), tx); err != nil {
		return "", err
	}
	return redirect.String(), nil
}

func (s *Server) handleSAMLLogoutCallback(w http.ResponseWriter, r *http.Request, providerName string) {
	providerConfig, ok := s.samlProvider(providerName)
	if !ok || !providerConfig.SLOEnabled {
		s.renderExternalAuthFailure(w, r, http.StatusNotFound, false)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.renderExternalAuthFailure(w, r, http.StatusMethodNotAllowed, false)
		return
	}
	provider, err := s.newSAMLServiceProvider(r.Context(), providerConfig)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	if r.URL.Query().Get("SAMLRequest") != "" || r.Method == http.MethodPost && r.FormValue("SAMLRequest") != "" {
		s.handleIDPInitiatedSAMLLogout(w, r, provider)
		return
	}
	request := r.Clone(r.Context())
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSAMLResponseBytes))
		if err != nil {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
		request.Body = io.NopCloser(bytes.NewReader(body))
		if err := request.ParseForm(); err != nil {
			s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
			return
		}
	}
	relayState := request.URL.Query().Get("RelayState")
	if r.Method == http.MethodPost {
		relayState = request.Form.Get("RelayState")
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok || !validOIDCSecret(relayState) {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	tx, err := txStore.GetExternalAuthTransaction(r.Context(), relayState, time.Now().UTC())
	var expectedRequestID string
	if err != nil || tx == nil || tx.Status != model.ExternalAuthTransactionPending || tx.ProviderKind != "saml" || tx.ProviderName != providerName || s.decryptExternalOIDCValue(tx.PKCEVerifierCiphertext, &expectedRequestID) != nil {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	if err := provider.sp.ValidateLogoutResponseRequest(request); err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusUnauthorized, false)
		return
	}
	response, err := decodeSAMLLogoutResponse(request)
	if err != nil || response.InResponseTo != expectedRequestID {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	_, _ = txStore.FailExternalAuthTransaction(r.Context(), relayState, time.Now().UTC())
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleIDPInitiatedSAMLLogout(w http.ResponseWriter, r *http.Request, provider *externalSAMLServiceProvider) {
	if !provider.config.AllowIDPInitiated {
		s.renderExternalAuthFailure(w, r, http.StatusForbidden, false)
		return
	}
	logoutRequest, root, relayState, err := decodeSAMLLogoutRequest(r)
	if err != nil || logoutRequest.NotOnOrAfter != nil && !time.Now().Before(*logoutRequest.NotOnOrAfter) || provider.validateProtocolSignature(root) != nil || logoutRequest.Issuer == nil || logoutRequest.Issuer.Value != provider.idpEntityID || logoutRequest.Destination != provider.sp.SloURL.String() || logoutRequest.NameID == nil || logoutRequest.NameID.Value == "" || time.Since(logoutRequest.IssueInstant) > 5*time.Minute || time.Until(logoutRequest.IssueInstant) > 2*time.Minute {
		s.renderExternalAuthFailure(w, r, http.StatusUnauthorized, false)
		return
	}
	sessionIndex := ""
	if logoutRequest.SessionIndex != nil {
		sessionIndex = logoutRequest.SessionIndex.Value
	}
	s.revokeSAMLIdentitySessions(r, provider.config.Name, logoutRequest.NameID.Value, sessionIndex)
	if provider.config.IDPSLOURL == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	response, err := provider.sp.MakeLogoutResponse(provider.config.IDPSLOURL, logoutRequest.ID)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
		return
	}
	http.Redirect(w, r, response.Redirect(relayState).String(), http.StatusSeeOther)
}

func (s *Server) revokeSAMLIdentitySessions(r *http.Request, providerName, nameID, sessionIndex string) {
	identities, ok := s.Store.(store.SAMLLogoutSessionStore)
	if !ok {
		return
	}
	_ = identities.DeleteUserSAMLSession(r.Context(), providerName, nameID, sessionIndex)
	_ = identities.DeleteAdminSAMLSession(r.Context(), providerName, nameID, sessionIndex)
}

func decodeSAMLRequestID(encoded string) (string, error) {
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	reader := flate.NewReader(bytes.NewReader(compressed))
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, maxSAMLResponseBytes))
	if err != nil {
		return "", err
	}
	var request saml.LogoutRequest
	if err := xml.Unmarshal(data, &request); err != nil || request.ID == "" {
		return "", fmt.Errorf("invalid SAML LogoutRequest")
	}
	return request.ID, nil
}

func decodeSAMLLogoutRequest(request *http.Request) (*saml.LogoutRequest, *etree.Element, string, error) {
	encoded, relayState := request.URL.Query().Get("SAMLRequest"), request.URL.Query().Get("RelayState")
	if request.Method == http.MethodPost {
		if err := request.ParseForm(); err != nil {
			return nil, nil, "", err
		}
		encoded, relayState = request.Form.Get("SAMLRequest"), request.Form.Get("RelayState")
	}
	if encoded == "" {
		return nil, nil, "", fmt.Errorf("SAML LogoutRequest is missing")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, nil, "", err
	}
	if request.Method == http.MethodGet {
		reader := flate.NewReader(bytes.NewReader(data))
		defer func() { _ = reader.Close() }()
		data, err = io.ReadAll(io.LimitReader(reader, maxSAMLResponseBytes))
		if err != nil {
			return nil, nil, "", err
		}
	}
	var logoutRequest saml.LogoutRequest
	if err := xml.Unmarshal(data, &logoutRequest); err != nil {
		return nil, nil, "", err
	}
	document := etree.NewDocument()
	if err := document.ReadFromBytes(data); err != nil {
		return nil, nil, "", err
	}
	return &logoutRequest, document.Root(), relayState, nil
}

func decodeSAMLLogoutResponse(request *http.Request) (*saml.LogoutResponse, error) {
	encoded := request.URL.Query().Get("SAMLResponse")
	if request.Method == http.MethodPost {
		encoded = request.Form.Get("SAMLResponse")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if request.Method == http.MethodGet {
		reader := flate.NewReader(bytes.NewReader(data))
		defer func() { _ = reader.Close() }()
		data, err = io.ReadAll(io.LimitReader(reader, maxSAMLResponseBytes))
		if err != nil {
			return nil, err
		}
	}
	var response saml.LogoutResponse
	if err := xml.Unmarshal(data, &response); err != nil {
		return nil, err
	}
	return &response, nil
}
