package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

const externalOIDCTransactionTTL = 5 * time.Minute

type externalOIDCFlowState struct {
	Verifier string `json:"verifier"`
	APIMode  bool   `json:"api_mode"`
}

type externalOIDCLoginResult struct {
	Status           string               `json:"status"`
	UserID           string               `json:"user_id,omitempty"`
	AdminID          int                  `json:"admin_id,omitempty"`
	IsAdmin          bool                 `json:"is_admin,omitempty"`
	SAMLProvider     string               `json:"-"`
	SAMLNameID       string               `json:"-"`
	SAMLSessionIndex string               `json:"-"`
	Source           string               `json:"-"`
	IDPSID           string               `json:"idp_sid,omitempty"`
	IDPSub           string               `json:"idp_sub,omitempty"`
	PreAuth          *externalOIDCPreAuth `json:"pre_auth,omitempty"`
	Token            string               `json:"token,omitempty"`
	Challenge        string               `json:"partial_token,omitempty"`
}

// externalOIDCPreAuth is the short-lived identity payload consumed by the external username flow.
type externalOIDCPreAuth struct {
	RequestID        string   `json:"request_id"`
	State            string   `json:"state"`
	Kind             string   `json:"kind"`
	Provider         string   `json:"provider"`
	Source           string   `json:"source"`
	ExternalID       string   `json:"external_id"`
	SAMLNameID       string   `json:"saml_name_id,omitempty"`
	SAMLSessionIndex string   `json:"saml_session_index,omitempty"`
	IDPSID           string   `json:"idp_sid,omitempty"`
	IDPSub           string   `json:"idp_sub,omitempty"`
	Username         string   `json:"username"`
	Email            string   `json:"email,omitempty"`
	EmailValid       bool     `json:"email_verified"`
	Name             string   `json:"display_name,omitempty"`
	Groups           []string `json:"groups"`
	Role             string   `json:"role"`
	Admin            bool     `json:"admin"`
	APIMode          bool     `json:"api_mode"`
}

func (s *Server) oidcProvider(name string) (config.OIDCProviderConfig, bool) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.Config == nil || !s.Config.Server.Auth.OIDC.Enabled {
		return config.OIDCProviderConfig{}, false
	}
	for _, provider := range s.Config.Server.Auth.OIDC.Providers {
		if provider.Name == name && provider.Enabled {
			return provider, true
		}
	}
	return config.OIDCProviderConfig{}, false
}

func (s *Server) oidcTransactionStore() (store.ExternalAuthTransactionStore, bool) {
	tx, ok := s.Store.(store.ExternalAuthTransactionStore)
	return tx, ok
}

// handleOIDCLoginStart starts a browser or native OIDC authorization-code flow.
func (s *Server) handleOIDCLoginStart(w http.ResponseWriter, r *http.Request, providerName string, apiMode bool) {
	provider, ok := s.oidcProvider(providerName)
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusNotFound, apiMode)
		return
	}
	if err := s.hydrateExternalProviderSecret("oidc", &provider); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	redirectURI := strings.TrimSpace(provider.RedirectURI)
	if apiMode || redirectURI == "" {
		redirectURI = BuildURL(r, "/server/auth/oidc/"+url.PathEscape(provider.Name)+"/callback")
	}
	client, err := newExternalOIDCClient(r.Context(), provider, redirectURI)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	secrets, err := newExternalOIDCTransactionSecrets()
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, apiMode)
		return
	}
	stateCipher, err := s.encryptExternalOIDCValue(externalOIDCFlowState{Verifier: secrets.CodeVerifier, APIMode: apiMode})
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	nonceCipher, err := s.encryptExternalOIDCValue(secrets.Nonce)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	// The transaction store exposes lookup by request ID only, so state shares this secret.
	requestID := secrets.State
	redirect, err := client.begin(requestID, secrets.Nonce, secrets.CodeVerifier)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, apiMode)
		return
	}
	now := time.Now().UTC()
	tx := &model.ExternalAuthTransaction{RequestID: requestID, ProviderKind: "oidc", ProviderName: provider.Name, State: requestID, NonceCiphertext: nonceCipher, PKCEVerifierCiphertext: stateCipher, Status: model.ExternalAuthTransactionPending, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL)}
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

// handleOIDCLoginCallback validates the provider response and applies account mappings.
func (s *Server) handleOIDCLoginCallback(w http.ResponseWriter, r *http.Request, providerName string) {
	state, code := r.URL.Query().Get("state"), r.URL.Query().Get("code")
	if r.URL.Query().Get("error") != "" || !validOIDCSecret(state) || code == "" || len(code) > 4096 {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	now := time.Now().UTC()
	tx, err := txStore.GetExternalAuthTransaction(r.Context(), state, now)
	if err != nil || tx == nil || tx.ProviderKind != "oidc" || tx.ProviderName != providerName || tx.State != state || tx.Status != model.ExternalAuthTransactionPending {
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	provider, ok := s.oidcProvider(providerName)
	if !ok || s.hydrateExternalProviderSecret("oidc", &provider) != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	var flowState externalOIDCFlowState
	var nonce string
	if s.decryptExternalOIDCValue(tx.PKCEVerifierCiphertext, &flowState) != nil || flowState.Verifier == "" || s.decryptExternalOIDCValue(tx.NonceCiphertext, &nonce) != nil {
		_, _ = txStore.FailExternalAuthTransaction(r.Context(), state, now)
		s.renderExternalAuthFailure(w, r, http.StatusBadRequest, false)
		return
	}
	redirectURI := strings.TrimSpace(provider.RedirectURI)
	if flowState.APIMode || redirectURI == "" {
		redirectURI = BuildURL(r, "/server/auth/oidc/"+url.PathEscape(provider.Name)+"/callback")
	}
	client, err := newExternalOIDCClient(r.Context(), provider, redirectURI)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusServiceUnavailable, false)
		return
	}
	identity, err := client.exchange(r.Context(), code, externalOIDCTransactionSecrets{State: state, Nonce: nonce, CodeVerifier: flowState.Verifier})
	if err != nil {
		_, _ = txStore.FailExternalAuthTransaction(r.Context(), state, now)
		s.renderExternalAuthFailure(w, r, http.StatusUnauthorized, false)
		return
	}
	result, err := s.resolveExternalOIDCIdentity(r.Context(), provider, identity)
	if err != nil {
		_, _ = txStore.FailExternalAuthTransaction(r.Context(), state, now)
		s.renderExternalAuthFailure(w, r, http.StatusForbidden, false)
		return
	}
	if result.PreAuth != nil {
		result.PreAuth.RequestID = state
		result.PreAuth.State = state
		result.PreAuth.Kind = "oidc"
		result.PreAuth.APIMode = flowState.APIMode
		preAuthCipher, err := s.encryptExternalOIDCValue(result.PreAuth)
		if err != nil {
			s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
			return
		}
		if stored, err := txStore.SetExternalAuthTransactionPreAuth(r.Context(), state, state, preAuthCipher, now); err != nil || !stored {
			s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
			return
		}
		s.setExternalOIDCPreAuthCookie(w, r, result.PreAuth)
		http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
		return
	}
	resultCipher, err := s.encryptExternalOIDCValue(result)
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
		return
	}
	completionCode, err := randomOIDCSecret()
	if err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
		return
	}
	if _, err := txStore.CompleteExternalAuthTransaction(r.Context(), state, state, completionCode, resultCipher, now); err != nil {
		s.renderExternalAuthFailure(w, r, http.StatusInternalServerError, false)
		return
	}
	if !flowState.APIMode {
		s.issueExternalOIDCSession(w, r, result)
		return
	}
	s.renderExternalOIDCCompletePage(w, r)
}

func (s *Server) renderExternalOIDCCompletePage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	title := catalog.T("auth.external_username.complete", nil)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	page := publicPageTemplateData{
		Title:   title,
		Lead:    title,
		NoIndex: true,
		Sections: []renderedPageSection{{
			ID:    "external-login-complete",
			Title: title,
			Content: template.HTML(`<p class="alert alert-success" role="status">` +
				template.HTMLEscapeString(title) + `</p>`),
		}},
	}
	s.renderPageShell(w, r, page)
}

// handleOIDCLoginExchange consumes a completed native login transaction.
func (s *Server) handleOIDCLoginExchange(w http.ResponseWriter, r *http.Request, providerName string) {
	s.handleExternalAuthExchange(w, r, "oidc", providerName)
}

func (s *Server) handleExternalAuthExchange(w http.ResponseWriter, r *http.Request, providerKind, providerName string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	var request struct {
		RequestID string `json:"request_id"`
		Code      string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&request); err != nil || !validOIDCSecret(request.RequestID) || request.Code != "" && !validOIDCSecret(request.Code) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
		return
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	tx, consumed, err := txStore.ConsumeExternalAuthTransaction(r.Context(), request.RequestID, request.Code, time.Now().UTC())
	if err != nil || tx == nil || tx.ProviderKind != providerKind || tx.ProviderName != providerName {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
		return
	}
	if !consumed {
		if tx.Status == model.ExternalAuthTransactionPending {
			writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": "pending"})
		} else {
			writeUserJSON(w, http.StatusGone, map[string]any{"ok": false, "error": "EXPIRED", "message": localizedHTTPMessage(r, http.StatusGone),})
		}
		return
	}
	var result externalOIDCLoginResult
	if s.decryptExternalOIDCValue(tx.ResultCiphertext, &result) != nil || result.PreAuth != nil {
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": "pending"})
		return
	}
	if result.Status != "authenticated" {
		writeUserJSON(w, http.StatusGone, map[string]any{"ok": false, "error": "EXPIRED", "message": localizedHTTPMessage(r, http.StatusGone),})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if result.Challenge != "" {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": result.Challenge}})
		return
	}
	if result.IsAdmin {
		s.issueAdminLoginToken(w, r, result.AdminID, nil)
	} else {
		s.issueUserLoginToken(w, r, result.UserID, nil)
	}
}

func (s *Server) resolveExternalOIDCIdentity(ctx context.Context, provider config.OIDCProviderConfig, identity *externalOIDCIdentity) (externalOIDCLoginResult, error) {
	identities, ok := s.Store.(store.ExternalIdentityStore)
	if !ok || identity == nil || identity.ExternalID == "" {
		return externalOIDCLoginResult{}, errors.New("external identity storage is unavailable")
	}
	source, now := "oidc:"+provider.Name, time.Now().UTC()
	adminAccess := intersectsExact(identity.Groups, provider.AdminGroups)
	role := mapExternalOIDCRole(identity.Groups, provider.RoleMapping)
	admin, adminErr := identities.GetAdminByExternalIdentity(ctx, source, identity.ExternalID)
	if adminErr == nil && admin != nil {
		if !admin.Enabled {
			return externalOIDCLoginResult{}, errors.New("administrator is disabled")
		}
		if err := identities.UpdateAdminExternalSync(ctx, admin.ID, identity.Groups, now); err != nil {
			return externalOIDCLoginResult{}, err
		}
		return externalOIDCLoginResult{Status: "authenticated", IsAdmin: true, AdminID: admin.ID, Source: source, IDPSID: oidcClaimString(identity.Claims, "sid"), IDPSub: identity.Subject}, nil
	}
	user, userErr := identities.GetUserByExternalIdentity(ctx, source, identity.ExternalID)
	if userErr == nil && user != nil {
		if user.Disabled || !user.Approved {
			return externalOIDCLoginResult{}, errors.New("user account is disabled or pending approval")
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
		if err := s.Store.UpdateUser(ctx, user); err != nil {
			return externalOIDCLoginResult{}, err
		}
		return externalOIDCLoginResult{Status: "authenticated", UserID: model.UserIDString(user.ID), Source: source, IDPSID: oidcClaimString(identity.Claims, "sid"), IDPSub: identity.Subject}, nil
	}
	if !provider.AutoRegister {
		return externalOIDCLoginResult{}, errors.New("external account is not provisioned")
	}
	if !s.Config.Server.Users.Enabled && !adminAccess {
		return externalOIDCLoginResult{}, errors.New("regular user sign-in is disabled")
	}
	candidate := normalizeExternalOIDCUsername(identity.Username)
	if candidate == "" {
		candidate = normalizeExternalOIDCUsername(identity.Email)
	}
	if candidate == "" {
		candidate = "user"
	}
	preauth := &externalOIDCPreAuth{Provider: provider.Name, Source: source, ExternalID: identity.ExternalID, IDPSID: oidcClaimString(identity.Claims, "sid"), IDPSub: identity.Subject, Username: candidate, Email: identity.Email, EmailValid: identity.EmailVerified, Name: identity.DisplayName, Groups: identity.Groups, Role: role, Admin: adminAccess}
	return externalOIDCLoginResult{Status: "preauth", PreAuth: preauth}, nil
}

func oidcClaimString(claims map[string]any, name string) string {
	value, _ := claims[name].(string)
	return strings.TrimSpace(value)
}

func normalizeExternalOIDCUsername(value string) string {
	value = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(value), "@"))
	if at := strings.IndexByte(value, '@'); at >= 0 {
		value = value[:at]
	}
	return strings.TrimSpace(value)
}

func mapExternalOIDCRole(groups []string, mapping map[string][]string) string {
	for _, role := range []string{"admin", "moderator", "user"} {
		if intersectsExact(groups, mapping[role]) {
			return role
		}
	}
	return "user"
}

func intersectsExact(left, right []string) bool {
	for _, a := range left {
		for _, b := range right {
			if a == b {
				return true
			}
		}
	}
	return false
}

func (s *Server) issueExternalOIDCSession(w http.ResponseWriter, r *http.Request, result externalOIDCLoginResult) {
	if result.IsAdmin {
		s.issueAdminSession(w, r, &model.PartialSession{UserID: strconv.Itoa(result.AdminID), UserType: "admin", SAMLProvider: result.SAMLProvider, SAMLNameID: result.SAMLNameID, SAMLSessionIndex: result.SAMLSessionIndex, Source: result.Source, IDPSID: result.IDPSID, IDPSub: result.IDPSub}, result.AdminID)
		return
	}
	s.issueUserSession(w, r, &model.PartialSession{UserID: result.UserID, UserType: "user", SAMLProvider: result.SAMLProvider, SAMLNameID: result.SAMLNameID, SAMLSessionIndex: result.SAMLSessionIndex, Source: result.Source, IDPSID: result.IDPSID, IDPSub: result.IDPSub}, "/users")
}

func (s *Server) encryptExternalOIDCValue(value any) (string, error) {
	plain, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.currentEncryptionKey())
	if err != nil {
		return "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := aead.Seal(nonce, nonce, plain, []byte("external-oidc-flow-v1"))
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *Server) decryptExternalOIDCValue(value string, target any) error {
	sealed, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.currentEncryptionKey())
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return fmt.Errorf("invalid encrypted OIDC transaction")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ciphertext, []byte("external-oidc-flow-v1"))
	if err != nil {
		previous := s.previousEncryptionKeyForRead()
		if len(previous) != 32 {
			return err
		}
		plain, err = decryptAEADEnvelope(previous, sealed, []byte("external-oidc-flow-v1"))
		if err != nil {
			return err
		}
		updated, encryptErr := encryptAEADEnvelope(s.currentEncryptionKey(), plain, []byte("external-oidc-flow-v1"))
		if encryptErr == nil {
			if rotationStore, ok := s.Store.(store.EncryptionKeyRotationStore); ok {
				encoded := []byte(base64.RawURLEncoding.EncodeToString(updated))
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				for _, field := range []string{"nonce_ciphertext", "pkce_verifier_ciphertext", "result_ciphertext"} {
					_, _ = rotationStore.ReencryptEncryptionKeyValue(ctx, "external_auth_transactions", field, []byte(value), encoded)
				}
				cancel()
			}
		}
	}
	return json.Unmarshal(plain, target)
}

func (s *Server) setExternalOIDCPreAuthCookie(w http.ResponseWriter, r *http.Request, preauth *externalOIDCPreAuth) {
	value, err := s.encryptExternalOIDCValue(struct {
		Expires  time.Time            `json:"expires"`
		Identity *externalOIDCPreAuth `json:"identity"`
	}{time.Now().UTC().Add(externalOIDCTransactionTTL), preauth})
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "external_preauth", Value: value, Path: "/server/auth/external", MaxAge: int(externalOIDCTransactionTTL.Seconds()), HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteLaxMode})
}

// loadExternalOIDCPreAuth validates the encrypted username-flow cookie and its pending transaction.
func (s *Server) loadExternalOIDCPreAuth(r *http.Request) (*externalOIDCPreAuth, error) {
	cookie, err := r.Cookie("external_preauth")
	if err != nil || cookie.Value == "" {
		return nil, errors.New("external pre-authentication is missing")
	}
	var payload struct {
		Expires  time.Time            `json:"expires"`
		Identity *externalOIDCPreAuth `json:"identity"`
	}
	if err := s.decryptExternalOIDCValue(cookie.Value, &payload); err != nil || payload.Identity == nil || !time.Now().UTC().Before(payload.Expires) {
		return nil, errors.New("external pre-authentication expired")
	}
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		return nil, errors.New("external sign-in is unavailable")
	}
	tx, err := txStore.GetExternalAuthTransaction(r.Context(), payload.Identity.RequestID, time.Now().UTC())
	if err != nil || tx == nil || tx.Status != model.ExternalAuthTransactionPending || tx.ProviderKind != payload.Identity.Kind || tx.ProviderName != payload.Identity.Provider {
		return nil, errors.New("external sign-in transaction expired")
	}
	var stored externalOIDCPreAuth
	if tx.ResultCiphertext == "" || s.decryptExternalOIDCValue(tx.ResultCiphertext, &stored) != nil || stored.ExternalID != payload.Identity.ExternalID || stored.RequestID != payload.Identity.RequestID || stored.State != payload.Identity.State {
		return nil, errors.New("external sign-in identity is unavailable")
	}
	return payload.Identity, nil
}

func (s *Server) clearExternalOIDCPreAuthCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "external_preauth", Value: "", Path: "/server/auth/external", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteLaxMode})
}
