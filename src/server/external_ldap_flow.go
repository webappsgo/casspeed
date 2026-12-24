package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

const externalLDAPCSRFCookie = "external_ldap_csrf"

var externalLDAPChooserTemplate = template.Must(template.New("external-auth-chooser").Parse(`<ul class="hub-list">{{range .Providers}}<li class="hub-item"><a class="hub-link" href="{{$.BasePath}}{{$.ProviderPath}}/{{.Name}}"><span class="hub-title">{{.DisplayName}}</span></a></li>{{end}}</ul>`))
var externalLDAPLoginTemplate = template.Must(template.New("external-ldap-login").Parse(`{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{end}}<form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><div class="form-group"><label for="username">{{.Username}}</label><input class="input" id="username" name="username" autocomplete="username" required></div><div class="form-group"><label for="password">{{.Password}}</label><input class="input" id="password" name="password" type="password" autocomplete="current-password" required></div><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{.Submit}}</button></form>`))

type externalLDAPChooserData struct {
	BasePath     string
	ProviderPath string
	Providers    []publicExternalAuthProvider
}

type externalLDAPLoginData struct {
	Action, Username, Password, Submit, CSRF, Error, Loading string
}

func (s *Server) ldapProvider(name string) (config.LDAPProviderConfig, bool) {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.Config == nil || !s.Config.Server.Auth.LDAP.Enabled {
		return config.LDAPProviderConfig{}, false
	}
	for _, provider := range s.Config.Server.Auth.LDAP.Providers {
		if provider.Name == name && provider.Enabled {
			return provider, true
		}
	}
	return config.LDAPProviderConfig{}, false
}

func (s *Server) handleLDAPLoginChooser(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	providers := make([]publicExternalAuthProvider, 0)
	s.configMu.RLock()
	if s.Config != nil && s.Config.Server.Auth.LDAP.Enabled {
		for _, provider := range s.Config.Server.Auth.LDAP.Providers {
			if provider.Enabled {
				providers = append(providers, publicExternalAuthProvider{Name: provider.Name, DisplayName: externalProviderDisplayName(provider.Name, provider.DisplayName)})
			}
		}
	}
	s.configMu.RUnlock()
	if len(providers) == 0 {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	content := executeTemplate(externalLDAPChooserTemplate, externalLDAPChooserData{
		BasePath: requestPathPrefix(r), ProviderPath: "/server/auth/ldap", Providers: providers,
	})
	title := catalog.T("auth.sign_in", nil)
	s.renderExternalAuthPage(w, r, http.StatusOK, title, catalog.T("auth.login_lead", nil), "external-ldap-providers", title, template.HTML(content))
}

func (s *Server) handleSAMLLoginChooser(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	providers := make([]publicExternalAuthProvider, 0)
	s.configMu.RLock()
	if s.Config != nil && s.Config.Server.Auth.SAML.Enabled {
		for _, provider := range s.Config.Server.Auth.SAML.Providers {
			if provider.Enabled {
				providers = append(providers, publicExternalAuthProvider{Name: provider.Name, DisplayName: externalProviderDisplayName(provider.Name, provider.DisplayName)})
			}
		}
	}
	s.configMu.RUnlock()
	if len(providers) == 0 {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	content := executeTemplate(externalLDAPChooserTemplate, externalLDAPChooserData{
		BasePath: requestPathPrefix(r), ProviderPath: "/server/auth/saml", Providers: providers,
	})
	title := catalog.T("auth.sign_in", nil)
	s.renderExternalAuthPage(w, r, http.StatusOK, title, catalog.T("auth.login_lead", nil), "external-saml-providers", title, template.HTML(content))
}

func (s *Server) handleLDAPLoginPage(w http.ResponseWriter, r *http.Request) {
	providerName := chi.URLParam(r, "provider")
	provider, ok := s.ldapProvider(providerName)
	if !ok {
		s.renderPrivatePageError(w, r, http.StatusNotFound)
		return
	}
	catalog := serverAdminCatalog(r)
	if r.Method == http.MethodGet {
		csrf := make([]byte, 32)
		if _, err := rand.Read(csrf); err != nil {
			s.renderPrivatePageError(w, r, http.StatusInternalServerError)
			return
		}
		csrfToken := hex.EncodeToString(csrf)
		http.SetCookie(w, &http.Cookie{Name: externalLDAPCSRFCookie, Value: csrfToken, Path: "/server/auth/ldap/" + providerName, MaxAge: 600, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
		s.renderLDAPLoginPage(w, r, providerName, csrfToken, "", http.StatusOK)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || !validExternalLDAPCSRF(r) {
		s.renderPrivatePageError(w, r, http.StatusBadRequest)
		return
	}
	identity, err := s.authenticateExternalLDAP(r.Context(), provider, r.FormValue("username"), r.FormValue("password"))
	if err != nil {
		s.renderLDAPLoginError(w, r, providerName, catalog.T("auth.external_ldap.invalid_credentials", nil), http.StatusUnauthorized)
		return
	}
	result, preauth, err := s.resolveExternalLDAPIdentity(r, provider, identity)
	if err != nil {
		s.renderLDAPLoginError(w, r, providerName, catalog.T("auth.external_ldap.account_unavailable", nil), http.StatusForbidden)
		return
	}
	if preauth != nil {
		if err := s.persistExternalPreAuth(r, preauth); err != nil {
			s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
			return
		}
		s.setExternalOIDCPreAuthCookie(w, r, preauth)
		http.Redirect(w, r, "/server/auth/external/username", http.StatusSeeOther)
		return
	}
	s.issueExternalOIDCSession(w, r, result)
}

func (s *Server) handleLDAPLoginAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	provider, ok := s.ldapProvider(chi.URLParam(r, "provider"))
	if !ok {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	var request struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&request); err != nil || request.Username == "" || request.Password == "" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST", "message": localizedHTTPMessage(r, http.StatusBadRequest),})
		return
	}
	identity, err := s.authenticateExternalLDAP(r.Context(), provider, request.Username, request.Password)
	if err != nil {
		s.recordFailedAuthentication(r)
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "INVALID_CREDENTIALS", "message": localizedHTTPMessage(r, http.StatusUnauthorized),})
		return
	}
	result, preauth, err := s.resolveExternalLDAPIdentity(r, provider, identity)
	if err != nil {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "ACCOUNT_UNAVAILABLE", "message": localizedHTTPMessage(r, http.StatusForbidden),})
		return
	}
	if preauth != nil {
		if err := s.persistExternalPreAuth(r, preauth); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": "username_required", "request_id": preauth.RequestID, "suggested_username": preauth.Username})
		return
	}
	s.issueExternalAPILoginResult(w, r, result)
}

func (s *Server) authenticateExternalLDAP(ctx context.Context, provider config.LDAPProviderConfig, username, password string) (*externalLDAPIdentity, error) {
	if err := s.hydrateExternalProviderSecret("ldap", &provider); err != nil {
		return nil, err
	}
	var identity *externalLDAPIdentity
	var err error
	if s.ldapPools == nil {
		identity, err = authenticateLDAP(ctx, provider, username, password)
	} else {
		identity, err = authenticateLDAPWithPool(ctx, provider, username, password, s.ldapPools)
	}
	if err != nil {
		return nil, err
	}
	if identity.ExternalID == "" || identity.Username == "" {
		return nil, fmt.Errorf("LDAP provider must map a stable external ID and username")
	}
	return identity, nil
}

func (s *Server) resolveExternalLDAPIdentity(r *http.Request, provider config.LDAPProviderConfig, identity *externalLDAPIdentity) (externalOIDCLoginResult, *externalOIDCPreAuth, error) {
	identities, ok := s.Store.(store.ExternalIdentityStore)
	if !ok || identity == nil {
		return externalOIDCLoginResult{}, nil, fmt.Errorf("external identity storage is unavailable")
	}
	source, now := "ldap:"+provider.Name, time.Now().UTC()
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
		return externalOIDCLoginResult{Status: "authenticated", IsAdmin: true, AdminID: admin.ID}, nil, nil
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
		if identity.DisplayName != "" {
			user.DisplayName = identity.DisplayName
		}
		if err := s.Store.UpdateUser(r.Context(), user); err != nil {
			return externalOIDCLoginResult{}, nil, err
		}
		return externalOIDCLoginResult{Status: "authenticated", UserID: model.UserIDString(user.ID)}, nil, nil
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
	preauth := &externalOIDCPreAuth{Kind: "ldap", Provider: provider.Name, Source: source, ExternalID: identity.ExternalID, Username: candidate, Email: identity.Email, Name: identity.DisplayName, Groups: identity.Groups, Role: role, Admin: adminAccess}
	return externalOIDCLoginResult{}, preauth, nil
}

func (s *Server) persistExternalPreAuth(r *http.Request, preauth *externalOIDCPreAuth) error {
	txStore, ok := s.oidcTransactionStore()
	if !ok {
		return fmt.Errorf("external transaction storage is unavailable")
	}
	requestID, err := randomOIDCSecret()
	if err != nil {
		return err
	}
	preauth.RequestID, preauth.State = requestID, requestID
	preAuthCipher, err := s.encryptExternalOIDCValue(preauth)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	transaction := &model.ExternalAuthTransaction{RequestID: requestID, ProviderKind: preauth.Kind, ProviderName: preauth.Provider, State: requestID, Status: model.ExternalAuthTransactionPending, CreatedAt: now, ExpiresAt: now.Add(externalOIDCTransactionTTL)}
	if err := txStore.CreateExternalAuthTransaction(r.Context(), transaction); err != nil {
		return err
	}
	stored, err := txStore.SetExternalAuthTransactionPreAuth(r.Context(), requestID, requestID, preAuthCipher, now)
	if err != nil || !stored {
		return fmt.Errorf("persist external pre-authentication")
	}
	return nil
}

func (s *Server) issueExternalAPILoginResult(w http.ResponseWriter, r *http.Request, result externalOIDCLoginResult) {
	if result.IsAdmin {
		if s.hasActivePasskey(r.Context(), "admin", strconv.Itoa(result.AdminID)) {
			partial, err := s.createPartialAuthentication(r.Context(), strconv.Itoa(result.AdminID), "admin", false)
			if err != nil {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
				return
			}
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partial}})
			return
		}
		s.issueAdminLoginToken(w, r, result.AdminID, nil)
		return
	}
	if s.hasActivePasskey(r.Context(), "user", result.UserID) {
		partial, err := s.createPartialAuthentication(r.Context(), result.UserID, "user", false)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"requires_2fa": true, "partial_token": partial}})
		return
	}
	s.issueUserLoginToken(w, r, result.UserID, nil)
}

func validExternalLDAPCSRF(r *http.Request) bool {
	cookie, err := r.Cookie(externalLDAPCSRFCookie)
	if err != nil || cookie.Value == "" {
		return false
	}
	provided := r.FormValue("csrf_token")
	return len(provided) == len(cookie.Value) && subtle.ConstantTimeCompare([]byte(provided), []byte(cookie.Value)) == 1
}

func (s *Server) renderLDAPLoginError(w http.ResponseWriter, r *http.Request, providerName, message string, status int) {
	provider, _ := s.ldapProvider(providerName)
	csrf := make([]byte, 32)
	if _, err := rand.Read(csrf); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	csrfToken := hex.EncodeToString(csrf)
	http.SetCookie(w, &http.Cookie{Name: externalLDAPCSRFCookie, Value: csrfToken, Path: "/server/auth/ldap/" + provider.Name, MaxAge: 600, HttpOnly: false, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	s.renderLDAPLoginPage(w, r, providerName, csrfToken, message, status)
}

func (s *Server) renderLDAPLoginPage(w http.ResponseWriter, r *http.Request, providerName, csrfToken, message string, status int) {
	catalog := serverAdminCatalog(r)
	content := executeTemplate(externalLDAPLoginTemplate, externalLDAPLoginData{
		Action:   requestPathPrefix(r) + "/server/auth/ldap/" + providerName,
		Username: catalog.T("auth.username", nil), Password: catalog.T("auth.password", nil),
		Submit: catalog.T("auth.sign_in", nil), CSRF: csrfToken, Error: message, Loading: catalog.T("common.loading", nil),
	})
	title := catalog.T("auth.sign_in", nil)
	s.renderExternalAuthPage(w, r, status, title, catalog.T("auth.login_lead", nil), "external-ldap-login", title, template.HTML(content))
}
