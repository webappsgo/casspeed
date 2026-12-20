package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestSetupWizardFormAndScriptTargetsExistInRouter(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	token, err := admin.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	s := newRouteDriftServer(t)
	form := url.Values{"setup_token": {token}}
	request := httptest.NewRequest(http.MethodPost, "/server/administration/setup", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.AddCookie(&http.Cookie{Name: preferenceCSRFCookie, Value: "setup-route-session"})
	request.RemoteAddr = "1.1.1.1:43210"
	response := httptest.NewRecorder()
	s.Router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("setup token POST returned %d: %s", response.Code, response.Body.String())
	}

	registered := make(map[string]bool)
	if err := chi.Walk(s.Router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		registered[strings.ToUpper(method)+" "+route] = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	formTarget := regexp.MustCompile(`(?:action|formaction)="([^"]+)"`)
	for _, match := range formTarget.FindAllStringSubmatch(response.Body.String(), -1) {
		key := http.MethodPost + " " + match[1]
		if !registered[key] {
			t.Errorf("setup form target %s is not registered", key)
		}
	}
	apiTargets := []string{"verify", "account", "token", "config", "security", "services", "complete", "totp/setup", "totp/verify", "totp/recovery-keys/ack"}
	for _, target := range apiTargets {
		key := http.MethodPost + " " + s.Config.APIBasePath() + "/server/administration/setup/" + target
		if !registered[key] {
			t.Errorf("setup JavaScript target %s is not registered", key)
		}
	}
}

func TestSetupAPIVerifyUsesBearerTokenWithoutSessionCookie(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	token, err := admin.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	server := &Server{Config: config.Default(), Store: database, encryptionKey: []byte("0123456789abcdef0123456789abcdef")}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	server.handleSetupAPIVerify(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", response.Code, response.Body.String())
	}
	if len(response.Result().Cookies()) != 0 {
		t.Fatalf("verify issued cookies: %#v", response.Result().Cookies())
	}

	second := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/verify", nil)
	second.Header.Set("Authorization", "Bearer "+token)
	secondResponse := httptest.NewRecorder()
	server.handleSetupAPIVerify(secondResponse, second)
	if secondResponse.Code != http.StatusOK {
		t.Fatalf("second token verification status = %d, want %d", secondResponse.Code, http.StatusOK)
	}

	statusRequest := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/setup", nil)
	statusRequest.Header.Set("Authorization", "Bearer "+token)
	statusResponse := httptest.NewRecorder()
	server.handleAdminSetupAPI(statusResponse, statusRequest)
	if statusResponse.Code != http.StatusOK {
		t.Fatalf("setup status request = %d, body = %s", statusResponse.Code, statusResponse.Body.String())
	}

	accountRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/account", strings.NewReader(`{"admin_username":"root-casspeed","admin_email":"admin@example.test","admin_password":"strong-password-123"}`))
	accountRequest.Header.Set("Authorization", "Bearer "+token)
	accountResponse := httptest.NewRecorder()
	server.handleAdminSetupAPI(accountResponse, accountRequest)
	if accountResponse.Code != http.StatusOK || strings.Contains(accountResponse.Body.String(), "strong-password-123") {
		t.Fatalf("account step response = %d, body = %s", accountResponse.Code, accountResponse.Body.String())
	}

	tokenRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/token", nil)
	tokenRequest.Header.Set("Authorization", "Bearer "+token)
	tokenResponse := httptest.NewRecorder()
	server.handleAdminSetupAPI(tokenResponse, tokenRequest)
	if tokenResponse.Code != http.StatusOK || !strings.Contains(tokenResponse.Body.String(), `"api_token":"adm_`) {
		t.Fatalf("token step response = %d, body = %s", tokenResponse.Code, tokenResponse.Body.String())
	}
	var firstToken struct {
		APIToken string `json:"api_token"`
	}
	if err := json.Unmarshal(tokenResponse.Body.Bytes(), &firstToken); err != nil {
		t.Fatal(err)
	}
	retryRequest := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/token", nil)
	retryRequest.Header.Set("Authorization", "Bearer "+token)
	retryResponse := httptest.NewRecorder()
	server.handleAdminSetupAPI(retryResponse, retryRequest)
	var replacement struct {
		APIToken string `json:"api_token"`
	}
	if err := json.Unmarshal(retryResponse.Body.Bytes(), &replacement); err != nil {
		t.Fatal(err)
	}
	if retryResponse.Code != http.StatusOK || replacement.APIToken == "" || replacement.APIToken == firstToken.APIToken {
		t.Fatalf("unacknowledged token retry did not return a replacement: %d %s", retryResponse.Code, retryResponse.Body.String())
	}
}

func TestSetupAPICompletesEveryStepWithBearerToken(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	token, err := admin.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	root := t.TempDir()
	secretsPath := filepath.Join(root, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  token: adm_operator-test-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	server := &Server{
		Config:        config.Default(),
		ConfigPath:    filepath.Join(root, "server.yml"),
		Store:         database,
		encryptionKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	api := "/api/v1/server/administration/setup/"
	post := func(action, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, api+action, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		server.apiTokenMiddleware(http.HandlerFunc(server.handleAdminSetupAPI)).ServeHTTP(response, request)
		return response
	}
	verify := httptest.NewRequest(http.MethodPost, api+"verify", nil)
	verify.Header.Set("Authorization", "Bearer "+token)
	verifyResponse := httptest.NewRecorder()
	server.apiTokenMiddleware(http.HandlerFunc(server.handleSetupAPIVerify)).ServeHTTP(verifyResponse, verify)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("verify status = %d: %s", verifyResponse.Code, verifyResponse.Body)
	}
	for _, step := range []struct {
		action string
		body   string
	}{
		{"account", `{"admin_username":"setup-owner","admin_email":"admin@example.test","admin_password":"Strong-Setup-Password-782!"}`},
		{"token", ""},
		{"config", `{"app_name":"CasSpeed Test","domain":"localhost","mode":"development","timezone":"UTC"}`},
		{"security", `{"enable_2fa":false,"backup_encryption_password":""}`},
		{"services", `{"enable_ssl":false,"enable_users":true}`},
		{"complete", ""},
	} {
		response := post(step.action, step.body)
		if response.Code != http.StatusOK {
			t.Fatalf("setup step %s status = %d: %s", step.action, response.Code, response.Body)
		}
		if step.action == "account" {
			progress, err := database.GetSetupProgress(t.Context(), "active")
			if err != nil || progress == "" || strings.Contains(progress, "Strong-Setup-Password-782!") {
				t.Fatalf("setup account progress was not durably protected: %q, %v", progress, err)
			}
			pendingAdmin, err := database.GetAdminByUsername(t.Context(), "setup-owner")
			if err != nil || pendingAdmin == nil || pendingAdmin.Enabled || pendingAdmin.APITokenHash != "" {
				t.Fatalf("account step did not create an unusable pending admin: %#v, %v", pendingAdmin, err)
			}
			setupAPIDrafts.Lock()
			clear(setupAPIDrafts.items)
			setupAPIDrafts.Unlock()
			server = &Server{Config: server.Config, ConfigPath: server.ConfigPath, Store: database, encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
			statusRequest := httptest.NewRequest(http.MethodGet, api, nil)
			statusRequest.Header.Set("Authorization", "Bearer "+token)
			statusResponse := httptest.NewRecorder()
			server.handleAdminSetupAPI(statusResponse, statusRequest)
			if statusResponse.Code != http.StatusOK || !strings.Contains(statusResponse.Body.String(), `"account":"done"`) {
				t.Fatalf("setup progress did not survive a server restart: %d %s", statusResponse.Code, statusResponse.Body)
			}
		}
		if step.action == "config" {
			secrets, err := os.ReadFile(secretsPath)
			if err != nil || !strings.Contains(string(secrets), "adm_operator-test-token") {
				t.Fatalf("config step changed the operator secret: %v", err)
			}
		}
		if step.action == "complete" && !strings.Contains(response.Body.String(), `"success":true`) {
			t.Fatalf("setup completion response = %s", response.Body)
		}
	}
	if !admin.IsSetupComplete() {
		t.Fatal("setup remained incomplete after the final API step")
	}
}

func TestSetupTOTPAPIRequiresSetupBearerAndAcknowledgesRecoveryKeys(t *testing.T) {
	admin.SetSetupComplete(false)
	t.Cleanup(func() { admin.SetSetupComplete(false) })
	token, err := admin.GenerateSetupToken()
	if err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte(token))
	draftKey := hex.EncodeToString(key[:])
	setupAPIDrafts.Lock()
	setupAPIDrafts.items[draftKey] = &setupAPIDraft{CurrentStep: 3, Data: admin.SetupWizardData{AdminUsername: "root-casspeed", AdminEmail: "admin@example.test"}, RecoveryCodeHashes: []string{"recovery-hash"}, TOTPAcknowledgementIDHash: hashAcknowledgementID("ack-id")}
	setupAPIDrafts.Unlock()
	t.Cleanup(func() {
		setupAPIDrafts.Lock()
		delete(setupAPIDrafts.items, draftKey)
		setupAPIDrafts.Unlock()
	})
	server := &Server{Config: config.Default(), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/recovery-keys/ack", strings.NewReader(`{"acknowledgement_id":"ack-id","acknowledged":true}`))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	server.handleAdminTOTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"acknowledged":true`) {
		t.Fatalf("setup TOTP recovery acknowledgement = %d %s", response.Code, response.Body)
	}
	setupAPIDrafts.Lock()
	acknowledged := setupAPIDrafts.items[draftKey].RecoveryKeysAcknowledged
	setupAPIDrafts.Unlock()
	if !acknowledged {
		t.Fatal("setup TOTP recovery keys remain unacknowledged")
	}
	missingBearer := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/setup/totp/setup", strings.NewReader(`{}`))
	missingBearer.Header.Set("Content-Type", "application/json")
	missingResponse := httptest.NewRecorder()
	server.handleAdminTOTP(missingResponse, missingBearer)
	if missingResponse.Code != http.StatusUnauthorized {
		t.Fatalf("setup TOTP without bearer token = %d %s", missingResponse.Code, missingResponse.Body)
	}
}
