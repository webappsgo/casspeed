package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"golang.org/x/crypto/argon2"
)

type setupAPIDraft struct {
	Data                      admin.SetupWizardData
	AdminPasswordHash         string
	CurrentStep               int
	TokenIssued               bool
	TokenAcknowledged         bool
	APITokenHash              string
	APITokenPrefix            string
	Enable2FA                 bool
	TOTPEncryptedSecret       string
	RecoveryCodeHashes        []string
	TOTPAcknowledgementIDHash string
	RecoveryKeysAcknowledged  bool
}

type setupWebFlowContextKey struct{}

var setupAPIDrafts = struct {
	sync.Mutex
	items map[string]*setupAPIDraft
}{items: make(map[string]*setupAPIDraft)}

var setupRecoveryMu sync.Mutex

func (s *Server) setupAPIKey(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if !s.validateFirstRunSetupToken(r.Context(), token) {
		return "", false
	}
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:]), true
}

func (s *Server) loadSetupAPIDraft(r *http.Request, key string) (*setupAPIDraft, error) {
	if progressStore, ok := s.Store.(store.SetupProgressStore); ok {
		key = "active"
		encoded, err := progressStore.GetSetupProgress(r.Context(), key)
		if err != nil || encoded == "" {
			return nil, err
		}
		plaintext, err := s.decryptTOTPSecret(encoded)
		if err != nil {
			return nil, err
		}
		var draft setupAPIDraft
		if err := json.Unmarshal(plaintext, &draft); err != nil {
			return nil, err
		}
		return &draft, nil
	}
	setupAPIDrafts.Lock()
	defer setupAPIDrafts.Unlock()
	return setupAPIDrafts.items[key], nil
}

func (s *Server) ensurePendingSetupAdmin(ctx context.Context, draft *setupAPIDraft) error {
	if draft == nil || draft.AdminPasswordHash == "" {
		return nil
	}
	pendingStore, ok := s.Store.(store.SetupPendingAdminStore)
	if !ok {
		return fmt.Errorf("pending primary admin storage is unavailable")
	}
	existing, err := s.Store.GetAdminByUsername(ctx, draft.Data.AdminUsername)
	if err != nil {
		return err
	}
	if existing != nil {
		if !existing.Enabled && existing.Role == "primary" && existing.Password == draft.AdminPasswordHash {
			return nil
		}
		return fmt.Errorf("primary admin username is already in use")
	}
	now := time.Now().UTC()
	return pendingStore.CreatePendingSetupAdmin(ctx, &model.Admin{Username: draft.Data.AdminUsername, Email: draft.Data.AdminEmail, Password: draft.AdminPasswordHash, PasswordChangedAt: &now, Role: "primary"})
}

func (s *Server) saveSetupAPIDraft(r *http.Request, key string, draft *setupAPIDraft) error {
	if progressStore, ok := s.Store.(store.SetupProgressStore); ok {
		key = "active"
		plaintext, err := json.Marshal(draft)
		if err != nil {
			return err
		}
		encoded, err := s.encryptTOTPSecret(plaintext)
		if err != nil {
			return err
		}
		return progressStore.SaveSetupProgress(r.Context(), key, encoded)
	}
	setupAPIDrafts.Lock()
	setupAPIDrafts.items[key] = draft
	setupAPIDrafts.Unlock()
	return nil
}

func setupPendingSteps(draft *setupAPIDraft) []string {
	if draft == nil {
		return []string{"account", "token", "config", "security", "services"}
	}
	steps := make([]string, 0, 6)
	if draft.CurrentStep < 1 {
		steps = append(steps, "account")
	}
	if !draft.TokenIssued {
		steps = append(steps, "token")
	} else if !draft.TokenAcknowledged {
		steps = append(steps, "token_acknowledgement")
	}
	if draft.CurrentStep < 3 {
		steps = append(steps, "config")
	}
	if draft.CurrentStep < 4 || draft.Enable2FA && !draft.RecoveryKeysAcknowledged {
		steps = append(steps, "security")
	}
	if draft.CurrentStep < 5 {
		steps = append(steps, "services")
	}
	return steps
}

func (s *Server) handleAdminSetupAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		if _, ok := s.setupAPIKey(r); !ok {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		completed, err := s.Store.GetSetupComplete(r.Context())
		if err != nil {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("setup status read failed: %v", err)
			}
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		var draft *setupAPIDraft
		if key, ok := s.setupAPIKey(r); ok {
			var loadErr error
			draft, loadErr = s.loadSetupAPIDraft(r, key)
			if loadErr != nil {
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
				return
			}
		}
		status := map[string]string{"account": "pending", "token": "pending", "config": "pending", "security": "pending", "services": "pending"}
		if draft != nil {
			if draft.CurrentStep >= 1 {
				status["account"] = "done"
			}
			if draft.TokenIssued && draft.TokenAcknowledged {
				status["token"] = "done"
			}
			if draft.CurrentStep >= 3 {
				status["config"] = "done"
			}
			if draft.CurrentStep >= 4 && (!draft.Enable2FA || draft.RecoveryKeysAcknowledged) {
				status["security"] = "done"
			}
			if draft.CurrentStep >= 5 {
				status["services"] = "done"
			}
		}
		if completed {
			for name := range status {
				status[name] = "done"
			}
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"steps": status}})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}

	action := path.Base(strings.TrimSuffix(r.URL.Path, "/"))
	if action == "verify" {
		s.handleSetupAPIVerify(w, r)
		return
	}
	if action == "recovery" {
		s.handleSetupAPIRecovery(w, r)
		return
	}
	if admin.IsSetupComplete() {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	key, ok := s.setupAPIKey(r)
	if !ok {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	completed, err := s.Store.GetSetupComplete(r.Context())
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("setup status read failed: %v", err)
		}
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if completed {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}

	draft, loadErr := s.loadSetupAPIDraft(r, key)
	if loadErr != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if draft == nil {
		draft = &setupAPIDraft{}
	}
	if err := s.ensurePendingSetupAdmin(r.Context(), draft); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	var issuedToken string
	switch action {
	case "account":
		err = s.setupAPIAccount(r, draft)
	case "token":
		err = s.setupAPIToken(draft)
		if err == nil {
			issuedToken = draft.Data.AdminAPIToken
			draft.Data.AdminAPIToken = ""
			draft.TokenAcknowledged = r.Context().Value(setupWebFlowContextKey{}) != true
		}
	case "config":
		err = s.setupAPIConfig(r, draft)
	case "security":
		err = s.setupAPISecurity(r, draft)
	case "services":
		err = s.setupAPIServices(r, draft)
	case "complete":
		s.handleSetupAPIComplete(w, r, key)
		return
	default:
		err = fmt.Errorf("unknown setup step")
	}
	if err != nil {
		if strings.Contains(err.Error(), "out of sequence") || strings.Contains(err.Error(), "requires completed account") {
			writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER", "pending_steps": setupPendingSteps(draft)})
			return
		}
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if action == "token" {
		tokenHash := sha256.Sum256([]byte(issuedToken))
		draft.APITokenHash = hex.EncodeToString(tokenHash[:])
		draft.APITokenPrefix = issuedToken[:8]
	}
	if err := s.saveSetupAPIDraft(r, key, draft); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if action == "account" {
		if err := s.ensurePendingSetupAdmin(r.Context(), draft); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
	}
	currentStep := draft.CurrentStep
	response := map[string]any{"ok": true, "current_step": currentStep}
	if action == "token" {
		response["api_token"] = issuedToken
	}
	writeUserJSON(w, http.StatusOK, response)
}

func (s *Server) handleSetupAPIVerify(w http.ResponseWriter, r *http.Request) {
	if recovery, pending := admin.CurrentSetupRecoveryState(); pending {
		token := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
		if !admin.ValidateSetupToken(token) {
			writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
			return
		}
		if recovery.Scope == "credentials" {
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "scope": "credentials"})
			return
		}
		if s.Logger == nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		releaseClaim, claimErr := s.claimSetupRecovery(r.Context())
		if claimErr != nil {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER"})
			return
		}
		account, accountErr := s.primaryAdminAccountByStore(r.Context())
		if accountErr != nil || account == nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		if err := s.Logger.AuditLogError("admin.restore_verified", map[string]any{"username": account.Username, "recovery_ref": hex.EncodeToString(recovery.Hash)[:12]}); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		if err := s.clearSetupRecoveryMarker(r.Context(), recovery); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if err := releaseClaim(); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "scope": "restore"})
		return
	}
	completed, err := s.Store.GetSetupComplete(r.Context())
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("setup status read failed: %v", err)
		}
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if completed {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	setupToken := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if !s.validateFirstRunSetupToken(r.Context(), setupToken) {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	keyHash := sha256.Sum256([]byte(setupToken))
	draft, err := s.loadSetupAPIDraft(r, hex.EncodeToString(keyHash[:]))
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	step := 0
	username := ""
	email := ""
	tokenAcknowledged := false
	if draft != nil {
		step = draft.CurrentStep
		username = draft.Data.AdminUsername
		email = draft.Data.AdminEmail
		tokenAcknowledged = draft.TokenAcknowledged
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "current_step": step, "admin_username": username, "admin_email": email, "token_acknowledged": tokenAcknowledged})
}

func (s *Server) primaryAdminAccountByStore(ctx context.Context) (*model.Admin, error) {
	recoveryStore, ok := s.Store.(store.PrimaryAdminRecoveryStore)
	if !ok {
		return nil, fmt.Errorf("primary admin recovery storage is unavailable")
	}
	return recoveryStore.GetPrimaryAdmin(ctx)
}

func (s *Server) handleSetupAPIRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	setupRecoveryMu.Lock()
	defer setupRecoveryMu.Unlock()
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	recovery, pending := admin.CurrentSetupRecoveryState()
	if !pending || recovery.Scope != "credentials" {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER"})
		return
	}
	recoveryToken := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if !admin.ValidateSetupToken(recoveryToken) {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	var input struct {
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if err := s.validateUserPassword(input.Password); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	account, err := s.primaryAdminAccountByStore(r.Context())
	if err != nil || account == nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER"})
		return
	}
	if s.Logger == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	recoveryStore, ok := s.Store.(store.PrimaryAdminRecoveryStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	sessions, ok := s.Store.(store.AdminSessionRevocationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if admin.VerifyPassword(input.Password, account.Password) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if lifecycle, ok := s.Store.(interface {
		PasswordHistory(context.Context, string, string) ([]string, error)
	}); ok {
		history, historyErr := lifecycle.PasswordHistory(r.Context(), "admin", strconv.Itoa(account.ID))
		if historyErr != nil || passwordMatchesHistory(input.Password, history, true) {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
	}
	secret, err := rotateTokenSecret("adm_")
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	digest := sha256.Sum256([]byte(secret))
	now := time.Now().UTC()
	expiresAt := s.defaultTokenExpiry(now)
	if expiresAt != nil {
		_, maxExpiry := s.tokenExpiryDurations()
		maximum := now.Add(maxExpiry)
		if expiresAt.After(maximum) {
			expiresAt = &maximum
		}
	}
	replacementToken := &model.APIToken{OwnerType: "admin", OwnerID: strconv.Itoa(account.ID), Name: "profile", Token: hex.EncodeToString(digest[:]), TokenPrefix: secret[:8], TokenLast4: secret[len(secret)-4:], Scope: "global", ExpiresAt: expiresAt, CreatedAt: now}
	releaseClaim, claimErr := s.claimSetupRecovery(r.Context())
	if claimErr != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER"})
		return
	}
	if err := recoveryStore.RecoverPrimaryAdminCredentials(r.Context(), account.ID, admin.HashPassword(input.Password), now, s.passwordHistoryCount(), replacementToken); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if sessions.DeleteAdminSessionsByAdminID(r.Context(), account.ID) != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	recoveryRef := hex.EncodeToString(recovery.Hash)[:12]
	if err := s.Logger.AuditLogError("admin.credentials_recovered", map[string]any{"username": account.Username, "recovery_ref": recoveryRef}); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if recovery.ReplacesRestore {
		if err := s.Logger.AuditLogError("admin.restore_verified", map[string]any{"username": account.Username, "recovery_ref": recoveryRef}); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
	}
	if err := s.clearSetupRecoveryMarker(r.Context(), recovery); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if err := releaseClaim(); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"token": secret}})
}

func (s *Server) setupAPIAccount(r *http.Request, draft *setupAPIDraft) error {
	if draft.CurrentStep != 0 {
		return fmt.Errorf("setup account step is out of sequence")
	}
	var input struct {
		Username string `json:"admin_username"`
		Email    string `json:"admin_email"`
		Password string `json:"admin_password"`
	}
	if err := decodeSetupJSON(nil, r, &input); err != nil {
		return fmt.Errorf("invalid admin account request")
	}
	input.Username = strings.TrimSpace(input.Username)
	if len(input.Username) < 3 || len(input.Username) > 30 || input.Password == "" {
		return fmt.Errorf("admin username and password are required")
	}
	if strings.EqualFold(input.Username, "administrator") || setupReservedAdminName(input.Username) {
		return fmt.Errorf("admin username is reserved")
	}
	data := admin.SetupWizardData{AdminUsername: input.Username, AdminEmail: input.Email, AdminPassword: input.Password}
	if err := admin.ValidateSetupData(&data); err != nil {
		return err
	}
	draft.Data.AdminUsername = data.AdminUsername
	draft.Data.AdminEmail = data.AdminEmail
	if _, ok := s.Store.(store.SetupPendingAdminStore); ok {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return fmt.Errorf("secure admin password")
		}
		draft.AdminPasswordHash = hex.EncodeToString(salt) + ":" + hex.EncodeToString(argon2.IDKey([]byte(data.AdminPassword), salt, 1, 64*1024, 4, 32))
	} else {
		draft.Data.AdminPassword = data.AdminPassword
	}
	draft.CurrentStep = 1
	return nil
}

func setupReservedAdminName(name string) bool {
	reserved := map[string]struct{}{"admins": {}, "agents": {}, "announcements": {}, "backup": {}, "branding": {}, "breaches": {}, "cluster": {}, "compliance": {}, "database": {}, "domains": {}, "email": {}, "footer": {}, "info": {}, "logs": {}, "maintenance": {}, "metrics": {}, "moderation": {}, "network": {}, "nodes": {}, "notifications": {}, "notify": {}, "orgs": {}, "pages": {}, "privacy": {}, "reports": {}, "restart": {}, "roles": {}, "scheduler": {}, "security": {}, "seo": {}, "settings": {}, "setup": {}, "ssl": {}, "stats": {}, "status": {}, "tracking": {}, "update": {}, "updates": {}, "url": {}, "users": {}, "web": {}}
	_, exists := reserved[strings.ToLower(strings.TrimSpace(name))]
	return exists
}

func (s *Server) setupAPIToken(draft *setupAPIDraft) error {
	if draft.CurrentStep < 1 || draft.CurrentStep > 5 || draft.CurrentStep > 1 && !draft.TokenIssued {
		return fmt.Errorf("setup API token requires completed account details")
	}
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const length = 32
	token := make([]byte, length)
	limit := big.NewInt(int64(len(alphabet)))
	for i := range token {
		index, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return fmt.Errorf("generate API token")
		}
		token[i] = alphabet[index.Int64()]
	}
	draft.Data.AdminAPIToken = "adm_" + string(token)
	draft.TokenIssued = true
	if draft.CurrentStep < 2 {
		draft.CurrentStep = 2
	}
	return nil
}

func (s *Server) setupAPIConfig(r *http.Request, draft *setupAPIDraft) error {
	if draft.CurrentStep < 2 || draft.CurrentStep > 5 || !draft.TokenIssued {
		return fmt.Errorf("server configuration step is out of sequence")
	}
	var input struct {
		AppName           string `json:"app_name"`
		Domain            string `json:"domain"`
		Mode              string `json:"mode"`
		Timezone          string `json:"timezone"`
		TokenAcknowledged bool   `json:"token_acknowledged"`
	}
	if err := decodeSetupJSON(nil, r, &input); err != nil {
		return fmt.Errorf("invalid server configuration")
	}
	passwordForValidation := draft.Data.AdminPassword
	if draft.AdminPasswordHash != "" {
		passwordForValidation = "validated"
	}
	data := admin.SetupWizardData{AdminUsername: draft.Data.AdminUsername, AdminEmail: draft.Data.AdminEmail, AdminPassword: passwordForValidation, AdminAPIToken: draft.Data.AdminAPIToken, AppName: input.AppName, Domain: input.Domain, Mode: input.Mode}
	if err := admin.ValidateSetupData(&data); err != nil {
		return err
	}
	if data.Domain != "" && !validHostname(data.Domain) {
		return fmt.Errorf("domain must be a valid hostname")
	}
	if r.Context().Value(setupWebFlowContextKey{}) == true {
		if !input.TokenAcknowledged {
			return fmt.Errorf("acknowledge saving the generated API token before continuing")
		}
		draft.TokenAcknowledged = true
	}
	s.configMu.Lock()
	previous := *s.Config
	if data.AppName != "" {
		s.Config.Server.Branding.Title = data.AppName
	}
	if data.Domain != "" {
		s.Config.Server.FQDN = data.Domain
	}
	s.Config.Server.Mode = data.Mode
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return err
	}
	if err := config.SavePreservingSecrets(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return fmt.Errorf("unable to save server configuration")
	}
	s.configMu.Unlock()
	draft.Data.AppName, draft.Data.Domain, draft.Data.Mode = data.AppName, data.Domain, data.Mode
	if draft.CurrentStep < 3 {
		draft.CurrentStep = 3
	}
	return nil
}

func (s *Server) setupAPISecurity(r *http.Request, draft *setupAPIDraft) error {
	if draft.CurrentStep < 3 || draft.CurrentStep > 5 {
		return fmt.Errorf("security settings step is out of sequence")
	}
	var input struct {
		BackupPassword       string `json:"backup_password"`
		ConfirmPassword      string `json:"confirm_password"`
		TwoFactor            bool   `json:"two_factor"`
		LegacyBackupPassword string `json:"backup_encryption_password"`
		LegacyTwoFactor      bool   `json:"enable_2fa"`
	}
	if err := decodeSetupJSON(nil, r, &input); err != nil {
		return fmt.Errorf("invalid security settings")
	}
	if input.BackupPassword == "" {
		input.BackupPassword = input.LegacyBackupPassword
	}
	if input.ConfirmPassword != "" && input.ConfirmPassword != input.BackupPassword {
		return fmt.Errorf("backup encryption passwords do not match")
	}
	enable2FA := input.TwoFactor || input.LegacyTwoFactor
	if enable2FA && (draft.TOTPEncryptedSecret == "" || len(draft.RecoveryCodeHashes) == 0 || !draft.RecoveryKeysAcknowledged) {
		return fmt.Errorf("complete TOTP enrollment and recovery-key acknowledgment before enabling 2FA")
	}
	s.configMu.Lock()
	previousPassword := s.Config.Server.Backup.Encryption.Password
	previousEnabled := s.Config.Server.Backup.Encryption.Enabled
	previousUnreadable := s.Config.Server.Backup.Encryption.PasswordUnreadable
	if err := config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), input.BackupPassword); err != nil {
		s.configMu.Unlock()
		return fmt.Errorf("unable to save backup encryption password")
	}
	s.Config.Server.Backup.Encryption.Password = input.BackupPassword
	s.Config.Server.Backup.Encryption.PasswordUnreadable = false
	s.Config.Server.Backup.Encryption.Enabled = input.BackupPassword != ""
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		_ = config.SaveBackupEncryptionPassword(filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml"), s.currentEncryptionKey(), previousPassword)
		s.Config.Server.Backup.Encryption.Password = previousPassword
		s.Config.Server.Backup.Encryption.PasswordUnreadable = previousUnreadable
		s.Config.Server.Backup.Encryption.Enabled = previousEnabled
		s.configMu.Unlock()
		return fmt.Errorf("unable to save backup encryption settings")
	}
	s.configMu.Unlock()
	draft.Enable2FA = enable2FA
	if draft.CurrentStep < 4 {
		draft.CurrentStep = 4
	}
	return nil
}

func (s *Server) setupAPIServices(r *http.Request, draft *setupAPIDraft) error {
	if draft.CurrentStep < 4 || draft.CurrentStep > 5 {
		return fmt.Errorf("optional services step is out of sequence")
	}
	var input struct {
		EnableSSL   bool `json:"enable_ssl"`
		EnableUsers bool `json:"enable_users"`
	}
	if err := decodeSetupJSON(nil, r, &input); err != nil {
		return fmt.Errorf("invalid services configuration")
	}
	s.configMu.Lock()
	previous := *s.Config
	s.Config.Server.SSL.Enabled = input.EnableSSL
	s.Config.Server.Users.Enabled = input.EnableUsers
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return fmt.Errorf("unable to save services configuration")
	}
	s.configMu.Unlock()
	draft.Data.EnableSSL, draft.Data.EnableUsers = input.EnableSSL, input.EnableUsers
	draft.CurrentStep = 5
	return nil
}

func (s *Server) handleSetupAPIComplete(w http.ResponseWriter, r *http.Request, key string) {
	draft, err := s.loadSetupAPIDraft(r, key)
	if err != nil || draft == nil || draft.CurrentStep != 5 || !draft.TokenIssued || !draft.TokenAcknowledged || draft.APITokenHash == "" {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict), "error_code": "SETUP_STEP_ORDER", "pending_steps": setupPendingSteps(draft)})
		return
	}
	data := draft.Data
	enable2FA := draft.Enable2FA
	encryptedTOTPSecret := draft.TOTPEncryptedSecret
	recoveryHashes := append([]string(nil), draft.RecoveryCodeHashes...)
	recoveryAcknowledged := draft.RecoveryKeysAcknowledged
	if admin.IsSetupComplete() {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	passwordHash := draft.AdminPasswordHash
	if passwordHash == "" {
		passwordSalt := make([]byte, 16)
		if _, err := rand.Read(passwordSalt); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		passwordHash = hex.EncodeToString(passwordSalt) + ":" + hex.EncodeToString(argon2.IDKey([]byte(data.AdminPassword), passwordSalt, 1, 64*1024, 4, 32))
	}
	now := time.Now().UTC()
	account := &model.Admin{Username: data.AdminUsername, Email: data.AdminEmail, Password: passwordHash, PasswordChangedAt: &now, Role: "primary", Enabled: true, APITokenHash: draft.APITokenHash, APITokenPrefix: draft.APITokenPrefix, CreatedAt: now, UpdatedAt: now}
	var totp *model.AdminTOTPSecret
	if enable2FA {
		if encryptedTOTPSecret == "" || len(recoveryHashes) == 0 || !recoveryAcknowledged {
			writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		totp = &model.AdminTOTPSecret{EncryptedSecret: encryptedTOTPSecret, Enabled: true, RecoveryCodeHashes: recoveryHashes}
	}
	completionStore, ok := s.Store.(store.SetupCompletionStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if err := completionStore.CompleteSetup(r.Context(), account, totp); err != nil {
		writeUserJSON(w, http.StatusConflict, map[string]any{"error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	if stateStore, ok := s.Store.(admin.SharedSetupTokenDeleteStore); ok {
		if err := s.deleteSharedFirstRunSetupToken(r.Context(), stateStore); err != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("completed setup token cleanup failed: %v", err)
		}
	}
	admin.MarkSetupComplete()
	if progressStore, ok := s.Store.(store.SetupProgressStore); ok {
		_ = progressStore.DeleteSetupProgress(r.Context(), "active")
	} else {
		setupAPIDrafts.Lock()
		delete(setupAPIDrafts.items, key)
		setupAPIDrafts.Unlock()
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"message": serverAdminText(r, "setup.completed_successfully")}})
}

func decodeSetupJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	reader := io.LimitReader(r.Body, (32<<10)+1)
	if w != nil {
		reader = http.MaxBytesReader(w, r.Body, 32<<10)
	}
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("request body must contain exactly one JSON value")
	}
	return nil
}
