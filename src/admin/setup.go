package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// SetupCSRFToken derives a request token from the bearer setup credential.
func SetupCSRFToken(token string) string {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = mac.Write([]byte("casspeed-setup-form-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// ValidateSetupCSRF checks the setup form token in constant time.
func ValidateSetupCSRF(token, csrf string) bool {
	expected := SetupCSRFToken(token)
	return len(csrf) == len(expected) && hmac.Equal([]byte(csrf), []byte(expected))
}

var (
	setupTokenHash        []byte
	setupTokenPath        string
	setupTokenExternal    bool
	setupCompleted        bool
	setupRecoveryState    SetupRecoveryState
	setupRecoveryExternal bool
	setupMutex            sync.RWMutex
)

const SharedSetupTokenKey = "setup.token"

type SharedSetupTokenStore interface {
	GetClusterState(context.Context, string) (string, error)
	CompareAndSwapClusterState(context.Context, string, string, string, *string) (bool, error)
}

type SharedSetupTokenDeleteStore interface {
	SharedSetupTokenStore
	DeleteClusterState(context.Context, string, string, *string) (bool, error)
}

// InitializeSharedSetupToken reconciles first-run setup state in shared storage.
func InitializeSharedSetupToken(ctx context.Context, stateStore SharedSetupTokenStore, complete bool) (string, bool, error) {
	if stateStore == nil {
		return "", false, fmt.Errorf("shared setup token state is unavailable")
	}
	if complete {
		deleter, ok := stateStore.(interface {
			DeleteClusterState(context.Context, string, string, *string) (bool, error)
		})
		if !ok {
			return "", false, fmt.Errorf("shared setup token deletion is unavailable")
		}
		for attempt := 0; attempt < 4; attempt++ {
			current, err := stateStore.GetClusterState(ctx, SharedSetupTokenKey)
			if err != nil {
				return "", false, err
			}
			if current == "" {
				SetExternalSetupTokenHash(nil, false)
				return "", false, nil
			}
			deleted, err := deleter.DeleteClusterState(ctx, SharedSetupTokenKey, current, nil)
			if err != nil {
				return "", false, err
			}
			if deleted {
				SetExternalSetupTokenHash(nil, false)
				return "", false, nil
			}
		}
		return "", false, fmt.Errorf("shared setup token changed during completion reconciliation")
	}
	for attempt := 0; attempt < 4; attempt++ {
		current, err := stateStore.GetClusterState(ctx, SharedSetupTokenKey)
		if err != nil {
			return "", false, err
		}
		if current != "" {
			hash, err := decodeSharedSetupTokenHash(current)
			if err != nil {
				return "", false, err
			}
			SetExternalSetupTokenHash(hash, true)
			return "", false, nil
		}
		token, err := GenerateSetupToken()
		if err != nil {
			return "", false, err
		}
		hash := sha256.Sum256([]byte(token))
		replaced, err := stateStore.CompareAndSwapClusterState(ctx, SharedSetupTokenKey, "", hex.EncodeToString(hash[:]), nil)
		if err != nil {
			return "", false, err
		}
		if replaced {
			SetExternalSetupTokenHash(hash[:], true)
			return token, true, nil
		}
	}
	return "", false, fmt.Errorf("shared setup token changed during initialization")
}

// RotateSharedSetupToken atomically replaces a pending shared first-run token.
func RotateSharedSetupToken(ctx context.Context, stateStore SharedSetupTokenStore) (string, error) {
	if stateStore == nil {
		return "", fmt.Errorf("shared setup token state is unavailable")
	}
	current, err := stateStore.GetClusterState(ctx, SharedSetupTokenKey)
	if err != nil {
		return "", err
	}
	if current == "" {
		return "", fmt.Errorf("setup is already complete")
	}
	if _, err := decodeSharedSetupTokenHash(current); err != nil {
		return "", err
	}
	token, err := GenerateSetupToken()
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256([]byte(token))
	replaced, err := stateStore.CompareAndSwapClusterState(ctx, SharedSetupTokenKey, current, hex.EncodeToString(hash[:]), nil)
	if err != nil {
		previousHash, decodeErr := decodeSharedSetupTokenHash(current)
		if decodeErr == nil {
			SetExternalSetupTokenHash(previousHash, true)
		}
		return "", err
	}
	if !replaced {
		previousHash, decodeErr := decodeSharedSetupTokenHash(current)
		if decodeErr == nil {
			SetExternalSetupTokenHash(previousHash, true)
		}
		return "", fmt.Errorf("shared setup token changed; retry token rotation")
	}
	SetExternalSetupTokenHash(hash[:], true)
	return token, nil
}

func decodeSharedSetupTokenHash(value string) ([]byte, error) {
	hash, err := hex.DecodeString(value)
	if err != nil || len(hash) != sha256.Size || strings.ToLower(value) != value {
		return nil, fmt.Errorf("shared setup token hash is invalid")
	}
	return hash, nil
}

// SetExternalSetupTokenHash loads the pending setup hash from shared storage.
func SetExternalSetupTokenHash(hash []byte, pending bool) {
	setupMutex.Lock()
	defer setupMutex.Unlock()
	setupTokenPath = ""
	setupRecoveryExternal = false
	setupRecoveryState = SetupRecoveryState{}
	setupTokenExternal = pending && len(hash) == sha256.Size
	if setupTokenExternal {
		setupTokenHash = append(setupTokenHash[:0], hash...)
		return
	}
	setupTokenHash = nil
}

// SetupRecoveryState describes a root-authorized primary-admin recovery marker.
type SetupRecoveryState struct {
	Scope           string
	Hash            []byte
	ReplacesRestore bool
}

// ReadSetupRecoveryState reads a persisted recovery marker without exposing the token.
func ReadSetupRecoveryState(path string) (SetupRecoveryState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return SetupRecoveryState{}, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 1 || len(lines) > 2 {
		return SetupRecoveryState{}, fmt.Errorf("setup token file has invalid lines")
	}
	parts := strings.SplitN(lines[0], ":", 3)
	if len(parts) == 2 && parts[0] == "recovery" {
		hash, err := hex.DecodeString(parts[1])
		if err == nil && len(hash) == sha256.Size && len(lines) == 1 {
			return SetupRecoveryState{Scope: "restore", Hash: hash}, nil
		}
	}
	if len(parts) != 3 || parts[0] != "recovery" || (parts[1] != "restore" && parts[1] != "credentials") {
		return SetupRecoveryState{}, fmt.Errorf("setup token file has no valid recovery marker")
	}
	hash, err := hex.DecodeString(parts[2])
	if err != nil || len(hash) != sha256.Size {
		return SetupRecoveryState{}, fmt.Errorf("setup token hash file is invalid")
	}
	state := SetupRecoveryState{Scope: parts[1], Hash: hash}
	if len(lines) == 2 {
		if lines[1] != "replaces:restore" || state.Scope != "credentials" {
			return SetupRecoveryState{}, fmt.Errorf("setup token recovery marker is invalid")
		}
		state.ReplacesRestore = true
	}
	return state, nil
}

// CreateSetupRecoveryToken atomically stores a new root-issued recovery token hash.
func CreateSetupRecoveryToken(path, scope string) (string, error) {
	if scope != "credentials" && scope != "restore" {
		return "", fmt.Errorf("unsupported setup recovery scope")
	}
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("setup token path is required")
	}
	setupMutex.Lock()
	defer setupMutex.Unlock()

	replacesRestore := false
	if old, err := ReadSetupRecoveryState(path); err == nil && scope == "credentials" && (old.Scope == "restore" || old.ReplacesRestore) {
		replacesRestore = true
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup recovery token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	contents := fmt.Sprintf("recovery:%s:%s\n", scope, hex.EncodeToString(hash[:]))
	if replacesRestore {
		contents += "replaces:restore\n"
	}
	if err := writeSetupTokenFile(path, contents, true); err != nil {
		return "", err
	}
	setupTokenPath = path
	setupTokenHash = append(setupTokenHash[:0], hash[:]...)
	return token, nil
}

func writeSetupTokenFile(path, contents string, replace bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create setup token directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("secure setup token directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".setup-token-*")
	if err != nil {
		return fmt.Errorf("stage setup token: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if replace {
		if _, err := os.Stat(path); err == nil {
			if err := preserveSetupTokenOwner(tmpPath, path); err != nil {
				_ = tmp.Close()
				return fmt.Errorf("preserve setup token owner: %w", err)
			}
		}
	}
	if _, err := tmp.WriteString(contents); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write setup token: %w", err)
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("sync setup token: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("replace setup token: %w", err)
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	return nil
}

// ClearSetupRecoveryMarker removes the recovery marker after its audit record is durable.
func ClearSetupRecoveryMarker(expected SetupRecoveryState) error {
	setupMutex.Lock()
	defer setupMutex.Unlock()
	if setupTokenPath == "" {
		return fmt.Errorf("setup recovery marker is unavailable")
	}
	current, err := ReadSetupRecoveryState(setupTokenPath)
	if err != nil {
		return err
	}
	if current.Scope != expected.Scope || current.ReplacesRestore != expected.ReplacesRestore || !hmac.Equal(current.Hash, expected.Hash) {
		return fmt.Errorf("setup recovery marker changed during recovery")
	}
	if err := os.Remove(setupTokenPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	setupTokenHash = nil
	return nil
}

// SetupRecoveryPending reports whether the persisted setup token is a recovery marker.
func SetupRecoveryPending() bool {
	setupMutex.RLock()
	path := setupTokenPath
	if setupRecoveryExternal && setupRecoveryState.Scope != "" {
		setupMutex.RUnlock()
		return true
	}
	setupMutex.RUnlock()
	if path == "" {
		return false
	}
	_, err := ReadSetupRecoveryState(path)
	return err == nil
}

// CurrentSetupRecoveryState returns the active recovery marker, if present.
func CurrentSetupRecoveryState() (SetupRecoveryState, bool) {
	setupMutex.RLock()
	path := setupTokenPath
	if setupRecoveryExternal && setupRecoveryState.Scope != "" {
		state := SetupRecoveryState{Scope: setupRecoveryState.Scope, Hash: append([]byte(nil), setupRecoveryState.Hash...), ReplacesRestore: setupRecoveryState.ReplacesRestore}
		setupMutex.RUnlock()
		return state, true
	}
	setupMutex.RUnlock()
	if path == "" {
		return SetupRecoveryState{}, false
	}
	state, err := ReadSetupRecoveryState(path)
	return state, err == nil
}

// SetExternalSetupRecoveryState loads a shared-database recovery marker into process memory.
func SetExternalSetupRecoveryState(state SetupRecoveryState, pending bool) {
	setupMutex.Lock()
	defer setupMutex.Unlock()
	setupTokenPath = ""
	setupTokenExternal = false
	setupRecoveryExternal = pending && len(state.Hash) == sha256.Size && (state.Scope == "restore" || state.Scope == "credentials")
	if setupRecoveryExternal {
		setupRecoveryState = SetupRecoveryState{Scope: state.Scope, Hash: append([]byte(nil), state.Hash...), ReplacesRestore: state.ReplacesRestore}
		setupTokenHash = append(setupTokenHash[:0], state.Hash...)
		return
	}
	setupRecoveryState = SetupRecoveryState{}
	setupTokenHash = nil
}

// ClearExternalSetupRecoveryState clears the process copy after shared state deletion.
func ClearExternalSetupRecoveryState() {
	setupMutex.Lock()
	defer setupMutex.Unlock()
	setupRecoveryExternal = false
	setupTokenExternal = false
	setupRecoveryState = SetupRecoveryState{}
	setupTokenHash = nil
}

// GenerateSetupToken generates a one-time setup token
// Format: 32 hexadecimal characters (128-bit random), no dashes
// Example: a1b2c3d4e5f67890abcdef1234567890
func GenerateSetupToken() (string, error) {
	setupMutex.Lock()
	defer setupMutex.Unlock()

	// Generate 16 random bytes (128 bits)
	bytes := make([]byte, 16)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generating random bytes: %w", err)
	}

	// Convert to hex string (32 chars)
	token := hex.EncodeToString(bytes)
	hash := sha256.Sum256([]byte(token))
	setupTokenHash = append(setupTokenHash[:0], hash[:]...)
	setupTokenPath = ""
	setupTokenExternal = false

	return token, nil
}

// LoadOrCreateSetupToken stores only a SHA-256 hash and returns plaintext only on first creation.
func LoadOrCreateSetupToken(path string) (string, bool, error) {
	if strings.TrimSpace(path) == "" {
		return "", false, fmt.Errorf("setup token path is required")
	}
	setupMutex.Lock()
	defer setupMutex.Unlock()
	setupTokenPath = path
	setupTokenExternal = false
	setupRecoveryExternal = false
	setupRecoveryState = SetupRecoveryState{}
	if setupCompleted {
		if recovery, recoveryErr := ReadSetupRecoveryState(path); recoveryErr == nil {
			if err := os.Chmod(path, 0600); err != nil {
				return "", false, fmt.Errorf("secure setup token file: %w", err)
			}
			setupTokenHash = append(setupTokenHash[:0], recovery.Hash...)
			return "", false, nil
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "", false, fmt.Errorf("remove completed setup token: %w", err)
		}
		setupTokenHash = nil
		return "", false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return "", false, fmt.Errorf("create setup token directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return "", false, fmt.Errorf("secure setup token directory: %w", err)
	}
	data, err := os.ReadFile(path)
	if err == nil {
		hash, decodeErr := hex.DecodeString(strings.TrimSpace(string(data)))
		if recovery, recoveryErr := ReadSetupRecoveryState(path); recoveryErr == nil {
			hash = recovery.Hash
		} else if decodeErr != nil || len(hash) != sha256.Size {
			return "", false, fmt.Errorf("setup token hash file is invalid")
		}
		if err := os.Chmod(path, 0600); err != nil {
			return "", false, fmt.Errorf("secure setup token file: %w", err)
		}
		setupTokenHash = hash
		return "", false, nil
	}
	if !os.IsNotExist(err) {
		return "", false, fmt.Errorf("read setup token file: %w", err)
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", false, fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if os.IsExist(err) {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return "", false, fmt.Errorf("read concurrently created setup token: %w", readErr)
			}
			existingHash, decodeErr := hex.DecodeString(strings.TrimSpace(string(data)))
			if decodeErr != nil || len(existingHash) != sha256.Size {
				return "", false, fmt.Errorf("setup token hash file is invalid")
			}
			setupTokenHash = existingHash
			return "", false, nil
		}
		return "", false, fmt.Errorf("create setup token file: %w", err)
	}
	if _, err := file.WriteString(hex.EncodeToString(hash[:]) + "\n"); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", false, fmt.Errorf("write setup token hash: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", false, fmt.Errorf("sync setup token hash: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", false, fmt.Errorf("close setup token file: %w", err)
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	setupTokenHash = append(setupTokenHash[:0], hash[:]...)
	return token, true, nil
}

// RotatePendingSetupToken replaces the stored hash before returning a new token.
func RotatePendingSetupToken(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("setup token path is required")
	}
	setupMutex.Lock()
	defer setupMutex.Unlock()
	if setupCompleted {
		if recovery, recoveryErr := ReadSetupRecoveryState(path); recoveryErr == nil {
			_ = recovery
		} else {
			return "", fmt.Errorf("setup is already complete")
		}
	}
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("no pending setup token: %w", err)
	}
	secret := make([]byte, 16)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("generate setup token: %w", err)
	}
	token := hex.EncodeToString(secret)
	hash := sha256.Sum256([]byte(token))
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".setup-token-*")
	if err != nil {
		return "", fmt.Errorf("stage setup token hash: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := preserveSetupTokenOwner(tmpPath, path); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("preserve setup token owner: %w", err)
	}
	contents := hex.EncodeToString(hash[:]) + "\n"
	if recovery, recoveryErr := ReadSetupRecoveryState(path); recoveryErr == nil {
		contents = fmt.Sprintf("recovery:%s:%s\n", recovery.Scope, hex.EncodeToString(hash[:]))
		if recovery.ReplacesRestore {
			contents += "replaces:restore\n"
		}
	}
	_, writeErr := tmp.WriteString(contents)
	if err := errors.Join(writeErr, tmp.Sync(), tmp.Close()); err != nil {
		return "", fmt.Errorf("write setup token hash: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return "", fmt.Errorf("replace setup token hash: %w", err)
	}
	if directory, err := os.Open(dir); err == nil {
		_ = directory.Sync()
		_ = directory.Close()
	}
	setupTokenPath = path
	setupTokenHash = append(setupTokenHash[:0], hash[:]...)
	return token, nil
}

// ValidateSetupToken checks if the provided token matches the setup token
func ValidateSetupToken(token string) bool {
	setupMutex.Lock()
	defer setupMutex.Unlock()

	recoveryState, recoveryErr := SetupRecoveryState{}, os.ErrNotExist
	if setupRecoveryExternal && setupRecoveryState.Scope != "" {
		recoveryState = SetupRecoveryState{Scope: setupRecoveryState.Scope, Hash: append([]byte(nil), setupRecoveryState.Hash...), ReplacesRestore: setupRecoveryState.ReplacesRestore}
		recoveryErr = nil
	}

	if setupTokenPath != "" {
		stored, err := os.ReadFile(setupTokenPath)
		if err != nil {
			return false
		}
		storedHash, err := hex.DecodeString(strings.TrimSpace(string(stored)))
		if recovery, markerErr := ReadSetupRecoveryState(setupTokenPath); markerErr == nil && !setupRecoveryExternal {
			recoveryState, recoveryErr, storedHash = recovery, nil, recovery.Hash
		} else if err != nil || len(storedHash) != sha256.Size {
			return false
		}
		setupTokenHash = storedHash
	}
	if setupCompleted && recoveryErr != nil {
		return false
	}
	if len(token) != 32 || len(setupTokenHash) != sha256.Size {
		return false
	}
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 {
		return false
	}
	hash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash[:], setupTokenHash) == 1 && (!setupCompleted || recoveryState.Scope != "")
}

// MarkSetupComplete marks setup as completed and invalidates the token
func MarkSetupComplete() {
	setupMutex.Lock()
	defer setupMutex.Unlock()

	setupCompleted = true
	setupTokenHash = nil
	setupTokenExternal = false
	if setupTokenPath != "" {
		_ = os.Remove(setupTokenPath)
	}
}

// IsSetupComplete checks if initial setup has been completed
func IsSetupComplete() bool {
	setupMutex.RLock()
	defer setupMutex.RUnlock()

	return setupCompleted
}

// SetSetupComplete sets the setup complete status (for loading from DB)
func SetSetupComplete(completed bool) {
	setupMutex.Lock()
	defer setupMutex.Unlock()

	setupCompleted = completed
	setupTokenHash = nil
	setupTokenExternal = false
	setupRecoveryExternal = false
	setupRecoveryState = SetupRecoveryState{}
}

// SetupWizardData holds the data collected during setup
type SetupWizardData struct {
	// Step 1: Admin Account
	AdminUsername string `json:"admin_username"`
	AdminEmail    string `json:"admin_email"`
	AdminPassword string `json:"admin_password"`

	// Step 2: API Token (auto-generated, shown to user)
	AdminAPIToken string `json:"admin_api_token"`

	// Step 3: Server Configuration
	AppName  string `json:"app_name"`
	Domain   string `json:"domain"`
	Mode     string `json:"mode"`
	Timezone string `json:"timezone"`

	// Step 4: Security Settings
	BackupEncryptionPassword string `json:"backup_encryption_password,omitempty"`
	Enable2FA                bool   `json:"enable_2fa"`

	// Step 5: Optional Services
	EnableSSL   bool `json:"enable_ssl"`
	EnableUsers bool `json:"enable_users"`
}

// ValidateSetupData validates the setup wizard data
func ValidateSetupData(data *SetupWizardData) error {
	// Admin username required
	if data.AdminUsername == "" {
		return fmt.Errorf("admin username is required")
	}
	if len(data.AdminUsername) < 3 || len(data.AdminUsername) > 30 {
		return fmt.Errorf("admin username must be 3-30 characters")
	}
	data.AdminEmail = strings.TrimSpace(data.AdminEmail)
	parsedEmail, emailErr := mail.ParseAddress(data.AdminEmail)
	if emailErr != nil || parsedEmail.Address != data.AdminEmail || strings.ContainsAny(data.AdminEmail, "\r\n") {
		return fmt.Errorf("valid admin email address is required")
	}

	// Admin password required
	if data.AdminPassword == "" {
		return fmt.Errorf("admin password is required")
	}
	if len(data.AdminPassword) < 8 {
		return fmt.Errorf("admin password must be at least 8 characters")
	}

	// App name optional, default to "casspeed"
	if data.AppName == "" {
		data.AppName = "casspeed"
	}

	// Mode optional, default to "production"
	if data.Mode == "" {
		data.Mode = "production"
	}
	if data.Mode != "production" && data.Mode != "development" {
		return fmt.Errorf("mode must be 'production' or 'development'")
	}

	// Timezone optional, default to "America/New_York"
	if data.Timezone == "" {
		data.Timezone = "America/New_York"
	}

	return nil
}
