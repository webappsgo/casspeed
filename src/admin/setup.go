package admin

import (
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
	setupTokenHash []byte
	setupTokenPath string
	setupCompleted bool
	setupMutex     sync.RWMutex
)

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
	if setupCompleted {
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
		if decodeErr != nil || len(hash) != sha256.Size {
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
		return "", fmt.Errorf("setup is already complete")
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
	_, writeErr := tmp.WriteString(hex.EncodeToString(hash[:]) + "\n")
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

	if setupCompleted {
		return false
	}

	if setupTokenPath != "" {
		stored, err := os.ReadFile(setupTokenPath)
		if err != nil {
			return false
		}
		storedHash, err := hex.DecodeString(strings.TrimSpace(string(stored)))
		if err != nil || len(storedHash) != sha256.Size {
			return false
		}
		setupTokenHash = storedHash
	}
	if len(token) != 32 || len(setupTokenHash) != sha256.Size {
		return false
	}
	decoded, err := hex.DecodeString(token)
	if err != nil || len(decoded) != 16 {
		return false
	}
	hash := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(hash[:], setupTokenHash) == 1
}

// MarkSetupComplete marks setup as completed and invalidates the token
func MarkSetupComplete() {
	setupMutex.Lock()
	defer setupMutex.Unlock()

	setupCompleted = true
	setupTokenHash = nil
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
