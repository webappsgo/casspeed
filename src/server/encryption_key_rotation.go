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
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/store"
	"gopkg.in/yaml.v3"
)

const encryptionKeyGracePeriod = 30 * 24 * time.Hour

var encryptionKeyRotationFileMu sync.Mutex

type encryptionKeyFile struct {
	values   map[string]any
	key      []byte
	version  int
	security map[string]any
}

func readEncryptionKeyFile(path string) (*encryptionKeyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, fmt.Errorf("parse secrets file: %w", err)
	}
	security, _ := values["security"].(map[string]any)
	if security == nil {
		serverValues, _ := values["server"].(map[string]any)
		security, _ = serverValues["security"].(map[string]any)
	}
	if security == nil {
		return nil, errors.New("secrets file has no encryption-key section")
	}
	encoded, _ := security["encryption_key"].(string)
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(key) != 32 {
		return nil, errors.New("secrets file has an invalid encryption key")
	}
	version, _ := security["encryption_key_version"].(int)
	if version <= 0 {
		version = 1
	}
	return &encryptionKeyFile{values: values, key: key, version: version, security: security}, nil
}

func stageEncryptionKey(path string, currentKey, nextKey []byte, nextVersion int) error {
	if len(currentKey) != 32 || len(nextKey) != 32 || nextVersion < 2 {
		return errors.New("encryption-key rotation input is invalid")
	}
	current, err := readEncryptionKeyFile(path)
	if err != nil {
		return err
	}
	if !equalBytes(current.key, currentKey) {
		return errors.New("active encryption key changed during rotation")
	}
	current.security["encryption_key"] = base64.StdEncoding.EncodeToString(nextKey)
	current.security["encryption_key_version"] = nextVersion
	current.security["encryption_key_rotated_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	data, err := yaml.Marshal(current.values)
	if err != nil {
		return fmt.Errorf("encode staged encryption key: %w", err)
	}
	return writeSyncedPrivateFile(path+".new", data)
}

func writeSyncedPrivateFile(path string, data []byte) error {
	contents := data
	if len(contents) == 0 || contents[len(contents)-1] != '\n' {
		contents = append(append([]byte(nil), contents...), '\n')
	}
	return writeSyncedPrivateFileExact(path, contents)
}

func writeSyncedPrivateFileExact(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".secrets-stage-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	cleanup := func() { _ = os.Remove(temporary) }
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		cleanup()
		return err
	}
	return syncDirectory(dir)
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	syncErr := directory.Sync()
	closeErr := directory.Close()
	if syncErr != nil || closeErr != nil {
		return errors.Join(syncErr, closeErr)
	}
	return nil
}

func commitStagedEncryptionKey(path string) error {
	if err := os.Rename(path+".new", path); err != nil {
		return fmt.Errorf("activate staged encryption key: %w", err)
	}
	return syncDirectory(filepath.Dir(path))
}

func unwrapPreviousEncryptionKey(wrapped string, currentKey []byte) ([]byte, error) {
	if !strings.HasPrefix(wrapped, "enc:v1:") {
		return nil, errors.New("previous encryption key is not wrapped")
	}
	sealed, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(wrapped, "enc:v1:"))
	if err != nil {
		return nil, errors.New("previous encryption key envelope is invalid")
	}
	plaintext, err := decryptSecret(currentKey, sealed)
	if err != nil || len(plaintext) != 32 {
		return nil, errors.New("previous encryption key cannot be decrypted")
	}
	return plaintext, nil
}

func wrapPreviousEncryptionKey(previousKey, currentKey []byte) (string, error) {
	sealed, err := encryptSecret(currentKey, previousKey)
	if err != nil {
		return "", err
	}
	return "enc:v1:" + base64.StdEncoding.EncodeToString(sealed), nil
}

func finishEncryptionKeyRotationAudit(ctx context.Context, auditStore store.EncryptionKeyRotationAuditStore, logger *logging.Logger, version int, recovered, aborted bool) error {
	intent, found, err := auditStore.GetEncryptionKeyRotationAuditIntent(ctx)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("encryption-key rotation audit intent is missing")
	}
	if logger == nil {
		return errors.New("encryption-key rotation audit logger is unavailable")
	}
	fields := map[string]any{"actor": intent.Actor, "ip": intent.SourceIP, "reason": intent.Reason, "version": version, "started_at": intent.StartedAt.UTC().Format(time.RFC3339Nano)}
	if recovered {
		fields["recovered"] = true
	}
	if aborted {
		fields["outcome"] = "aborted_no_persisted_key"
	}
	if err := logger.AuditLogError("security.encryption_key_rotated", fields); err != nil {
		return err
	}
	return auditStore.ClearEncryptionKeyRotationAuditIntent(ctx)
}

func recoverEncryptionKeyRotation(ctx context.Context, secretsPath, dataDir string, rotationStore store.EncryptionKeyRotationStore, logger *logging.Logger) ([]byte, time.Time, error) {
	if rotationStore == nil {
		return nil, time.Time{}, errors.New("encryption-key rotation store is unavailable")
	}
	auditStore, ok := any(rotationStore).(store.EncryptionKeyRotationAuditStore)
	if !ok {
		return nil, time.Time{}, errors.New("encryption-key rotation audit storage is unavailable")
	}
	encryptionKeyRotationFileMu.Lock()
	defer encryptionKeyRotationFileMu.Unlock()
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil {
		return nil, time.Time{}, err
	}
	staged, stageErr := readEncryptionKeyFile(secretsPath + ".new")
	stageExists := stageErr == nil
	if stageErr != nil && !os.IsNotExist(stageErr) {
		return nil, time.Time{}, fmt.Errorf("read staged encryption key: %w", stageErr)
	}
	wrappedPrevious, until, found, err := rotationStore.GetEncryptionKeyRotation(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	_, intentFound, err := auditStore.GetEncryptionKeyRotationAuditIntent(ctx)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !stageExists && !found {
		if intentFound {
			if err := auditStore.ClearEncryptionKeyRotationAuditIntent(ctx); err != nil {
				return nil, time.Time{}, err
			}
		}
		return nil, time.Time{}, nil
	}
	if !intentFound {
		intent := store.EncryptionKeyRotationAuditIntent{Actor: "recovery", Reason: "resumed staged encryption-key rotation", SourceIP: "local", StartedAt: time.Now().UTC()}
		if err := auditStore.BeginEncryptionKeyRotationAuditIntent(ctx, intent); err != nil {
			return nil, time.Time{}, err
		}
	}
	if stageExists {
		if !found {
			wrappedPrevious, err = wrapPreviousEncryptionKey(active.key, staged.key)
			if err != nil {
				return nil, time.Time{}, err
			}
			until = time.Now().UTC().Add(encryptionKeyGracePeriod)
			if err := beginEncryptionKeyRotationPublication(ctx, rotationStore, rotationStore, active, staged.key, wrappedPrevious, until); err != nil {
				return nil, time.Time{}, err
			}
			found = true
		} else if _, err := unwrapPreviousEncryptionKey(wrappedPrevious, staged.key); err != nil {
			if _, activeErr := unwrapPreviousEncryptionKey(wrappedPrevious, active.key); activeErr != nil {
				return nil, time.Time{}, errors.New("staged and active encryption keys do not match rotation state")
			}
		}
		if err := commitStagedEncryptionKey(secretsPath); err != nil {
			return nil, time.Time{}, err
		}
		active = staged
	}
	if !found {
		return nil, time.Time{}, nil
	}
	previous, err := unwrapPreviousEncryptionKey(wrappedPrevious, active.key)
	if err != nil {
		if !stageExists {
			if clearErr := rotationStore.ClearEncryptionKeyRotation(ctx); clearErr != nil {
				return nil, time.Time{}, errors.Join(err, clearErr)
			}
			if clearErr := finishEncryptionKeyRotationAudit(ctx, auditStore, logger, active.version, true, true); clearErr != nil {
				return nil, time.Time{}, clearErr
			}
			return nil, time.Time{}, nil
		}
		return nil, time.Time{}, err
	}
	if err := reencryptEncryptionKeyData(ctx, rotationStore, secretsPath, dataDir, previous, active.key); err != nil {
		return nil, time.Time{}, err
	}
	if err := finishEncryptionKeyRotationAudit(ctx, auditStore, logger, active.version, true, false); err != nil {
		return nil, time.Time{}, err
	}
	return previous, until, nil
}

func reencryptEncryptionKeyData(ctx context.Context, rotationStore store.EncryptionKeyRotationStore, secretsPath, dataDir string, previousKey, currentKey []byte) error {
	if err := rotationStore.ReencryptEncryptionKeyRows(ctx, func(table, id, field string, value []byte) ([]byte, error) {
		return reencryptDatabaseCiphertext(table, id, field, value, previousKey, currentKey)
	}); err != nil {
		return err
	}
	shared, isShared := any(rotationStore).(store.SharedClusterNodeStore)
	if clusterSecrets, ok := any(rotationStore).(store.ClusterSecretsStore); isShared && shared.IsSharedClusterStore() && ok {
		if err := reencryptClusterSecretRows(ctx, clusterSecrets, previousKey, currentKey); err != nil {
			return fmt.Errorf("reencrypt shared cluster secrets: %w", err)
		}
	}
	if err := reencryptACMEDNSCredentials(filepath.Join(filepath.Dir(secretsPath), "server.yml"), previousKey, currentKey); err != nil {
		return err
	}
	if err := reencryptSecretsFile(secretsPath, previousKey, currentKey); err != nil {
		return err
	}
	if err := reencryptUserDataExports(filepath.Join(dataDir, "exports"), previousKey, currentKey); err != nil {
		return err
	}
	return reencryptComplianceBreaches(filepath.Join(filepath.Dir(secretsPath), "compliance-breaches.json"), previousKey, currentKey)
}

func reencryptClusterSecretRows(ctx context.Context, secretStore store.ClusterSecretsStore, previousKey, currentKey []byte) error {
	entries, _, err := secretStore.ListClusterSecrets(ctx)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		current := entry
		for attempt := 0; attempt < 5; attempt++ {
			if _, err := config.DecryptClusterSecret(currentKey, current.ValueEnc); err == nil {
				break
			}
			plaintext, err := config.DecryptClusterSecret(previousKey, current.ValueEnc)
			if err != nil {
				return fmt.Errorf("cluster secret %s cannot be decrypted by either rotation key", current.Key)
			}
			replacement, err := config.EncryptClusterSecret(currentKey, plaintext)
			if err != nil {
				return fmt.Errorf("encrypt cluster secret %s with the active key: %w", current.Key, err)
			}
			if _, err := secretStore.CompareAndSwapClusterSecret(ctx, current.Key, replacement, current.Version, current.UpdatedBy); err == nil {
				break
			} else if !errors.Is(err, store.ErrClusterSecretConflict) {
				return fmt.Errorf("replace encrypted cluster secret %s: %w", current.Key, err)
			}
			latest, found, err := secretStore.GetClusterSecret(ctx, current.Key)
			if err != nil {
				return fmt.Errorf("reload encrypted cluster secret %s after rotation conflict: %w", current.Key, err)
			}
			if !found {
				break
			}
			current = latest
			if attempt == 4 {
				return fmt.Errorf("shared cluster secret %s kept changing during key rotation", current.Key)
			}
		}
	}
	return nil
}

func reencryptDatabaseCiphertext(table, id, field string, value, previousKey, currentKey []byte) ([]byte, error) {
	if table == "totp_secrets" {
		return reencryptTOTPEnvelope(value, previousKey, currentKey)
	}
	if table == "external_auth_transactions" {
		return reencryptExternalAuthEnvelope(value, previousKey, currentKey)
	}
	if table == "security_reports" && (field == "body_enc" || field == "contact_enc") {
		return reencryptReportEnvelope(value, previousKey, currentKey)
	}
	return nil, fmt.Errorf("unsupported encrypted row %s.%s (%s)", table, field, id)
}

func reencryptExternalAuthEnvelope(value, previousKey, currentKey []byte) ([]byte, error) {
	sealed, err := base64.RawURLEncoding.DecodeString(string(value))
	if err != nil {
		return nil, errors.New("external authentication ciphertext is invalid")
	}
	const aad = "external-oidc-flow-v1"
	if _, err := decryptAEADEnvelope(currentKey, sealed, []byte(aad)); err == nil {
		return append([]byte(nil), value...), nil
	}
	plaintext, err := decryptAEADEnvelope(previousKey, sealed, []byte(aad))
	if err != nil {
		return nil, errors.New("external authentication ciphertext cannot be decrypted by either rotation key")
	}
	sealed, err = encryptAEADEnvelope(currentKey, plaintext, []byte(aad))
	if err != nil {
		return nil, err
	}
	return []byte(base64.RawURLEncoding.EncodeToString(sealed)), nil
}

func reencryptTOTPEnvelope(value, previousKey, currentKey []byte) ([]byte, error) {
	decoded, err := base64.RawStdEncoding.DecodeString(string(value))
	if err != nil {
		return nil, errors.New("TOTP ciphertext is invalid")
	}
	if _, err := decryptAEADEnvelope(currentKey, decoded, []byte("casspeed/user/totp/v1")); err == nil {
		return append([]byte(nil), value...), nil
	}
	plaintext, err := decryptAEADEnvelope(previousKey, decoded, []byte("casspeed/user/totp/v1"))
	if err != nil {
		return nil, errors.New("TOTP ciphertext cannot be decrypted by either rotation key")
	}
	sealed, err := encryptAEADEnvelope(currentKey, plaintext, []byte("casspeed/user/totp/v1"))
	if err != nil {
		return nil, err
	}
	return []byte(base64.RawStdEncoding.EncodeToString(sealed)), nil
}

func reencryptReportEnvelope(value, previousKey, currentKey []byte) ([]byte, error) {
	if _, err := decryptAEADEnvelope(currentKey, value, []byte("casspeed-security-report-v1")); err == nil {
		return append([]byte(nil), value...), nil
	}
	plaintext, err := decryptAEADEnvelope(previousKey, value, []byte("casspeed-security-report-v1"))
	if err != nil {
		return nil, errors.New("security report ciphertext cannot be decrypted by either rotation key")
	}
	return encryptAEADEnvelope(currentKey, plaintext, []byte("casspeed-security-report-v1"))
}

func decryptAEADEnvelope(key, sealed, additionalData []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("encrypted value is truncated")
	}
	nonce := sealed[:aead.NonceSize()]
	return aead.Open(nil, nonce, sealed[aead.NonceSize():], additionalData)
}

func encryptAEADEnvelope(key, plaintext, additionalData []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, plaintext, additionalData)...), nil
}

func reencryptSecretsFile(path string, previousKey, currentKey []byte) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return fmt.Errorf("parse secrets for rotation: %w", err)
	}
	_, changed, err := reencryptYAMLValue(values, previousKey, currentKey)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	encoded, err := yaml.Marshal(values)
	if err != nil {
		return err
	}
	return writeSyncedPrivateFile(path, encoded)
}

func reencryptUserDataExports(directory string, previousKey, currentKey []byte) error {
	entries, err := os.ReadDir(directory)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".enc") {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return fmt.Errorf("encrypted user export %s has invalid file permissions", entry.Name())
		}
		sealed, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, err := decryptAEADEnvelope(currentKey, sealed, nil); err == nil {
			continue
		}
		plaintext, err := decryptAEADEnvelope(previousKey, sealed, nil)
		if err != nil {
			return fmt.Errorf("encrypted user export %s cannot be decrypted by either rotation key", entry.Name())
		}
		updated, err := encryptAEADEnvelope(currentKey, plaintext, nil)
		if err != nil {
			return err
		}
		if err := writeSyncedPrivateFileExact(path, updated); err != nil {
			return fmt.Errorf("save reencrypted user export %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func reencryptComplianceBreaches(path string, previousKey, currentKey []byte) error {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var envelope struct {
		Version    int    `json:"version"`
		Nonce      []byte `json:"nonce"`
		Ciphertext []byte `json:"ciphertext"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Version != 1 || len(envelope.Nonce) == 0 || len(envelope.Ciphertext) == 0 {
		return errors.New("encrypted compliance data has an invalid format")
	}
	open := func(key []byte) ([]byte, error) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return aead.Open(nil, envelope.Nonce, envelope.Ciphertext, []byte("casspeed-compliance-breaches-v1"))
	}
	if _, err := open(currentKey); err == nil {
		return nil
	}
	plaintext, err := open(previousKey)
	if err != nil {
		return errors.New("encrypted compliance data cannot be decrypted by either rotation key")
	}
	sealed, err := encryptAEADEnvelope(currentKey, plaintext, []byte("casspeed-compliance-breaches-v1"))
	if err != nil {
		return err
	}
	nonceSize := 12
	rotated := struct {
		Version    int    `json:"version"`
		Nonce      []byte `json:"nonce"`
		Ciphertext []byte `json:"ciphertext"`
	}{Version: 1, Nonce: sealed[:nonceSize], Ciphertext: sealed[nonceSize:]}
	encoded, err := json.Marshal(rotated)
	if err != nil {
		return err
	}
	return writeSyncedPrivateFile(path, encoded)
}

func reencryptYAMLValue(value any, previousKey, currentKey []byte) (any, bool, error) {
	switch item := value.(type) {
	case map[string]any:
		changed := false
		for key, child := range item {
			value, updated, err := reencryptYAMLValue(child, previousKey, currentKey)
			if err != nil {
				return nil, false, fmt.Errorf("rotate encrypted configuration value %s: %w", key, err)
			}
			item[key] = value
			changed = changed || updated
		}
		return item, changed, nil
	case []any:
		changed := false
		for index, child := range item {
			value, updated, err := reencryptYAMLValue(child, previousKey, currentKey)
			if err != nil {
				return nil, false, fmt.Errorf("rotate encrypted configuration entry %d: %w", index, err)
			}
			item[index] = value
			changed = changed || updated
		}
		return item, changed, nil
	case string:
		if !strings.HasPrefix(item, "enc:v1:") {
			return item, false, nil
		}
		if _, err := decryptACMEDNSCredential(currentKey, item); err == nil {
			return item, false, nil
		}
		plain, err := decryptACMEDNSCredential(previousKey, item)
		if err != nil {
			return nil, false, errors.New("encrypted configuration value cannot be decrypted by either rotation key")
		}
		updated, err := encryptACMEDNSCredentials(currentKey, map[string]string{"value": plain})
		if err != nil {
			return nil, false, err
		}
		return updated["value"], true, nil
	default:
		return item, false, nil
	}
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

func (s *Server) rotateEncryptionKey(ctx context.Context, actor, sourceIP, reason string) error {
	if len(reason) < 10 || len(reason) > 500 {
		return errors.New("rotation reason must be 10 to 500 characters")
	}
	if s.Store == nil {
		return errors.New("encryption-key rotation store is unavailable")
	}
	rotationStore, ok := s.Store.(store.EncryptionKeyRotationStore)
	if !ok {
		return errors.New("database does not support encryption-key rotation")
	}
	auditStore, ok := s.Store.(store.EncryptionKeyRotationAuditStore)
	if !ok {
		return errors.New("database does not support encryption-key rotation audit intents")
	}
	s.keyRotationMu.Lock()
	defer s.keyRotationMu.Unlock()
	secretsPath := s.SecretsPath
	if secretsPath == "" {
		secretsPath = filepath.Join(filepath.Dir(s.ConfigPath), "secrets.yml")
	}
	if _, _, err := recoverEncryptionKeyRotation(ctx, secretsPath, s.DataDir, rotationStore, s.Logger); err != nil {
		return err
	}
	encryptionKeyRotationFileMu.Lock()
	defer encryptionKeyRotationFileMu.Unlock()
	if _, err := rotationStore.CleanupEncryptionKeyRotation(ctx, time.Now().UTC()); err != nil {
		return err
	}
	if _, _, exists, err := rotationStore.GetEncryptionKeyRotation(ctx); err != nil {
		return err
	} else if exists {
		return errors.New("previous encryption key is still retained")
	}
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil {
		return err
	}
	if strings.TrimSpace(sourceIP) == "" {
		sourceIP = "local"
	}
	intent := store.EncryptionKeyRotationAuditIntent{Actor: actor, Reason: reason, SourceIP: sourceIP, StartedAt: time.Now().UTC()}
	if err := auditStore.BeginEncryptionKeyRotationAuditIntent(ctx, intent); err != nil {
		return err
	}
	newKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, newKey); err != nil {
		return errors.Join(err, auditStore.ClearEncryptionKeyRotationAuditIntent(ctx))
	}
	if err := stageEncryptionKey(secretsPath, active.key, newKey, active.version+1); err != nil {
		return errors.Join(err, auditStore.ClearEncryptionKeyRotationAuditIntent(ctx))
	}
	wrapped, err := wrapPreviousEncryptionKey(active.key, newKey)
	if err != nil {
		return err
	}
	until := time.Now().UTC().Add(encryptionKeyGracePeriod)
	if err := s.beginEncryptionKeyRotation(ctx, rotationStore, active, newKey, wrapped, until); err != nil {
		_ = os.Remove(secretsPath + ".new")
		return errors.Join(err, auditStore.ClearEncryptionKeyRotationAuditIntent(ctx))
	}
	if err := commitStagedEncryptionKey(secretsPath); err != nil {
		return err
	}
	s.setEncryptionKeys(newKey, active.key, until)
	if s.SecurityReports != nil {
		s.SecurityReports.SetEncryptionKeys(newKey, active.key, until)
	}
	if err := reencryptEncryptionKeyData(ctx, rotationStore, secretsPath, s.DataDir, active.key, newKey); err != nil {
		return err
	}
	if s.Config != nil {
		s.configMu.Lock()
		s.Config.Server.SSL.LetsEncrypt.DNSCredentials = nil
		if err := prepareACMEDNSCredentials(s.Config, s.ConfigPath, newKey, active.key); err != nil {
			s.configMu.Unlock()
			return err
		}
		s.configMu.Unlock()
	}
	return finishEncryptionKeyRotationAudit(ctx, auditStore, s.Logger, active.version+1, false, false)
}

func (s *Server) beginEncryptionKeyRotation(ctx context.Context, rotationStore store.EncryptionKeyRotationStore, active *encryptionKeyFile, nextKey []byte, wrappedPrevious string, until time.Time) error {
	return beginEncryptionKeyRotationPublication(ctx, s.Store, rotationStore, active, nextKey, wrappedPrevious, until)
}

func beginEncryptionKeyRotationPublication(ctx context.Context, st any, rotationStore store.EncryptionKeyRotationStore, active *encryptionKeyFile, nextKey []byte, wrappedPrevious string, until time.Time) error {
	shared, isShared := st.(store.SharedClusterNodeStore)
	if !isShared || !shared.IsSharedClusterStore() {
		return rotationStore.BeginEncryptionKeyRotation(ctx, wrappedPrevious, until)
	}
	clusterStore, ok := st.(store.ClusterEncryptionKeyRotationStore)
	if !ok {
		return errors.New("shared database does not support cluster encryption-key propagation")
	}
	secretStore, ok := st.(interface {
		GetOrCreateAppSecret(context.Context, string) ([]byte, error)
	})
	if !ok {
		return errors.New("shared database does not provide the cluster installation secret")
	}
	installationSecret, err := secretStore.GetOrCreateAppSecret(ctx, "installation_secret")
	if err != nil {
		return fmt.Errorf("load cluster installation secret: %w", err)
	}
	wrappedCurrent, err := wrapPreviousEncryptionKey(nextKey, installationSecret)
	if err != nil {
		return err
	}
	return clusterStore.PublishClusterEncryptionKeyRotation(ctx, store.ClusterEncryptionKeyRotation{
		WrappedCurrentKey: wrappedCurrent, CurrentVersion: active.version + 1,
		WrappedPreviousKey: wrappedPrevious, PreviousUntil: until,
	}, time.Now().UTC())
}

// RotateEncryptionKey performs an authorized maintenance rotation through the
// same staged rotation service used by the running server's administrator page.
func RotateEncryptionKey(ctx context.Context, st store.Store, secretsPath, dataDir, actor, sourceIP, reason string, logger *logging.Logger) error {
	rotationStore, ok := st.(store.EncryptionKeyRotationStore)
	if !ok {
		return errors.New("database does not support encryption-key rotation")
	}
	if _, _, err := convergeSharedEncryptionKeyRotation(ctx, st, secretsPath, dataDir); err != nil {
		return err
	}
	previousKey, previousUntil, err := recoverEncryptionKeyRotation(ctx, secretsPath, dataDir, rotationStore, logger)
	if err != nil {
		return err
	}
	active, err := readEncryptionKeyFile(secretsPath)
	if err != nil {
		return err
	}
	service := &Server{
		Store: st, SecretsPath: secretsPath, DataDir: dataDir,
		encryptionKey: active.key, previousEncryptionKey: previousKey,
		previousEncryptionKeyUntil: previousUntil, Logger: logger,
	}
	return service.rotateEncryptionKey(ctx, actor, sourceIP, reason)
}

func (s *Server) cleanupEncryptionKeyRotation(ctx context.Context, now time.Time) error {
	rotationStore, ok := s.Store.(store.EncryptionKeyRotationStore)
	if !ok {
		return nil
	}
	removed, err := rotationStore.CleanupEncryptionKeyRotation(ctx, now)
	if err != nil {
		return err
	}
	if removed {
		s.setEncryptionKeys(s.currentEncryptionKey(), nil, time.Time{})
		if s.SecurityReports != nil {
			s.SecurityReports.SetEncryptionKeys(s.currentEncryptionKey(), nil, time.Time{})
		}
	}
	return nil
}

func (s *Server) currentEncryptionKey() []byte {
	s.encryptionKeyMu.RLock()
	defer s.encryptionKeyMu.RUnlock()
	return append([]byte(nil), s.encryptionKey...)
}

func (s *Server) previousEncryptionKeyForRead() []byte {
	s.encryptionKeyMu.RLock()
	defer s.encryptionKeyMu.RUnlock()
	if len(s.previousEncryptionKey) != 32 || !s.previousEncryptionKeyUntil.After(time.Now()) {
		return nil
	}
	return append([]byte(nil), s.previousEncryptionKey...)
}

func (s *Server) setEncryptionKeys(current, previous []byte, previousUntil time.Time) {
	s.encryptionKeyMu.Lock()
	s.encryptionKey = append([]byte(nil), current...)
	s.previousEncryptionKey = append([]byte(nil), previous...)
	s.previousEncryptionKeyUntil = previousUntil
	s.encryptionKeyMu.Unlock()
}
