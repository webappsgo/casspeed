package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

const securityPGPExpiry = 2 * 365 * 24 * time.Hour
const securityPGPOldKeyRetention = 30 * 24 * time.Hour

// securityKeypairStore is implemented by the persistent server store.
type securityKeypairStore interface {
	GetSecurityKeypairMetadata(context.Context) (*store.SecurityKeypairMetadata, error)
	SaveSecurityKeypairMetadata(context.Context, store.SecurityKeypairMetadata) error
	RotateSecurityKeypair(context.Context, store.SecurityKeypairMetadata, func([]byte) ([]byte, error)) error
}

// SecurityKeypairManager owns the project OpenPGP keypair and its config-dir files.
type SecurityKeypairManager struct {
	mu                 sync.Mutex
	publishMu          sync.Mutex
	configDir          string
	keyservers         []string
	installationSecret []byte
	identityName       string
	securityEmail      string
	store              securityKeypairStore
	clusterState       store.ClusterStateStore
	keyserverPublisher func(context.Context, string, []byte) (int, error)
}

func (m *SecurityKeypairManager) SetClusterStateStore(stateStore store.ClusterStateStore) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.clusterState = stateStore
	m.mu.Unlock()
}

func (m *SecurityKeypairManager) ClearClusterSecrets() {
	if m == nil {
		return
	}
	for index := range m.installationSecret {
		m.installationSecret[index] = 0
	}
	m.installationSecret = nil
}

// SetKeyservers replaces the configured public-key destination list.
func (m *SecurityKeypairManager) SetKeyservers(hosts []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keyservers = append([]string(nil), hosts...)
}

// PublishConfiguredKey submits the active key to configured hosts whose retry is due.
func (m *SecurityKeypairManager) PublishConfiguredKey(ctx context.Context, now time.Time) error {
	m.mu.Lock()
	hosts := append([]string(nil), m.keyservers...)
	m.mu.Unlock()
	return m.PublishKey(ctx, hosts, now)
}

// NewSecurityKeypairManager validates dependencies and recovers an interrupted staged rotation.
func NewSecurityKeypairManager(configDir string, installationSecret []byte, identityName, securityEmail string, st securityKeypairStore) (*SecurityKeypairManager, error) {
	if strings.TrimSpace(configDir) == "" || len(installationSecret) != 32 || st == nil {
		return nil, errors.New("config directory, installation secret, and key metadata store are required")
	}
	if strings.ContainsAny(identityName, "()<>") || strings.ContainsAny(securityEmail, "()<>") || strings.TrimSpace(identityName) == "" || strings.TrimSpace(securityEmail) == "" {
		return nil, errors.New("invalid security key identity")
	}
	manager := &SecurityKeypairManager{configDir: filepath.Join(configDir, "security"), installationSecret: append([]byte(nil), installationSecret...), identityName: identityName, securityEmail: securityEmail, store: st}
	if err := os.MkdirAll(manager.configDir, 0700); err != nil {
		return nil, fmt.Errorf("create security key directory: %w", err)
	}
	if err := os.Chmod(manager.configDir, 0700); err != nil {
		return nil, fmt.Errorf("secure security key directory: %w", err)
	}
	if err := manager.recoverStaged(context.Background()); err != nil {
		return nil, fmt.Errorf("recover security key rotation: %w", err)
	}
	return manager, nil
}

// Metadata returns stored key state without exposing private material.
func (m *SecurityKeypairManager) Metadata(ctx context.Context) (*store.SecurityKeypairMetadata, error) {
	return m.store.GetSecurityKeypairMetadata(ctx)
}

// Generate creates the initial Ed25519/Curve25519 keypair and installs it atomically.
func (m *SecurityKeypairManager) Generate(ctx context.Context, now time.Time) (*store.SecurityKeypairMetadata, error) {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	metadata, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if metadata != nil && !metadata.Revoked {
		return nil, errors.New("security keypair already exists; use rotation")
	}
	entity, publicKey, privateKey, fingerprint, err := m.generate(now)
	if err != nil {
		return nil, err
	}
	_ = entity
	metadata = &store.SecurityKeypairMetadata{Fingerprint: fingerprint, CreatedAt: now.UTC(), ExpiresAt: now.UTC().Add(securityPGPExpiry), KeyserversPublished: "[]"}
	if err := m.writeStaged(publicKey, privateKey); err != nil {
		return nil, err
	}
	if err := m.store.SaveSecurityKeypairMetadata(ctx, *metadata); err != nil {
		m.removeStaged()
		return nil, fmt.Errorf("commit security key metadata: %w", err)
	}
	if err := m.finishStaged(); err != nil {
		return nil, err
	}
	return metadata, nil
}

// Rotate stages a fresh key, saves its metadata commit marker, then atomically switches active files.
func (m *SecurityKeypairManager) Rotate(ctx context.Context, now time.Time) (*store.SecurityKeypairMetadata, error) {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	old, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil {
		return nil, err
	}
	if old == nil || old.Revoked {
		return nil, errors.New("security keypair is not available to rotate")
	}
	oldPrivatePath := filepath.Join(m.configDir, "pgp.priv.old.asc.enc")
	if _, statErr := os.Stat(oldPrivatePath); statErr == nil {
		if old.LastRotatedAt == nil || now.Before(old.LastRotatedAt.Add(securityPGPOldKeyRetention)) {
			return nil, errors.New("previous project private key must be retained for its 30-day grace period")
		}
		if err := os.Remove(oldPrivatePath); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("remove expired previous project key: %w", err)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("inspect previous project key: %w", statErr)
	}
	oldEntity, err := m.loadEntity()
	if err != nil {
		return nil, fmt.Errorf("load existing project key: %w", err)
	}
	newEntity, publicKey, privateKey, fingerprint, err := m.generate(now)
	if err != nil {
		return nil, err
	}
	privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateKey))
	if err != nil || len(privateEntities) != 1 {
		return nil, errors.New("generated private key could not be validated")
	}
	newEntity = privateEntities[0]
	if err := m.writeStaged(publicKey, privateKey); err != nil {
		return nil, err
	}
	rotatedAt := now.UTC()
	metadata := store.SecurityKeypairMetadata{Fingerprint: fingerprint, CreatedAt: rotatedAt, ExpiresAt: rotatedAt.Add(securityPGPExpiry), LastRotatedAt: &rotatedAt, KeyserversPublished: "[]"}
	if err := m.store.RotateSecurityKeypair(ctx, metadata, func(ciphertext []byte) ([]byte, error) {
		plaintext, err := decryptOpenPGP(oldEntity, ciphertext)
		if err != nil {
			return nil, err
		}
		return encryptOpenPGP(newEntity, plaintext)
	}); err != nil {
		m.removeStaged()
		return nil, fmt.Errorf("re-encrypt reports and commit rotated key metadata: %w", err)
	}
	if err := m.preserveOldPrivate(); err != nil {
		return nil, err
	}
	if err := m.finishStaged(); err != nil {
		return nil, err
	}
	return &metadata, nil
}

type SecurityKeypairIdentity struct {
	Name    string
	Comment string
	Email   string
}

type SecurityKeypairIdentityMismatch struct {
	Expected SecurityKeypairIdentity
	Found    SecurityKeypairIdentity
}

func (e *SecurityKeypairIdentityMismatch) Error() string {
	return "imported security key identity does not match the configured identity"
}

func (m *SecurityKeypairManager) ImportPrivateKey(ctx context.Context, armoredPrivate []byte, overrideIdentity bool, now time.Time) (*store.SecurityKeypairMetadata, *SecurityKeypairIdentityMismatch, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armoredPrivate))
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return nil, nil, errors.New("invalid armored OpenPGP private key")
	}
	entity := entities[0]
	identity := SecurityKeypairIdentity{}
	for _, candidate := range entity.Identities {
		if candidate == nil || candidate.UserId == nil {
			continue
		}
		identity = SecurityKeypairIdentity{Name: candidate.UserId.Name, Comment: candidate.UserId.Comment, Email: candidate.UserId.Email}
		break
	}
	if entity.PrivateKey.Encrypted {
		return nil, nil, errors.New("encrypted OpenPGP private keys must be decrypted before import")
	}
	for _, subkey := range entity.Subkeys {
		if subkey.PrivateKey != nil && subkey.PrivateKey.Encrypted {
			return nil, nil, errors.New("encrypted OpenPGP private keys must be decrypted before import")
		}
	}
	expected := SecurityKeypairIdentity{Name: m.identityName, Email: m.securityEmail}
	var mismatch *SecurityKeypairIdentityMismatch
	if identity != expected {
		mismatch = &SecurityKeypairIdentityMismatch{Expected: expected, Found: identity}
		if !overrideIdentity {
			return nil, mismatch, nil
		}
	}
	var public bytes.Buffer
	writer, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := entity.Serialize(writer); err != nil {
		_ = writer.Close()
		return nil, nil, fmt.Errorf("serialize imported public key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, nil, fmt.Errorf("finish imported public key armor: %w", err)
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	if createdAt.IsZero() || createdAt.After(now.UTC()) {
		createdAt = now.UTC()
	}
	metadata := store.SecurityKeypairMetadata{Fingerprint: fingerprint, CreatedAt: createdAt, ExpiresAt: createdAt.Add(securityPGPExpiry), KeyserversPublished: "[]"}
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	current, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil {
		return nil, nil, err
	}
	var oldEntity *openpgp.Entity
	if current != nil && !current.Revoked && current.Fingerprint != fingerprint {
		oldEntity, err = m.loadEntity()
		if err != nil {
			return nil, nil, fmt.Errorf("load existing project key before import: %w", err)
		}
		rotatedAt := now.UTC()
		metadata.LastRotatedAt = &rotatedAt
	}
	if err := m.writeStaged(public.Bytes(), armoredPrivate); err != nil {
		return nil, nil, err
	}
	if current != nil && !current.Revoked && current.Fingerprint != fingerprint {
		newEntity := entity
		if err := m.store.RotateSecurityKeypair(ctx, metadata, func(ciphertext []byte) ([]byte, error) {
			plaintext, err := decryptOpenPGP(oldEntity, ciphertext)
			if err != nil {
				return nil, err
			}
			return encryptOpenPGP(newEntity, plaintext)
		}); err != nil {
			m.removeStaged()
			return nil, nil, fmt.Errorf("re-encrypt reports and commit imported key metadata: %w", err)
		}
		if err := m.preserveOldPrivate(); err != nil {
			return nil, nil, err
		}
	} else if err := m.store.SaveSecurityKeypairMetadata(ctx, metadata); err != nil {
		m.removeStaged()
		return nil, nil, fmt.Errorf("commit imported key metadata: %w", err)
	}
	if err := m.finishStaged(); err != nil {
		return nil, nil, err
	}
	if err := m.resetKeyserverState(ctx, fingerprint); err != nil {
		return nil, nil, fmt.Errorf("reset keyserver state after importing key: %w", err)
	}
	return &metadata, mismatch, nil
}

func (m *SecurityKeypairManager) generate(now time.Time) (*openpgp.Entity, []byte, []byte, string, error) {
	config := &packet.Config{Algorithm: packet.PubKeyAlgoEd25519, Curve: packet.Curve25519, DefaultHash: crypto.SHA256, DefaultCipher: packet.CipherAES256, KeyLifetimeSecs: uint32(securityPGPExpiry.Seconds()), Time: func() time.Time { return now.UTC() }}
	entity, err := openpgp.NewEntity(m.identityName, "", m.securityEmail, config)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("generate OpenPGP entity: %w", err)
	}
	var public bytes.Buffer
	writer, err := armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if err := entity.Serialize(writer); err != nil {
		_ = writer.Close()
		return nil, nil, nil, "", fmt.Errorf("serialize public key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, nil, nil, "", fmt.Errorf("finish public key armor: %w", err)
	}
	var private bytes.Buffer
	writer, err = armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		return nil, nil, nil, "", err
	}
	if err := entity.SerializePrivate(writer, config); err != nil {
		_ = writer.Close()
		return nil, nil, nil, "", fmt.Errorf("serialize private key: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, nil, nil, "", fmt.Errorf("finish private key armor: %w", err)
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	return entity, public.Bytes(), private.Bytes(), fingerprint, nil
}

// PublicKey returns the verified ASCII-armored public key and active metadata.
func (m *SecurityKeypairManager) PublicKey(ctx context.Context) ([]byte, *store.SecurityKeypairMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	metadata, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil || metadata == nil || metadata.Revoked {
		return nil, metadata, err
	}
	data, err := os.ReadFile(filepath.Join(m.configDir, "pgp.pub.asc"))
	if err != nil {
		return nil, nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil || len(entities) != 1 || strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint {
		return nil, nil, errors.New("security public key does not match stored fingerprint")
	}
	return data, metadata, nil
}

// Fingerprint returns the full uppercase fingerprint for the active public key.
func (m *SecurityKeypairManager) Fingerprint(ctx context.Context) (string, error) {
	_, metadata, err := m.PublicKey(ctx)
	if err != nil {
		return "", err
	}
	if metadata == nil {
		return "", os.ErrNotExist
	}
	return metadata.Fingerprint, nil
}

// PGPKeyHandler serves the active public key while the keypair exists.
func (m *SecurityKeypairManager) PGPKeyHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		serverAuthError(w, r, http.StatusMethodNotAllowed, "auth.pages.security_method_not_allowed")
		return
	}
	key, _, err := m.PublicKey(r.Context())
	if err != nil || len(key) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pgp-keys; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if r.Method == http.MethodGet {
		_, _ = w.Write(key)
	}
}

// Encrypt encrypts report content to the active project key and signs the ciphertext.
func (m *SecurityKeypairManager) Encrypt(plaintext []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entity, err := m.loadEntity()
	if err != nil {
		return nil, err
	}
	return encryptOpenPGP(entity, plaintext)
}

// Decrypt reads and verifies a report encrypted to the active project key.
func (m *SecurityKeypairManager) Decrypt(ciphertext []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entity, err := m.loadEntity()
	if err != nil {
		return nil, err
	}
	return decryptOpenPGP(entity, ciphertext)
}

func encryptOpenPGP(entity *openpgp.Entity, plaintext []byte) ([]byte, error) {
	var encrypted bytes.Buffer
	writer, err := openpgp.Encrypt(&encrypted, []*openpgp.Entity{entity}, entity, nil, nil)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return encrypted.Bytes(), nil
}

func decryptOpenPGP(entity *openpgp.Entity, ciphertext []byte) ([]byte, error) {
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), openpgp.EntityList{entity}, nil, nil)
	if err != nil {
		return nil, err
	}
	plaintext, err := io.ReadAll(io.LimitReader(message.UnverifiedBody, 1024*1024+1))
	if err != nil || len(plaintext) > 1024*1024 {
		return nil, errors.New("encrypted report is invalid or exceeds the size limit")
	}
	if message.SignatureError != nil {
		return nil, errors.New("encrypted report signature is invalid")
	}
	return plaintext, nil
}

// EncryptToPublicKey validates a supplied armored researcher key and encrypts a notification.
func EncryptToPublicKey(armoredKey, plaintext []byte) ([]byte, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armoredKey))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("invalid researcher OpenPGP public key")
	}
	var encrypted bytes.Buffer
	writer, err := openpgp.Encrypt(&encrypted, entities, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return encrypted.Bytes(), nil
}

func (m *SecurityKeypairManager) loadEntity() (*openpgp.Entity, error) {
	privateFile, err := os.ReadFile(filepath.Join(m.configDir, "pgp.priv.asc.enc"))
	if err != nil {
		return nil, err
	}
	privateData, err := m.decryptPrivate(privateFile)
	if err != nil {
		return nil, err
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateData))
	if err != nil || len(entities) != 1 {
		return nil, errors.New("stored OpenPGP private key is invalid")
	}
	metadata, err := m.store.GetSecurityKeypairMetadata(context.Background())
	if err != nil || metadata == nil || metadata.Revoked || strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint {
		return nil, errors.New("stored OpenPGP private key does not match active fingerprint")
	}
	return entities[0], nil
}

func (m *SecurityKeypairManager) encryptPrivate(plaintext []byte) ([]byte, error) {
	key := derivePrivateKeyEncryptionKey(m.installationSecret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, []byte("casspeed-project-pgp-private-v1")), nil
}

func (m *SecurityKeypairManager) decryptPrivate(ciphertext []byte) ([]byte, error) {
	key := derivePrivateKeyEncryptionKey(m.installationSecret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < gcm.NonceSize() {
		return nil, errors.New("encrypted project key is truncated")
	}
	nonce := ciphertext[:gcm.NonceSize()]
	return gcm.Open(nil, nonce, ciphertext[gcm.NonceSize():], []byte("casspeed-project-pgp-private-v1"))
}

func derivePrivateKeyEncryptionKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("casspeed-project-pgp-private-v1"))
	return mac.Sum(nil)
}

func (m *SecurityKeypairManager) writeStaged(publicKey, privateKey []byte) error {
	encryptedPrivate, err := m.encryptPrivate(privateKey)
	if err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(m.configDir, "pgp.pub.asc.new"), publicKey); err != nil {
		return err
	}
	if err := writePrivateFile(filepath.Join(m.configDir, "pgp.priv.asc.enc.new"), encryptedPrivate); err != nil {
		_ = os.Remove(filepath.Join(m.configDir, "pgp.pub.asc.new"))
		return err
	}
	return nil
}

func writePrivateFile(path string, data []byte) error {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".pgp-key-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer func() { _ = os.Remove(name) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (m *SecurityKeypairManager) finishStaged() error {
	publicPath := filepath.Join(m.configDir, "pgp.pub.asc")
	privatePath := filepath.Join(m.configDir, "pgp.priv.asc.enc")
	if err := os.Rename(filepath.Join(m.configDir, "pgp.pub.asc.new"), publicPath); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(m.configDir, "pgp.priv.asc.enc.new"), privatePath); err != nil {
		return err
	}
	return nil
}

func (m *SecurityKeypairManager) removeStaged() {
	_ = os.Remove(filepath.Join(m.configDir, "pgp.pub.asc.new"))
	_ = os.Remove(filepath.Join(m.configDir, "pgp.priv.asc.enc.new"))
}

func (m *SecurityKeypairManager) preserveOldPrivate() error {
	privatePath := filepath.Join(m.configDir, "pgp.priv.asc.enc")
	if _, err := os.Stat(privatePath); err == nil {
		oldPath := filepath.Join(m.configDir, "pgp.priv.old.asc.enc")
		_ = os.Remove(oldPath)
		if err := os.Rename(privatePath, oldPath); err != nil {
			return err
		}
	}
	return nil
}

func (m *SecurityKeypairManager) recoverStaged(ctx context.Context) error {
	stagedPublic := filepath.Join(m.configDir, "pgp.pub.asc.new")
	stagedPrivate := filepath.Join(m.configDir, "pgp.priv.asc.enc.new")
	_, publicErr := os.Stat(stagedPublic)
	_, privateErr := os.Stat(stagedPrivate)
	if os.IsNotExist(publicErr) && os.IsNotExist(privateErr) {
		return nil
	}
	metadata, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil {
		return err
	}
	if metadata == nil {
		m.removeStaged()
		return nil
	}
	publicBytes, privateBytes, err := m.findKeypairForFingerprint(metadata.Fingerprint)
	if err != nil {
		return fmt.Errorf("recover key files for committed fingerprint %s: %w", metadata.Fingerprint, err)
	}
	if err := m.writeStaged(publicBytes, privateBytes); err != nil {
		return err
	}
	if currentPrivate, err := os.ReadFile(filepath.Join(m.configDir, "pgp.priv.asc.enc")); err == nil {
		decrypted, decErr := m.decryptPrivate(currentPrivate)
		if decErr == nil {
			entities, parseErr := openpgp.ReadArmoredKeyRing(bytes.NewReader(decrypted))
			if parseErr == nil && len(entities) == 1 && strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)) != metadata.Fingerprint {
				if err := m.preserveOldPrivate(); err != nil {
					return err
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return m.finishStaged()
}

func (m *SecurityKeypairManager) findKeypairForFingerprint(fingerprint string) ([]byte, []byte, error) {
	publicFiles := []string{"pgp.pub.asc.new", "pgp.pub.asc"}
	privateFiles := []string{"pgp.priv.asc.enc.new", "pgp.priv.asc.enc"}
	for _, publicName := range publicFiles {
		publicBytes, err := os.ReadFile(filepath.Join(m.configDir, publicName))
		if err != nil {
			continue
		}
		publicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(publicBytes))
		if err != nil || len(publicEntities) != 1 || strings.ToUpper(hex.EncodeToString(publicEntities[0].PrimaryKey.Fingerprint)) != fingerprint {
			continue
		}
		for _, privateName := range privateFiles {
			privateBytes, err := os.ReadFile(filepath.Join(m.configDir, privateName))
			if err != nil {
				continue
			}
			decrypted, err := m.decryptPrivate(privateBytes)
			if err != nil {
				continue
			}
			privateEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(decrypted))
			if err == nil && len(privateEntities) == 1 && strings.ToUpper(hex.EncodeToString(privateEntities[0].PrimaryKey.Fingerprint)) == fingerprint {
				return publicBytes, decrypted, nil
			}
		}
	}
	return nil, nil, errors.New("matching public and private key files were not found")
}

// Delete removes the active keypair after the caller verifies the explicit confirmation phrase.
func (m *SecurityKeypairManager) Delete(ctx context.Context, confirmation string) error {
	if confirmation != "DELETE SECURITY KEYPAIR" {
		return errors.New("confirmation phrase does not match")
	}
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	metadata, err := m.store.GetSecurityKeypairMetadata(ctx)
	if err != nil || metadata == nil {
		return err
	}
	metadata.Revoked = true
	if err := m.store.SaveSecurityKeypairMetadata(ctx, *metadata); err != nil {
		return err
	}
	for _, name := range []string{"pgp.pub.asc", "pgp.priv.asc.enc", "pgp.priv.old.asc.enc", "pgp.pub.asc.new", "pgp.priv.asc.enc.new"} {
		if err := os.Remove(filepath.Join(m.configDir, name)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// CleanupOldPrivateKey removes the encrypted previous key after its 30-day grace period.
func (m *SecurityKeypairManager) CleanupOldPrivateKey(now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	metadata, err := m.store.GetSecurityKeypairMetadata(context.Background())
	if err != nil || metadata == nil || metadata.LastRotatedAt == nil || now.Before(metadata.LastRotatedAt.Add(securityPGPOldKeyRetention)) {
		return err
	}
	err = os.Remove(filepath.Join(m.configDir, "pgp.priv.old.asc.enc"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// AdminKeypairHandler renders and processes the authenticated operator keypair page.
func (s *SecurityReportService) AdminKeypairHandler(w http.ResponseWriter, r *http.Request, manager *SecurityKeypairManager) {
	if manager == nil {
		serverAuthError(w, r, http.StatusServiceUnavailable, "auth.pages.keypair_unavailable")
		return
	}
	adminName, sessionID, ok := s.requireSecurityAdmin(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		metadata, err := manager.Metadata(r.Context())
		if err != nil {
			serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.security_load_failed")
			return
		}
		s.renderAdminKeypairPage(w, r, sessionID, metadata, nil)
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, (1<<20)+(32<<10))
		var parseErr error
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
			parseErr = r.ParseMultipartForm(1 << 20)
			if r.MultipartForm != nil {
				defer func() { _ = r.MultipartForm.RemoveAll() }()
			}
		} else {
			parseErr = r.ParseForm()
		}
		if parseErr != nil || !isSameOriginRequest(r) {
			s.logCSRFFailure(r, "origin_mismatch")
			serverAuthError(w, r, http.StatusForbidden, "auth.pages.security_csrf_failed")
			return
		}
		cookie, err := r.Cookie("csrf_token")
		if err != nil || !validAdminCSRFToken(sessionID, cookie.Value, r.Form.Get("csrf_token"), s.adminCSRFToken(sessionID)) {
			s.logCSRFFailure(r, "token_mismatch")
			serverAuthError(w, r, http.StatusForbidden, "auth.pages.security_csrf_failed")
			return
		}
		var metadata *store.SecurityKeypairMetadata
		switch r.FormValue("action") {
		case "generate":
			metadata, err = manager.Generate(r.Context(), time.Now())
		case "rotate":
			metadata, err = manager.Rotate(r.Context(), time.Now())
		case "republish":
			err = manager.PublishConfiguredKey(r.Context(), time.Now().UTC())
		case "delete":
			err = manager.Delete(r.Context(), r.FormValue("confirmation"))
		case "import":
			metadata, err = s.importAdminSecurityKey(r, sessionID, adminName, manager)
			if errors.Is(err, errSecurityKeyIdentityReview) {
				var mismatch *SecurityKeypairIdentityMismatch
				if errors.As(err, &mismatch) {
					s.renderAdminKeypairPage(w, r, sessionID, nil, mismatch)
					return
				}
			}
		default:
			err = errors.New("unknown keypair action")
		}
		if err != nil {
			if r.FormValue("action") == "republish" && s.securityLog != nil {
				s.securityLog("security.key_publish_failed", map[string]any{"admin": adminName, "action": "republish"})
			}
			serverAuthError(w, r, http.StatusBadRequest, "auth.pages.keypair_action_failed")
			return
		}
		if r.FormValue("action") == "generate" || r.FormValue("action") == "rotate" || r.FormValue("action") == "import" {
			if publishErr := manager.PublishConfiguredKey(r.Context(), time.Now().UTC()); publishErr != nil && s.securityLog != nil {
				s.securityLog("security.key_publish_failed", map[string]any{"admin": adminName, "action": r.FormValue("action")})
			}
		}
		if s.securityLog != nil {
			s.securityLog("security.keypair_action", map[string]any{"admin": adminName, "action": r.FormValue("action"), "fingerprint": func() string {
				if metadata != nil {
					return metadata.Fingerprint
				}
				return ""
			}()})
		}
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, POST")
		serverAuthError(w, r, http.StatusMethodNotAllowed, "auth.pages.security_method_not_allowed")
	}
}

var errSecurityKeyIdentityReview = errors.New("security key identity review required")

func (s *SecurityReportService) importAdminSecurityKey(r *http.Request, sessionID, adminName string, manager *SecurityKeypairManager) (*store.SecurityKeypairMetadata, error) {
	reason := strings.TrimSpace(r.FormValue("reason"))
	overrideIdentity := r.FormValue("override_identity") == "1"
	logImport := func(outcome string, mismatch *SecurityKeypairIdentityMismatch) {
		if s.securityLog == nil {
			return
		}
		fields := map[string]any{"admin": adminName, "ip": peerIP(r.RemoteAddr), "reason": reason, "outcome": outcome, "identity_override": overrideIdentity}
		if mismatch != nil {
			fields["expected_identity"] = keypairIdentityString(mismatch.Expected)
			fields["found_identity"] = keypairIdentityString(mismatch.Found)
		}
		s.securityLog("security.keypair_import", fields)
	}
	if r.FormValue("confirmation") != "IMPORT PGP KEY" || reason == "" || len(reason) > 500 {
		logImport("rejected_confirmation_or_reason", nil)
		return nil, errors.New("import confirmation and reason are required")
	}
	session, err := s.store.GetAdminSession(r.Context(), sessionID)
	if err != nil || session == nil {
		logImport("rejected_authentication", nil)
		return nil, errors.New("administrator session is unavailable")
	}
	accounts, ok := s.store.(interface {
		GetAdminByID(context.Context, int) (*model.Admin, error)
	})
	if !ok {
		logImport("rejected_authentication", nil)
		return nil, errors.New("administrator re-authentication is unavailable")
	}
	account, err := accounts.GetAdminByID(r.Context(), session.AdminID)
	if err != nil || account == nil || !admin.VerifyPassword(r.FormValue("current_password"), account.Password) {
		logImport("rejected_authentication", nil)
		return nil, errors.New("administrator password verification failed")
	}
	file, _, err := r.FormFile("private_key")
	if err != nil {
		logImport("rejected_upload", nil)
		return nil, errors.New("private key file is required")
	}
	defer func() { _ = file.Close() }()
	armoredPrivate, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(armoredPrivate) > 1<<20 {
		logImport("rejected_upload", nil)
		return nil, errors.New("private key file exceeds the size limit")
	}
	metadata, mismatch, err := manager.ImportPrivateKey(r.Context(), armoredPrivate, overrideIdentity, time.Now().UTC())
	if err != nil {
		logImport("rejected_key", nil)
		return nil, err
	}
	if mismatch != nil && metadata == nil {
		logImport("identity_mismatch", mismatch)
		return nil, errors.Join(errSecurityKeyIdentityReview, mismatch)
	}
	logImport("accepted", mismatch)
	return metadata, nil
}

func (s *SecurityReportService) renderAdminKeypairPage(w http.ResponseWriter, r *http.Request, sessionID string, metadata *store.SecurityKeypairMetadata, mismatch *SecurityKeypairIdentityMismatch) {
	requestOrigin, _ := url.Parse(BuildURL(r, "/"))
	csrfToken := s.adminCSRFToken(sessionID)
	http.SetCookie(w, &http.Cookie{Name: "csrf_token", Value: csrfToken, Path: prefixPagePath(requestPathPrefix(r), "/"), Secure: requestOrigin != nil && requestOrigin.Scheme == "https", SameSite: http.SameSiteStrictMode, HttpOnly: false})
	language, direction := requestLanguage(r)
	labels := map[string]string{
		"loading": serverAuthText(r, "common.loading"), "title": serverAuthText(r, "auth.pages.keypair_title"), "fingerprint": serverAuthText(r, "auth.pages.keypair_fingerprint"),
		"skip": serverAuthText(r, "nav.skip_to_content"), "created": serverAuthText(r, "auth.pages.keypair_created"), "expires": serverAuthText(r, "auth.pages.keypair_expires"),
		"download": serverAuthText(r, "auth.pages.keypair_download"), "rotate": serverAuthText(r, "auth.pages.keypair_rotate"), "delete_prompt": serverAuthText(r, "auth.pages.keypair_delete_prompt"), "delete": serverAuthText(r, "auth.pages.keypair_delete"),
		"missing": serverAuthText(r, "auth.pages.keypair_missing"), "generate": serverAuthText(r, "auth.pages.keypair_generate"), "republish": serverAuthText(r, "auth.pages.keypair_republish"),
		"rotate_warning": serverAuthText(r, "auth.pages.keypair_rotate_warning"), "delete_warning": serverAuthText(r, "auth.pages.keypair_delete_warning"), "confirm": serverAuthText(r, "common.confirm"), "cancel": serverAuthText(r, "common.cancel"),
		"import": serverAuthText(r, "auth.pages.keypair_import"), "import_phrase": serverAuthText(r, "auth.pages.keypair_import_phrase"), "import_reason": serverAuthText(r, "auth.pages.keypair_import_reason"),
		"current_password": serverAuthText(r, "auth.pages.keypair_current_password"), "override_identity": serverAuthText(r, "auth.pages.keypair_override_identity"), "identity_mismatch": serverAuthText(r, "auth.pages.keypair_identity_mismatch"),
		"expected_identity": serverAuthText(r, "auth.pages.keypair_expected_identity"), "found_identity": serverAuthText(r, "auth.pages.keypair_found_identity"),
	}
	createdDisplay, expiresDisplay := "", ""
	if metadata != nil {
		createdDisplay = FormatTime(r, metadata.CreatedAt, language)
		expiresDisplay = FormatTime(r, metadata.ExpiresAt, language)
	}
	var review *keypairIdentityReview
	if mismatch != nil {
		review = &keypairIdentityReview{Expected: keypairIdentityString(mismatch.Expected), Found: keypairIdentityString(mismatch.Found)}
	}
	var content strings.Builder
	if err := securityKeypairAdminTemplate.Execute(&content, keypairAdminPageData{Metadata: metadata, CreatedDisplay: createdDisplay, ExpiresDisplay: expiresDisplay, CSRF: csrfToken, Lang: language, Dir: direction, BasePath: requestPathPrefix(r), FormPath: prefixPagePath(requestPathPrefix(r), requestRoutePath(r)), Labels: labels, ImportReview: review}); err != nil {
		serverAuthError(w, r, http.StatusInternalServerError, "auth.pages.security_render_failed")
		return
	}
	s.renderAdminPage(w, r, labels["title"], serverAuthText(r, "auth.pages.keypair_description"), content.String())
}

func keypairIdentityString(identity SecurityKeypairIdentity) string {
	value := strings.TrimSpace(identity.Name)
	if strings.TrimSpace(identity.Comment) != "" {
		value += " (" + strings.TrimSpace(identity.Comment) + ")"
	}
	if strings.TrimSpace(identity.Email) != "" {
		value += " <" + strings.TrimSpace(identity.Email) + ">"
	}
	return value
}

type keypairIdentityReview struct {
	Expected string
	Found    string
}

type keypairAdminPageData struct {
	Metadata            *store.SecurityKeypairMetadata
	CreatedDisplay      string
	ExpiresDisplay      string
	CSRF                string
	Lang, Dir, BasePath string
	FormPath            string
	Labels              map[string]string
	ImportReview        *keypairIdentityReview
}

var securityKeypairAdminTemplate = template.Must(template.New("security-keypair-admin").Parse(`<section class="section-card" aria-labelledby="keypair-fingerprint-heading"><h2 id="keypair-fingerprint-heading">{{index .Labels "fingerprint"}}</h2>{{if .ImportReview}}<div class="notice" role="alert"><p>{{index .Labels "identity_mismatch"}}</p><p>{{index .Labels "expected_identity"}}: <code class="long-string">{{.ImportReview.Expected}}</code></p><p>{{index .Labels "found_identity"}}: <code class="long-string">{{.ImportReview.Found}}</code></p></div>{{end}}{{if .Metadata}}<p><code class="long-string">{{.Metadata.Fingerprint}}</code></p><p>{{index .Labels "created"}}: <time datetime="{{.Metadata.CreatedAt.Format "2006-01-02T15:04:05Z07:00"}}">{{.CreatedDisplay}}</time></p><p>{{index .Labels "expires"}}: <time datetime="{{.Metadata.ExpiresAt.Format "2006-01-02T15:04:05Z07:00"}}">{{.ExpiresDisplay}}</time></p><p><a href="{{.BasePath}}/.well-known/pgp-key.asc">{{index .Labels "download"}}</a></p><form class="stack" method="post" action="{{.FormPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="button" popovertarget="rotate-keypair-confirm">{{index .Labels "rotate"}}</button><div id="rotate-keypair-confirm" popover aria-labelledby="rotate-keypair-confirm-title"><h3 id="rotate-keypair-confirm-title">{{index .Labels "rotate"}}</h3><p>{{index .Labels "rotate_warning"}}</p><button class="btn btn-secondary" type="button" popovertarget="rotate-keypair-confirm" popovertargetaction="hide">{{index .Labels "cancel"}}</button><button class="btn btn-danger" type="submit" name="action" value="rotate" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "confirm"}}</button></div></form><form class="stack" method="post" action="{{.FormPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" name="action" value="republish" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "republish"}}</button></form><form class="stack" method="post" action="{{.FormPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="delete"><label for="keypair-confirmation">{{index .Labels "delete_prompt"}}</label><input class="input" id="keypair-confirmation" name="confirmation" required><button class="btn btn-danger" type="button" popovertarget="delete-keypair-confirm">{{index .Labels "delete"}}</button><div id="delete-keypair-confirm" popover aria-labelledby="delete-keypair-confirm-title"><h3 id="delete-keypair-confirm-title">{{index .Labels "delete"}}</h3><p>{{index .Labels "delete_warning"}}</p><button class="btn btn-secondary" type="button" popovertarget="delete-keypair-confirm" popovertargetaction="hide">{{index .Labels "cancel"}}</button><button class="btn btn-danger" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "confirm"}}</button></div></form>{{else}}<p>{{index .Labels "missing"}}</p><form class="stack" method="post" action="{{.FormPath}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-primary" type="submit" name="action" value="generate" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "generate"}}</button></form>{{end}}<form class="stack" method="post" action="{{.FormPath}}" enctype="multipart/form-data"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="action" value="import"><label for="pgp-private-key">{{index .Labels "import"}}</label><input class="input" id="pgp-private-key" name="private_key" type="file" accept=".asc,application/pgp-keys,text/plain" required><label for="pgp-import-confirmation">{{index .Labels "import_phrase"}}</label><input class="input" id="pgp-import-confirmation" name="confirmation" required><label for="pgp-import-reason">{{index .Labels "import_reason"}}</label><textarea class="input" id="pgp-import-reason" name="reason" maxlength="500" required></textarea><label for="pgp-import-password">{{index .Labels "current_password"}}</label><input class="input" id="pgp-import-password" name="current_password" type="password" autocomplete="current-password" required><label><input type="checkbox" name="override_identity" value="1">{{index .Labels "override_identity"}}</label><button class="btn btn-secondary" type="submit" data-loading-text="{{index $.Labels "loading"}}">{{index .Labels "import"}}</button></form></section>`))

// PGPFingerprint returns the full v4 fingerprint of a valid armored public key.
func PGPFingerprint(armoredKey []byte) (string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armoredKey))
	if err != nil || len(entities) != 1 {
		return "", errors.New("invalid OpenPGP public key")
	}
	return strings.ToUpper(hex.EncodeToString(entities[0].PrimaryKey.Fingerprint)), nil
}

// ValidateResearcherPGPKey checks a supplied armored public key before any report is stored.
func ValidateResearcherPGPKey(armoredKey []byte) error {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(armoredKey))
	if err != nil || len(entities) != 1 {
		return errors.New("invalid researcher OpenPGP public key")
	}
	if _, ok := entities[0].EncryptionKey(time.Now()); !ok {
		return errors.New("researcher OpenPGP key has no usable encryption key")
	}
	return nil
}

// SafeHTTPSKeyURL validates a keyserver URL without performing a network request.
func SafeHTTPSKeyURL(value string) (*url.URL, error) {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || strings.Contains(value, "#") {
		return nil, errors.New("invalid HTTPS key URL")
	}
	return parsed, nil
}
