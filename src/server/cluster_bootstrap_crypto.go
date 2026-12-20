package server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/argon2"
)

const clusterBootstrapVersion byte = 1

type clusterBootstrapCipher struct {
	aead cipher.AEAD
}

func newClusterBootstrapCipher(token string) (*clusterBootstrapCipher, error) {
	if len(token) != 37 || !strings.HasPrefix(token, "node_") {
		return nil, errors.New("invalid cluster join token")
	}
	salt := sha256.Sum256([]byte("cluster_join_" + token))
	key := argon2.IDKey([]byte(token), salt[:16], 3, 64*1024, 4, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cluster bootstrap cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create cluster bootstrap authenticator: %w", err)
	}
	return &clusterBootstrapCipher{aead: aead}, nil
}

func (c *clusterBootstrapCipher) encrypt(clusterID, hostname, field string, plaintext []byte) (string, error) {
	if err := validateClusterBootstrapContext(clusterID, hostname, field); err != nil {
		return "", err
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate cluster bootstrap nonce: %w", err)
	}
	sealed := c.aead.Seal(nil, nonce, plaintext, clusterBootstrapAAD(clusterID, hostname, field))
	payload := make([]byte, 1, 1+len(nonce)+len(sealed))
	payload[0] = clusterBootstrapVersion
	payload = append(payload, nonce...)
	payload = append(payload, sealed...)
	return base64.StdEncoding.EncodeToString(payload), nil
}

func (c *clusterBootstrapCipher) decrypt(clusterID, hostname, field, encoded string) ([]byte, error) {
	if err := validateClusterBootstrapContext(clusterID, hostname, field); err != nil {
		return nil, err
	}
	payload, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("cluster bootstrap field is not valid base64")
	}
	minimum := 1 + c.aead.NonceSize() + c.aead.Overhead()
	if len(payload) < minimum || payload[0] != clusterBootstrapVersion {
		return nil, errors.New("cluster bootstrap field has an unsupported wire format")
	}
	nonce := payload[1 : 1+c.aead.NonceSize()]
	plaintext, err := c.aead.Open(nil, nonce, payload[1+c.aead.NonceSize():], clusterBootstrapAAD(clusterID, hostname, field))
	if err != nil {
		return nil, errors.New("cluster bootstrap field authentication failed")
	}
	return plaintext, nil
}

func clusterBootstrapAAD(clusterID, hostname, field string) []byte {
	return []byte("cluster_join_v1|" + clusterID + "|" + hostname + "|" + field)
}

func validateClusterBootstrapContext(clusterID, hostname, field string) error {
	if strings.TrimSpace(clusterID) == "" || strings.TrimSpace(hostname) == "" || strings.TrimSpace(field) == "" || strings.ContainsAny(clusterID+hostname+field, "|\r\n") {
		return errors.New("invalid cluster bootstrap field context")
	}
	return nil
}
