package server

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestClusterBootstrapCipherBindsEncryptedFieldsToContext(t *testing.T) {
	cipher, err := newClusterBootstrapCipher("node_0123456789abcdefghijklmnopqrstuv")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("sensitive connection secret")
	encoded, err := cipher.encrypt("cluster-a", "node-a.example.test", "database.password_encrypted", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := cipher.decrypt("cluster-a", "node-a.example.test", "database.password_encrypted", encoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(plaintext) {
		t.Fatalf("decoded value = %q, want original plaintext", decoded)
	}
	for _, context := range [][3]string{
		{"cluster-b", "node-a.example.test", "database.password_encrypted"},
		{"cluster-a", "node-b.example.test", "database.password_encrypted"},
		{"cluster-a", "node-a.example.test", "cache.password_encrypted"},
	} {
		if _, err := cipher.decrypt(context[0], context[1], context[2], encoded); err == nil {
			t.Errorf("decrypt accepted changed context %#v", context)
		}
	}
	if strings.Contains(encoded, string(plaintext)) {
		t.Fatal("encoded value contains plaintext")
	}
}

func TestClusterBootstrapCipherRejectsInvalidWireData(t *testing.T) {
	if _, err := newClusterBootstrapCipher("not-a-join-token"); err == nil {
		t.Fatal("invalid join token accepted")
	}
	cipher, err := newClusterBootstrapCipher("node_0123456789abcdefghijklmnopqrstuv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cipher.decrypt("cluster-a", "node-a.example.test", "database.password_encrypted", "not-base64!"); err == nil {
		t.Fatal("invalid base64 accepted")
	}
	unsupported := base64.StdEncoding.EncodeToString([]byte{2})
	if _, err := cipher.decrypt("cluster-a", "node-a.example.test", "database.password_encrypted", unsupported); err == nil {
		t.Fatal("unsupported wire version accepted")
	}
}
