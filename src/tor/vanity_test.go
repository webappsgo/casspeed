package tor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOnionV3AddressDerivationAndValidation(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := onionV3Address(publicKey)
	if !validOnionAddress(address) {
		t.Fatalf("derived v3 onion address %q did not validate", address)
	}
	first := byte('a')
	if address[0] == first {
		first = 'b'
	}
	mutated := string(first) + address[1:]
	if validOnionAddress(mutated) {
		t.Fatalf("mutated v3 onion address %q unexpectedly validated", mutated)
	}
}

func TestValidateVanityPrefix(t *testing.T) {
	for _, prefix := range []string{"a", "myapp", "test27"} {
		if err := ValidateVanityPrefix(prefix); err != nil {
			t.Errorf("ValidateVanityPrefix(%q) = %v", prefix, err)
		}
	}
	for _, prefix := range []string{"", "ABCDEFG", "UPPER", "bad-prefix", "1", "1234567"} {
		if err := ValidateVanityPrefix(prefix); err == nil {
			t.Errorf("ValidateVanityPrefix(%q) unexpectedly succeeded", prefix)
		}
	}
}

func TestVanityCandidateStorageAndImport(t *testing.T) {
	dataDir := t.TempDir()
	manager := NewVanityManager(dataDir)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := onionV3Address(publicKey)
	root := filepath.Join(dataDir, "source")
	if err := writeVanityCandidate(root, address, privateKey, publicKey); err != nil {
		t.Fatal(err)
	}
	candidateDir := filepath.Join(root, address)
	if _, err := readVanityCandidate(candidateDir, address); err != nil {
		t.Fatalf("read generated candidate: %v", err)
	}
	for _, name := range []string{"hs_ed25519_secret_key", "hs_ed25519_public_key", "hostname"} {
		info, err := os.Stat(filepath.Join(candidateDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Errorf("%s permissions = %04o, want 0600", name, info.Mode().Perm())
		}
	}
	imported, err := manager.ImportCandidate(candidateDir)
	if err != nil {
		t.Fatal(err)
	}
	if imported != address {
		t.Fatalf("imported address = %q, want %q", imported, address)
	}
	if candidates := manager.Candidates(); len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("candidate list = %#v, want [%q]", candidates, address)
	}
}

func TestImportKeyFilesDerivesMissingPublicKeyAndHostname(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := expandedTorPrivateKey(privateKey[:ed25519.SeedSize])
	if err != nil {
		t.Fatal(err)
	}
	secretFile := append([]byte(vanitySecretHeader), secret...)
	manager := NewVanityManager(t.TempDir())
	address, err := manager.ImportKeyFiles(secretFile, nil, nil)
	if err != nil {
		t.Fatalf("import secret key only: %v", err)
	}
	if address != onionV3Address(publicKey) {
		t.Fatalf("imported address = %q, want %q", address, onionV3Address(publicKey))
	}
	if _, err := readVanityCandidate(filepath.Join(manager.root, address), address); err != nil {
		t.Fatalf("derived candidate is invalid: %v", err)
	}
}

func TestImportKeyFilesRejectsMismatchedOptionalIdentity(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := expandedTorPrivateKey(privateKey[:ed25519.SeedSize])
	if err != nil {
		t.Fatal(err)
	}
	secretFile := append([]byte(vanitySecretHeader), secret...)
	differentPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicFile := append([]byte(vanityPublicHeader), differentPublic...)
	manager := NewVanityManager(t.TempDir())
	if _, err := manager.ImportKeyFiles(secretFile, publicFile, []byte(onionV3Address(publicKey))); err == nil {
		t.Fatal("mismatched public key was accepted")
	}
	if _, err := manager.ImportKeyFiles(secretFile, nil, []byte("invalid.onion")); err == nil {
		t.Fatal("mismatched hostname was accepted")
	}
}

func TestImportKeyFilesRejectsMalformedKeyMaterial(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := expandedTorPrivateKey(privateKey[:ed25519.SeedSize])
	if err != nil {
		t.Fatal(err)
	}
	validSecretFile := append([]byte(vanitySecretHeader), secret...)
	validPublicFile := append([]byte(vanityPublicHeader), publicKey...)
	address := onionV3Address(publicKey)
	for _, test := range []struct {
		name       string
		secretFile []byte
		publicFile []byte
		hostname   []byte
	}{
		{name: "wrong secret header", secretFile: append([]byte("bad header"), secret...)},
		{name: "short secret file", secretFile: validSecretFile[:len(validSecretFile)-1]},
		{name: "wrong public header", secretFile: validSecretFile, publicFile: append([]byte("bad header"), publicKey...)},
		{name: "short public file", secretFile: validSecretFile, publicFile: validPublicFile[:len(validPublicFile)-1]},
		{name: "invalid expanded key", secretFile: append([]byte(vanitySecretHeader), make([]byte, 64)...)},
		{name: "wrong hostname", secretFile: validSecretFile, hostname: []byte("other.onion")},
	} {
		t.Run(test.name, func(t *testing.T) {
			manager := NewVanityManager(t.TempDir())
			if _, err := manager.ImportKeyFiles(test.secretFile, test.publicFile, test.hostname); err == nil {
				t.Fatal("malformed key material was imported")
			}
			if candidates := manager.Candidates(); len(candidates) != 0 {
				t.Fatalf("failed import left candidates behind: %#v (expected identity %s)", candidates, address)
			}
		})
	}
}

func TestVanityCandidateRejectsTamperedKeyFiles(t *testing.T) {
	dataDir := t.TempDir()
	manager := NewVanityManager(dataDir)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := onionV3Address(publicKey)
	root := filepath.Join(dataDir, "candidates")
	if err := writeVanityCandidate(root, address, privateKey, publicKey); err != nil {
		t.Fatal(err)
	}
	candidateDir := filepath.Join(root, address)
	if err := os.WriteFile(filepath.Join(candidateDir, "hostname"), []byte("different.onion\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readVanityCandidate(candidateDir, address); err == nil {
		t.Fatal("candidate with mismatched hostname was accepted")
	}
	if _, err := manager.ImportCandidate(candidateDir); err == nil {
		t.Fatal("candidate with mismatched hostname was imported")
	}
}

func TestImportKeyFilesDuplicateDoesNotReplaceCandidate(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := expandedTorPrivateKey(privateKey[:ed25519.SeedSize])
	if err != nil {
		t.Fatal(err)
	}
	secretFile := append([]byte(vanitySecretHeader), secret...)
	manager := NewVanityManager(t.TempDir())
	address, err := manager.ImportKeyFiles(secretFile, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ImportKeyFiles(secretFile, nil, nil); err == nil {
		t.Fatal("duplicate candidate import unexpectedly succeeded")
	}
	if candidates := manager.Candidates(); len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("duplicate import altered candidate list: %#v", candidates)
	}
}

func TestApplyCandidateReplacesLiveIdentity(t *testing.T) {
	manager, address := testVanityCandidate(t)
	liveDir := filepath.Join(t.TempDir(), "tor", "hidden_service")
	if err := os.MkdirAll(liveDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveDir, "hostname"), []byte("old identity\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stopped := 0
	started := 0
	err := manager.ApplyCandidate(address, liveDir, func() error {
		stopped++
		return nil
	}, func() (string, error) {
		started++
		return address, nil
	})
	if err != nil {
		t.Fatalf("ApplyCandidate() error = %v", err)
	}
	if stopped != 1 || started != 1 {
		t.Fatalf("callbacks: stop=%d start=%d", stopped, started)
	}
	data, err := os.ReadFile(filepath.Join(liveDir, "hostname"))
	if err != nil || string(data) != address+"\n" {
		t.Fatalf("active hostname = %q, err = %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(manager.root, address)); !os.IsNotExist(err) {
		t.Fatalf("applied candidate remains in the candidate directory: %v", err)
	}
}

func TestApplyCandidateRestoresPreviousIdentityAfterMismatch(t *testing.T) {
	manager, address := testVanityCandidate(t)
	liveDir := filepath.Join(t.TempDir(), "tor", "hidden_service")
	if err := os.MkdirAll(liveDir, 0700); err != nil {
		t.Fatal(err)
	}
	const oldHostname = "oldidentity.onion\n"
	if err := os.WriteFile(filepath.Join(liveDir, "hostname"), []byte(oldHostname), 0600); err != nil {
		t.Fatal(err)
	}
	stops := 0
	starts := 0
	err := manager.ApplyCandidate(address, liveDir, func() error {
		stops++
		return nil
	}, func() (string, error) {
		starts++
		if starts == 1 {
			return "unexpected.onion", nil
		}
		return "oldidentity.onion", nil
	})
	if err == nil {
		t.Fatal("ApplyCandidate() accepted a mismatched published address")
	}
	if stops != 2 || starts != 2 {
		t.Fatalf("rollback callbacks: stop=%d start=%d", stops, starts)
	}
	data, readErr := os.ReadFile(filepath.Join(liveDir, "hostname"))
	if readErr != nil || string(data) != oldHostname {
		t.Fatalf("restored hostname = %q, err = %v", data, readErr)
	}
}

func TestApplyCandidateRequiresValidCandidateAndCallbacks(t *testing.T) {
	manager, address := testVanityCandidate(t)
	if err := manager.ApplyCandidate("invalid", filepath.Join(t.TempDir(), "live"), func() error { return nil }, func() (string, error) { return "", nil }); err == nil {
		t.Fatal("ApplyCandidate() accepted an invalid address")
	}
	if err := manager.ApplyCandidate(address, filepath.Join(t.TempDir(), "live"), nil, nil); err == nil {
		t.Fatal("ApplyCandidate() accepted missing callbacks")
	}
	stopErr := manager.ApplyCandidate(address, filepath.Join(t.TempDir(), "live"), func() error { return os.ErrPermission }, func() (string, error) { return "", nil })
	if stopErr == nil {
		t.Fatal("ApplyCandidate() continued after Tor stop failed")
	}
}

func TestVanityManagerStartCancelAndStatus(t *testing.T) {
	manager := NewVanityManager(t.TempDir())
	if got := DefaultVanityWorkers(); got < 1 {
		t.Fatalf("DefaultVanityWorkers() = %d, want at least one worker", got)
	}
	if status := manager.Status(); status.State != "idle" || len(status.Candidates) != 0 {
		t.Fatalf("initial status = %#v", status)
	}
	if err := manager.Start(context.Background(), "", 1); err == nil {
		t.Fatal("Start accepted an empty prefix")
	}
	if err := manager.Start(context.Background(), "valid", runtime.NumCPU()+1); err == nil {
		t.Fatal("Start accepted more workers than available CPUs")
	}
	if err := manager.Start(context.Background(), "zzzzzz", 1); err != nil {
		t.Fatalf("Start returned an error: %v", err)
	}
	if !manager.Cancel() {
		t.Fatal("Cancel did not cancel an active search")
	}
	manager.Close()
	if manager.Cancel() {
		t.Fatal("Cancel reported an idle search as active")
	}
	if status := manager.Status(); status.State != "idle" || status.Prefix != "zzzzzz" || status.Workers != 1 {
		t.Fatalf("status after cancellation = %#v", status)
	}
}

func TestValidOnionAddress(t *testing.T) {
	manager, address := testVanityCandidate(t)
	if !ValidOnionAddress(address) {
		t.Fatalf("ValidOnionAddress rejected generated candidate %q", address)
	}
	if ValidOnionAddress(strings.ToUpper(address)) || ValidOnionAddress("not-an-onion") {
		t.Fatal("ValidOnionAddress accepted a non-canonical or malformed address")
	}
	if candidates := manager.Candidates(); len(candidates) != 1 || candidates[0] != address {
		t.Fatalf("Candidates() = %#v, want [%q]", candidates, address)
	}
}

func testVanityCandidate(t *testing.T) (*VanityManager, string) {
	t.Helper()
	manager := NewVanityManager(t.TempDir())
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	address := onionV3Address(publicKey)
	if err := writeVanityCandidate(manager.root, address, privateKey, publicKey); err != nil {
		t.Fatal(err)
	}
	return manager, address
}
