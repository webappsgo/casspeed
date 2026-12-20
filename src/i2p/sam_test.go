package i2p

import (
	"bufio"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestI2PBase64UsesSAMAlphabet(t *testing.T) {
	value := []byte{0xfb, 0xff, 0xfc}
	encoded := i2pBase64.EncodeToString(value)
	if !strings.ContainsAny(encoded, "-~") {
		t.Fatalf("encoded value %q did not use I2P base64 alphabet", encoded)
	}
	decoded, err := i2pBase64.DecodeString(encoded)
	if err != nil || string(decoded) != string(value) {
		t.Fatalf("I2P base64 round trip = %x, %v", decoded, err)
	}
}

func TestDestinationBytesAndB32Address(t *testing.T) {
	destination := make([]byte, 391)
	destination[0] = 1
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := make([]byte, len(destination)+64)
	copy(private, destination)
	encoded := i2pBase64.EncodeToString(private)
	got, err := destinationBytes(encoded)
	if err != nil || len(got) != len(destination) {
		t.Fatalf("destinationBytes length = %d, %v", len(got), err)
	}
	wantDigest := sha256.Sum256(destination)
	wantAddress := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(wantDigest[:])) + ".b32.i2p"
	if address := base32Address(got); address != wantAddress {
		t.Fatalf("b32 address = %q, want %q", address, wantAddress)
	}
}

func TestParseSAMReply(t *testing.T) {
	reply := parseSAMReply("SESSION STATUS RESULT=OK DESTINATION=abc")
	if reply.Topic != "SESSION" || reply.Action != "STATUS" || reply.Fields["RESULT"] != "OK" || reply.Fields["DESTINATION"] != "abc" {
		t.Fatalf("parsed SAM reply = %#v", reply)
	}
}

func TestSAMVersionAndDestinationValidation(t *testing.T) {
	for _, test := range []struct {
		value string
		major int
		minor int
		valid bool
	}{
		{value: "3.1", major: 3, minor: 1, valid: true},
		{value: "3.3", major: 3, minor: 3, valid: true},
		{value: "2.0", major: 2, minor: 0, valid: true},
		{value: "3", valid: false},
		{value: "x.1", valid: false},
		{value: "3.x", valid: false},
	} {
		major, minor, valid := samVersion(test.value)
		if valid != test.valid || test.valid && (major != test.major || minor != test.minor) {
			t.Errorf("samVersion(%q) = %d.%d, %t", test.value, major, minor, valid)
		}
	}
	for _, value := range []string{"", "invalid", i2pBase64.EncodeToString(make([]byte, 386))} {
		if _, err := destinationBytes(value); err == nil {
			t.Errorf("destinationBytes(%q) unexpectedly succeeded", value)
		}
	}
	truncated := make([]byte, 387)
	binary.BigEndian.PutUint16(truncated[385:387], 1)
	if _, err := destinationBytes(i2pBase64.EncodeToString(truncated)); err == nil {
		t.Fatal("destinationBytes accepted a truncated certificate")
	}
	if got := parseSAMReply("malformed"); got.Topic != "" || got.Action != "" || len(got.Fields) != 0 {
		t.Fatalf("parseSAMReply malformed response = %#v", got)
	}
}

func TestLoadOrCreateDestinationPersistsPrivateKey(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "i2p", "destination.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		t.Fatal(err)
	}
	key := testDestinationKey()
	local, remote := net.Pipe()
	defer func() {
		if err := local.Close(); err != nil {
			t.Errorf("close local SAM pipe: %v", err)
		}
	}()
	defer func() {
		if err := remote.Close(); err != nil {
			t.Errorf("close remote SAM pipe: %v", err)
		}
	}()
	go func() {
		reader := bufio.NewReader(remote)
		_, _ = reader.ReadString('\n')
		_, _ = remote.Write([]byte("DEST REPLY RESULT=OK PRIV=" + key + "\n"))
	}()
	got, err := loadOrCreateDestination(local, bufio.NewReader(local), keyPath, 7)
	if err != nil || got != key {
		t.Fatalf("loadOrCreateDestination() = %q, %v", got, err)
	}
	contents, err := os.ReadFile(keyPath)
	if err != nil || string(contents) != key {
		t.Fatalf("persisted key = %q, %v", contents, err)
	}
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("destination key mode = %v, %v; want 0600", info, err)
	}
	if got, err := loadOrCreateDestination(nil, nil, keyPath, 7); err != nil || got != key {
		t.Fatalf("existing destination key = %q, %v", got, err)
	}
}

func TestLoadOrCreateDestinationRejectsInvalidKeysAndSAMReplies(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "invalid.key")
	if err := os.WriteFile(keyPath, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateDestination(nil, nil, keyPath, 7); err == nil {
		t.Fatal("invalid stored destination key was accepted")
	}
	for _, reply := range []string{"ERROR", "DEST REPLY RESULT=INVALID_KEY", "DEST REPLY RESULT=OK PRIV=invalid"} {
		local, remote := net.Pipe()
		go func() {
			reader := bufio.NewReader(remote)
			_, _ = reader.ReadString('\n')
			_, _ = remote.Write([]byte(reply + "\n"))
			_ = remote.Close()
		}()
		if _, err := loadOrCreateDestination(local, bufio.NewReader(local), filepath.Join(directory, "missing-"+base64.RawURLEncoding.EncodeToString([]byte(reply))), 7); err == nil {
			t.Errorf("loadOrCreateDestination accepted SAM reply %q", reply)
		}
		_ = local.Close()
	}
}

func testDestinationKey() string {
	destination := make([]byte, 391)
	destination[0] = 1
	binary.BigEndian.PutUint16(destination[385:387], 4)
	private := make([]byte, len(destination)+64)
	copy(private, destination)
	return i2pBase64.EncodeToString(private)
}

func TestWatchSAMSocketSignalsPeerClosure(t *testing.T) {
	local, remote := net.Pipe()
	defer func() { _ = local.Close() }()
	done := make(chan struct{})
	lost := make(chan struct{})
	go watchSAMSocket(local, bufio.NewReader(local), done, func() { close(lost) })
	_ = remote.Close()
	select {
	case <-lost:
	case <-time.After(time.Second):
		t.Fatal("SAM socket closure was not reported")
	}
	close(done)
}

func TestI2PDConfigDisablesUnusedServices(t *testing.T) {
	content := i2pdConfig(64001, "/var/log/casspeed/i2pd.log")
	for _, required := range []string{"notransit = true", "floodfill = false", "[sam]\nenabled = true", "port = 64001", "[http]\nenabled = false", "[httpproxy]\nenabled = false", "[socksproxy]\nenabled = false", "[bob]\nenabled = false", "[i2cp]\nenabled = false", "[i2pcontrol]\nenabled = false", "[upnp]\nenabled = false"} {
		if !strings.Contains(content, required) {
			t.Errorf("i2pd.conf missing %q", required)
		}
	}
}
