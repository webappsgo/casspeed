package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

func TestSSLReminderRungSelectsOnlyCurrentThreshold(t *testing.T) {
	for _, test := range []struct {
		days int
		want int
	}{
		{days: 40, want: 0},
		{days: 30, want: 30},
		{days: 20, want: 30},
		{days: 14, want: 14},
		{days: 8, want: 14},
		{days: 7, want: 7},
		{days: 4, want: 7},
		{days: 3, want: 3},
		{days: 2, want: 3},
		{days: 1, want: 1},
		{days: 0, want: 1},
	} {
		if got := sslReminderRung(test.days); got != test.want {
			t.Errorf("sslReminderRung(%d) = %d, want %d", test.days, got, test.want)
		}
	}
}

func TestSSLReminderRungNotificationSeverity(t *testing.T) {
	for _, test := range []struct {
		rung int
		want string
	}{{30, "info"}, {14, "info"}, {7, "warning"}, {3, "error"}, {1, "error"}} {
		if got := sslReminderNotificationType(test.rung); got != test.want {
			t.Errorf("sslReminderNotificationType(%d) = %q, want %q", test.rung, got, test.want)
		}
	}
}

func TestSSLCertificateExpiryReminderDiscoveryUsesConfiguredAndManagedCertificates(t *testing.T) {
	root := t.TempDir()
	configured := filepath.Join(root, "configured.pem")
	managedDirectory := filepath.Join(root, "ssl", "letsencrypt", "example.test")
	if err := os.MkdirAll(managedDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	certificatePEM := testSSLCertificatePEM(t, "example.test", time.Now().Add(20*24*time.Hour))
	if err := os.WriteFile(configured, certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(managedDirectory, "fullchain.pem"), certificatePEM, 0600); err != nil {
		t.Fatal(err)
	}
	server := minimalServer()
	server.ConfigPath = filepath.Join(root, "server.yml")
	server.Config.Server.SSL.Cert = configured
	server.Config.Server.SSL.Key = filepath.Join(root, "key.pem")
	certificates, err := server.sslExpiryCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(certificates) != 1 {
		t.Fatalf("discovered %d certificates, want one deduplicated certificate", len(certificates))
	}
	if certificates[0].certificate.Subject.CommonName != "example.test" || len(certificates[0].fingerprint) != 64 {
		t.Fatalf("discovered certificate = (%q, %q)", certificates[0].certificate.Subject.CommonName, certificates[0].fingerprint)
	}
}

func TestSSLCertificateExpiryEarlyReminderUsesWebUIWithoutEmail(t *testing.T) {
	server, adminID := newAdminNotificationAPITestServer(t)
	certificate := &x509.Certificate{
		Subject:  pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"},
		NotAfter: time.Now().UTC().Add(29 * 24 * time.Hour),
	}
	now := time.Now().UTC()
	admins := server.Store.(sslReminderAdmins)
	if err := server.deliverSSLExpiryReminder(context.Background(), admins, certificate, 29, 30, now); err != nil {
		t.Fatal(err)
	}
	items, err := server.Store.(store.AdminNotificationStore).GetAdminNotifications(context.Background(), adminID, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Type != "info" || !strings.Contains(items[0].Message, "example.test") {
		t.Fatalf("early expiry notifications = %#v, want one informational WebUI reminder", items)
	}
}

func testSSLCertificatePEM(t *testing.T, domain string, expires time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     expires,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
