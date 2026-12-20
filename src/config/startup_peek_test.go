package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPeekStartupSettingsUsesOrderedListenerOverlaysAndAuditArea(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(configDir, "server.yml"):       "server:\n  port: 8080\n  address: 127.0.0.1\n  daemonize: false\n  pidfile: true\n  token: ignored\n",
		filepath.Join(dropInDir, "10-listener.yml"):  "server:\n  port: 8443\n  daemonize: true\n",
		filepath.Join(dropInDir, "20-listener.yaml"): "server:\n  address: 127.0.0.2\n  pidfile: false\n",
		filepath.Join(dropInDir, "logs.yml"):         "server:\n  logs:\n    audit:\n      filename: audit-main.log\n      group: auditors\n",
		filepath.Join(dropInDir, "30-malformed.yml"): "server: [",
	}
	for path, contents := range files {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	settings := PeekStartupSettings(configDir)
	if settings.Port != 8443 || settings.Address != "127.0.0.2" || !settings.Daemonize || settings.PIDFile {
		t.Fatalf("listener startup settings = %#v", settings)
	}
	if settings.AuditFilename != "audit-main.log" || settings.AuditGroup != "auditors" {
		t.Fatalf("audit startup settings = %#v", settings)
	}
}

func TestPeekStartupSettingsRejectsUnsafeAuditFilename(t *testing.T) {
	configDir := t.TempDir()
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dropInDir, "logs.yml")
	if err := os.WriteFile(path, []byte("server:\n  logs:\n    audit:\n      filename: ../audit.log\n      group: ''\n"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := PeekStartupSettings(configDir)
	if settings.AuditFilename != "audit.log" || settings.AuditGroup != "" {
		t.Fatalf("unsafe audit startup settings = %#v", settings)
	}
}
