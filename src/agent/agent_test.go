package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigAppliesAgentEnvironmentAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfg, err := loadConfig(filepath.Join(dir, "config"), filepath.Join(dir, "data"), "https://speed.example", func(key string) string {
		switch key {
		case "CASSPEED_AGENT_HOSTNAME":
			return "laptop"
		case "CASSPEED_AGENT_COLLECTION_INTERVAL":
			return "90s"
		case "CASSPEED_OUTPUT_COLOR":
			return "off"
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Identity.Hostname != "laptop" || cfg.interval.String() != "1m30s" || cfg.Server.APIVersion != "v1" || cfg.Collection.BatchSize != 100 || cfg.Output.Color != "off" {
		t.Fatalf("unexpected config: %#v", cfg)
	}
}

func TestLoadConfigUsesGenericServerAndTokenFallbacks(t *testing.T) {
	values := map[string]string{
		"DOMAIN": "speed.example.test",
		"PORT":   "80",
		"TOKEN":  "usr_abcdefghijklmnopqrstuvwxyz012345",
	}
	env := func(key string) string { return values[key] }
	dir := t.TempDir()
	cfg, err := loadConfig(filepath.Join(dir, "config"), filepath.Join(dir, "data"), "", env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "http://speed.example.test:80" || cfg.Auth.Token != values["TOKEN"] {
		t.Fatalf("generic fallbacks resolved server=%q token=%q", cfg.Server.Primary, cfg.Auth.Token)
	}

	values["CASSPEED_AGENT_SERVER_PRIMARY"] = "https://agent.example.test"
	values["CASSPEED_AGENT_TOKEN"] = "adm_abcdefghijklmnopqrstuvwxyz012345"
	cfg, err = loadConfig(filepath.Join(dir, "config"), filepath.Join(dir, "data"), "", env)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != values["CASSPEED_AGENT_SERVER_PRIMARY"] || cfg.Auth.Token != values["CASSPEED_AGENT_TOKEN"] {
		t.Fatalf("prefixed values did not take precedence: server=%q token=%q", cfg.Server.Primary, cfg.Auth.Token)
	}
}

func TestAgentDomainURL(t *testing.T) {
	for _, test := range []struct {
		domain string
		port   string
		want   string
		bad    bool
	}{
		{domain: "speed.example.test", want: "https://speed.example.test"},
		{domain: "speed.example.test", port: "80", want: "http://speed.example.test:80"},
		{domain: "https://speed.example.test/base", port: "8443", want: "https://speed.example.test:8443/base"},
		{domain: "http://[2001:db8::1]", want: "http://[2001:db8::1]"},
		{domain: "speed.example.test", port: "invalid", bad: true},
		{domain: "https://user@speed.example.test", bad: true},
	} {
		got, err := agentDomainURL(test.domain, test.port)
		if test.bad {
			if err == nil {
				t.Errorf("agentDomainURL(%q, %q) = %q, want error", test.domain, test.port, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("agentDomainURL(%q, %q) = %q, %v; want %q", test.domain, test.port, got, err, test.want)
		}
	}
}

func TestValidateAgentTokenScopes(t *testing.T) {
	for _, token := range []string{"usr_abcdefghijklmnopqrstuvwxyz012345", "adm_abcdefghijklmnopqrstuvwxyz012345"} {
		if err := validateAgentToken(token); err != nil {
			t.Errorf("valid token rejected: %v", err)
		}
	}
	for _, token := range []string{"org_abcdefghijklmnopqrstuvwxyz012345", "usr_short"} {
		if err := validateAgentToken(token); err == nil {
			t.Errorf("invalid token accepted: %q", token)
		}
	}
}

func TestReadAgentTokenRequiresPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("usr_abcdefghijklmnopqrstuvwxyz012345\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if token, err := readAgentToken(path); err != nil || token != "usr_abcdefghijklmnopqrstuvwxyz012345" {
		t.Fatalf("readAgentToken() = %q, %v", token, err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentToken(path); err == nil {
		t.Fatal("readAgentToken accepted group-readable token file")
	}
}

func TestOfflineBufferKeepsNewestSamples(t *testing.T) {
	path := filepath.Join(t.TempDir(), "buffer.json")
	for i := 1; i <= 3; i++ {
		if err := appendSample(path, metricSample{RecordedAt: string(rune('0' + i))}, 2); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved bufferedSamples
	if err = json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if len(saved.Samples) != 2 || saved.Samples[0].RecordedAt != "2" || saved.Samples[1].RecordedAt != "3" {
		t.Fatalf("buffer = %#v", saved.Samples)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("buffer permissions = %v, %v", info, err)
	}
}

func TestRegistrationMarkerDoesNotStoreToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent-registration.json")
	token := "usr_abcdefghijklmnopqrstuvwxyz012345"
	if err := writeRegistrationMarker(path, token, "agent-id"); err != nil {
		t.Fatal(err)
	}
	if registrationRequired(path, token) {
		t.Fatal("registration marker was not recognized")
	}
	if !registrationRequired(path, token+"x") {
		t.Fatal("token change did not require registration")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "" || contains(string(data), token) {
		t.Fatal("registration marker contains plaintext token")
	}
}

func contains(value, part string) bool {
	for i := 0; i+len(part) <= len(value); i++ {
		if value[i:i+len(part)] == part {
			return true
		}
	}
	return false
}
