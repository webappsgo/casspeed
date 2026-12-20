package config

import "testing"

func TestDefaultSessionConfiguration(t *testing.T) {
	cfg := Default()
	if cfg.Server.Session.Admin.CookieName != "admin_session" || cfg.Server.Session.Admin.MaxAge != "30d" || cfg.Server.Session.Admin.IdleTimeout != "24h" {
		t.Fatalf("admin session defaults = %#v", cfg.Server.Session.Admin)
	}
	if cfg.Server.Session.User.CookieName != "user_session" || cfg.Server.Session.User.MaxAge != "7d" || cfg.Server.Session.User.IdleTimeout != "24h" {
		t.Fatalf("user session defaults = %#v", cfg.Server.Session.User)
	}
	if !cfg.Server.Session.ExtendOnActivity || !cfg.Server.Session.HTTPOnly || cfg.Server.Session.Secure != "auto" || cfg.Server.Session.SameSite != "strict" {
		t.Fatalf("shared session defaults = %#v", cfg.Server.Session)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default session config is invalid: %v", err)
	}
}

func TestValidateSessionConfiguration(t *testing.T) {
	tests := []struct {
		name   string
		update func(*Config)
	}{
		{name: "invalid maximum age", update: func(cfg *Config) { cfg.Server.Session.User.MaxAge = "forever" }},
		{name: "non-positive idle timeout", update: func(cfg *Config) { cfg.Server.Session.Admin.IdleTimeout = "0s" }},
		{name: "invalid cookie name", update: func(cfg *Config) { cfg.Server.Session.User.CookieName = "bad name" }},
		{name: "invalid secure mode", update: func(cfg *Config) { cfg.Server.Session.Secure = "sometimes" }},
		{name: "invalid same-site mode", update: func(cfg *Config) { cfg.Server.Session.SameSite = "cross-site" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := Default()
			test.update(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatal("invalid session configuration was accepted")
			}
		})
	}
}
