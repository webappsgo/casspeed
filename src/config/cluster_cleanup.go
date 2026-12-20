package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

func RemoveClusterConnectionSecrets(secretsPath, serverConfigPath string) error {
	marker := filepath.Join(filepath.Dir(serverConfigPath), ".cluster-removed")
	if err := os.WriteFile(marker, []byte("removed\n"), 0600); err != nil {
		return fmt.Errorf("write cluster removal marker: %w", err)
	}
	if err := os.Chmod(marker, 0600); err != nil {
		return fmt.Errorf("secure cluster removal marker: %w", err)
	}
	if data, err := os.ReadFile(secretsPath); err == nil {
		var values map[string]any
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse secrets.yml during cluster removal: %w", err)
		}
		for _, path := range [][]string{
			{"server", "token"},
			{"server", "security", "encryption_key"},
			{"server", "security", "encryption_key_version"},
			{"security", "encryption_key"},
			{"security", "encryption_key_version"},
			{"server", "notifications", "email", "smtp", "password"},
			{"server", "database", "password"},
			{"server", "database", "token"},
			{"server", "database", "url"},
			{"server", "cache", "password"},
			{"server", "cache", "url"},
			{"server", "builds", "egress_proxy_token"},
			{"server", "pages", "contact", "captcha_secret_key"},
			{"server", "ssl", "letsencrypt", "dns_credentials"},
			{"data", "cve", "api_key"},
			{"server", "backup", "encryption_password"},
			{"server", "metrics", "auth", "tokens", "prometheus"},
			{"server", "metrics", "auth", "tokens", "grafana"},
			{"server", "metrics", "auth", "tokens", "loki"},
			{"server", "logs", "remote", "loki", "auth", "bearer_token"},
			{"server", "logs", "remote", "loki", "auth", "username"},
			{"server", "logs", "remote", "loki", "auth", "password"},
		} {
			removeAtPath(values, path)
		}
		removeProviderSecrets(values)
		removeContactWebhooks(values)
		updated, err := yaml.Marshal(values)
		if err != nil {
			return fmt.Errorf("encode secrets.yml during cluster removal: %w", err)
		}
		if err := atomicConfigWrite(secretsPath, updated); err != nil {
			return fmt.Errorf("write secrets.yml during cluster removal: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read secrets.yml during cluster removal: %w", err)
	}
	if data, err := os.ReadFile(serverConfigPath); err == nil {
		var values map[string]any
		if err := yaml.Unmarshal(data, &values); err != nil {
			return fmt.Errorf("parse server.yml during cluster removal: %w", err)
		}
		server, ok := values["server"].(map[string]any)
		if ok {
			delete(server, "cluster")
			for _, path := range [][]string{
				{"server", "token"},
				{"server", "security", "encryption_key"},
				{"server", "security", "encryption_key_version"},
				{"server", "database", "password"},
				{"server", "database", "token"},
				{"server", "database", "url"},
				{"server", "cache", "password"},
				{"server", "cache", "url"},
				{"server", "builds", "egress_proxy_token"},
				{"server", "pages", "contact", "captcha_secret_key"},
				{"server", "ssl", "letsencrypt", "dns_credentials"},
				{"data", "cve", "api_key"},
				{"server", "backup", "encryption_password"},
				{"server", "metrics", "auth", "tokens", "prometheus"},
				{"server", "metrics", "auth", "tokens", "grafana"},
				{"server", "metrics", "auth", "tokens", "loki"},
				{"server", "logs", "remote", "loki", "auth", "bearer_token"},
				{"server", "logs", "remote", "loki", "auth", "username"},
				{"server", "logs", "remote", "loki", "auth", "password"},
			} {
				removeAtPath(values, path)
			}
			removeProviderSecrets(values)
			removeContactWebhooks(values)
		}
		updated, err := yaml.Marshal(values)
		if err != nil {
			return fmt.Errorf("encode server.yml during cluster removal: %w", err)
		}
		if err := atomicConfigWrite(serverConfigPath, updated); err != nil {
			return fmt.Errorf("write server.yml during cluster removal: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read server.yml during cluster removal: %w", err)
	}
	return nil
}

func removeProviderSecrets(values map[string]any) {
	server, _ := values["server"].(map[string]any)
	auth, _ := server["auth"].(map[string]any)
	for name, fields := range map[string][]string{"ldap": {"bind_password"}, "oidc": {"client_secret"}, "saml": {"sp_private_key_pem", "sp_private_key_pem_next"}} {
		providerConfig, _ := auth[name].(map[string]any)
		providers, _ := providerConfig["providers"].([]any)
		for _, item := range providers {
			provider, _ := item.(map[string]any)
			for _, field := range fields {
				delete(provider, field)
			}
		}
	}
}

func removeContactWebhooks(values map[string]any) {
	server, _ := values["server"].(map[string]any)
	contact, _ := server["contact"].(map[string]any)
	for _, roleConfig := range contact {
		role, _ := roleConfig.(map[string]any)
		delete(role, "webhooks")
	}
}

func IsClusterRemoved(configPath string) bool {
	if strings.TrimSpace(configPath) == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(filepath.Dir(configPath), ".cluster-removed"))
	return err == nil && info.Mode().IsRegular()
}
