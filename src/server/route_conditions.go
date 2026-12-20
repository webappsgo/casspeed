package server

import (
	"strings"

	"github.com/casapps/casspeed/src/config"
)

func configuredExternalProviderEnabled(cfg *config.Config, kind, name string) bool {
	if cfg == nil {
		return false
	}
	var familyEnabled bool
	switch strings.ToLower(kind) {
	case "oidc":
		familyEnabled = cfg.Server.Auth.OIDC.Enabled
		for _, provider := range cfg.Server.Auth.OIDC.Providers {
			if provider.Enabled && (name == "" || provider.Name == name) {
				return familyEnabled
			}
		}
	case "ldap":
		familyEnabled = cfg.Server.Auth.LDAP.Enabled
		for _, provider := range cfg.Server.Auth.LDAP.Providers {
			if provider.Enabled && (name == "" || provider.Name == name) {
				return familyEnabled
			}
		}
	case "saml":
		familyEnabled = cfg.Server.Auth.SAML.Enabled
		for _, provider := range cfg.Server.Auth.SAML.Providers {
			if provider.Enabled && (name == "" || provider.Name == name) {
				return familyEnabled
			}
		}
	}
	return false
}

func (s *Server) routeConditionEnabled(condition string) bool {
	if s == nil {
		return false
	}
	s.configMu.RLock()
	cfg := s.Config
	var enabled bool
	knownCondition := true
	switch condition {
	case "PART 33 Agent enabled":
		enabled = agentComponentEnabled
	case "at least one LDAP provider is enabled":
		enabled = configuredExternalProviderEnabled(cfg, "ldap", "")
	case "at least one SAML provider is enabled":
		enabled = configuredExternalProviderEnabled(cfg, "saml", "")
	case "any OIDC, LDAP or SAML provider is enabled":
		enabled = configuredExternalProviderEnabled(cfg, "oidc", "") ||
			configuredExternalProviderEnabled(cfg, "ldap", "") ||
			configuredExternalProviderEnabled(cfg, "saml", "")
	default:
		knownCondition = false
		for _, kind := range []string{"oidc", "ldap", "saml"} {
			prefix := strings.ToUpper(kind) + " provider "
			if strings.HasPrefix(condition, prefix) && strings.HasSuffix(condition, " enabled") {
				knownCondition = true
				name := strings.TrimSuffix(strings.TrimPrefix(condition, prefix), " enabled")
				if name == "{provider}" {
					name = ""
				}
				enabled = configuredExternalProviderEnabled(cfg, kind, name)
				break
			}
		}
	}
	s.configMu.RUnlock()
	if !knownCondition {
		return true
	}
	return enabled
}
