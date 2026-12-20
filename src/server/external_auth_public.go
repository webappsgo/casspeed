package server

import (
	"net/http"
)

type publicExternalAuthProvider struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

func (s *Server) handlePublicExternalAuthProviders(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": serverAuthText(r, "errors.http_400_message")})
			return
		}
		s.configMu.RLock()
		if s.Config == nil {
			s.configMu.RUnlock()
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": serverAuthText(r, "errors.http_503_message")})
			return
		}
		var enabled bool
		providers := make([]publicExternalAuthProvider, 0)
		switch kind {
		case "ldap":
			enabled = s.Config.Server.Auth.LDAP.Enabled
			for _, provider := range s.Config.Server.Auth.LDAP.Providers {
				if provider.Enabled {
					providers = append(providers, publicExternalAuthProvider{Name: provider.Name, DisplayName: externalProviderDisplayName(provider.Name, provider.DisplayName)})
				}
			}
		case "saml":
			enabled = s.Config.Server.Auth.SAML.Enabled
			for _, provider := range s.Config.Server.Auth.SAML.Providers {
				if provider.Enabled {
					providers = append(providers, publicExternalAuthProvider{Name: provider.Name, DisplayName: externalProviderDisplayName(provider.Name, provider.DisplayName)})
				}
			}
		default:
			s.configMu.RUnlock()
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": serverAuthText(r, "errors.http_404_message")})
			return
		}
		s.configMu.RUnlock()
		if !enabled {
			providers = providers[:0]
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": providers})
	}
}

func externalProviderDisplayName(name, displayName string) string {
	if displayName != "" {
		return displayName
	}
	return name
}
