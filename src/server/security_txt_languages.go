package server

import (
	"net/http"
	"strings"

	"golang.org/x/text/language"
)

func (s *Server) securityTxtPreferredLanguages(r *http.Request) string {
	if s == nil || s.Config == nil || r == nil || isOverlayRequest(r) || requestIsTorOrI2P(r) {
		return ""
	}

	s.configMu.RLock()
	available := append([]string(nil), s.Config.Server.I18n.AvailableLanguages...)
	configuredDefault := s.Config.Server.I18n.DefaultLanguage
	s.configMu.RUnlock()
	if len(available) < 2 {
		return ""
	}

	seen := make(map[string]struct{}, len(available))
	tags := make([]string, 0, len(available))
	for _, value := range available {
		parsed, err := language.Parse(strings.TrimSpace(value))
		if err != nil {
			continue
		}
		tag := parsed.String()
		if _, exists := seen[tag]; exists {
			continue
		}
		seen[tag] = struct{}{}
		tags = append(tags, tag)
	}
	if len(tags) < 2 {
		return ""
	}

	defaultLanguage, err := language.Parse(strings.TrimSpace(configuredDefault))
	if err == nil {
		defaultTag := defaultLanguage.String()
		if _, exists := seen[defaultTag]; exists && tags[0] != defaultTag {
			ordered := make([]string, 0, len(tags))
			ordered = append(ordered, defaultTag)
			for _, tag := range tags {
				if tag != defaultTag {
					ordered = append(ordered, tag)
				}
			}
			tags = ordered
		}
	}
	return strings.Join(tags, ",")
}
