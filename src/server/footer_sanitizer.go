package server

import (
	"fmt"
	"strings"

	"github.com/microcosm-cc/bluemonday"
)

// SanitizeFooterHTML enforces the page-content HTML allowlist from AI.md.
func SanitizeFooterHTML(source string) string {
	if strings.TrimSpace(source) == "" {
		return ""
	}
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	policy.AddTargetBlankToFullyQualifiedLinks(true)
	return policy.Sanitize(source)
}

// ValidateFooterHTML returns sanitized content and rejects content made entirely of disallowed markup.
func ValidateFooterHTML(source string) (string, error) {
	sanitized := SanitizeFooterHTML(source)
	if strings.TrimSpace(source) != "" && strings.TrimSpace(sanitized) == "" {
		return "", fmt.Errorf("custom HTML contained only disallowed elements")
	}
	return sanitized, nil
}
