package update

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	stableMinimumVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	develMinimumVersion  = regexp.MustCompile(`^[0-9a-f]{7}$`)
)

// ValidateMinimumVersion checks a client minimum against the selected release channel format.
func ValidateMinimumVersion(channel, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	switch channel {
	case "stable":
		if !stableMinimumVersion.MatchString(value) {
			return fmt.Errorf("minimum version must use stable SemVer")
		}
	case "beta":
		if len(value) != len("20060102150405-beta") || !strings.HasSuffix(value, "-beta") {
			return fmt.Errorf("minimum version must use the beta timestamp format")
		}
		if _, err := time.Parse("20060102150405", strings.TrimSuffix(value, "-beta")); err != nil {
			return fmt.Errorf("minimum version must use the beta timestamp format")
		}
	case "devel":
		if !develMinimumVersion.MatchString(value) {
			return fmt.Errorf("minimum version must use a seven-character devel commit ID")
		}
	default:
		return fmt.Errorf("unsupported release channel")
	}
	return nil
}

// ValidateAgentMinimumVersion checks a server's minimum agent version for its update channel.
func ValidateAgentMinimumVersion(channel, value string) error {
	value = strings.TrimSpace(value)
	if channel == "devel" {
		if value != "" {
			return fmt.Errorf("devel agents do not have an ordered minimum version")
		}
		return nil
	}
	return ValidateMinimumVersion(channel, value)
}
