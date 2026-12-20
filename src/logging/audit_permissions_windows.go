//go:build windows

package logging

import (
	"log"
	"strings"
)

// PrepareAuditPermissions reports unsupported group permissions on Windows.
func PrepareAuditPermissions(_, _, groupName string, _ bool) (string, error) {
	if strings.TrimSpace(groupName) != "" {
		log.Printf("WARN: server.logs.audit.group is unsupported on Windows; keeping private permissions")
	}
	return "", nil
}
