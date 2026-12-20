//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package logging

import (
	"fmt"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// PrepareAuditPermissions applies the optional system-mode audit reader group
// before the server drops privileges. It returns the group only when prepared.
func PrepareAuditPermissions(logDir, filename, groupName string, systemMode bool) (string, error) {
	groupName = strings.TrimSpace(groupName)
	if groupName == "" {
		return "", nil
	}
	if !systemMode {
		log.Printf("WARN: ignoring server.logs.audit.group in user mode")
		return "", nil
	}
	group, err := user.LookupGroup(groupName)
	if err != nil {
		log.Printf("WARN: audit log group %q is unavailable; keeping private permissions", groupName)
		return "", nil
	}
	groupID, err := strconv.Atoi(group.Gid)
	if err != nil || groupID < 0 {
		log.Printf("WARN: audit log group %q is invalid; keeping private permissions", groupName)
		return "", nil
	}
	if filename == "" {
		filename = "audit.log"
	}
	if filepath.Base(filename) != filename || filename == "." || filename == ".." {
		return "", fmt.Errorf("audit log filename must be a file name")
	}
	if err := os.Chown(logDir, -1, groupID); err != nil {
		return "", fmt.Errorf("set audit log directory group: %w", err)
	}
	if err := os.Chmod(logDir, 02750); err != nil {
		return "", fmt.Errorf("set audit log directory permissions: %w", err)
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return "", fmt.Errorf("list audit log files: %w", err)
	}
	for _, entry := range entries {
		base := entry.Name()
		archive := archiveNamePattern.FindStringSubmatch(base)
		if base != filename && (len(archive) == 0 || archive[1] != filename) {
			continue
		}
		path := filepath.Join(logDir, base)
		info, err := os.Lstat(path)
		if err != nil {
			return "", fmt.Errorf("inspect audit log file %s: %w", filepath.Base(path), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := os.Chown(path, -1, groupID); err != nil {
			return "", fmt.Errorf("set audit log file group %s: %w", filepath.Base(path), err)
		}
		if err := os.Chmod(path, 0640); err != nil {
			return "", fmt.Errorf("set audit log file permissions %s: %w", filepath.Base(path), err)
		}
	}
	return groupName, nil
}
