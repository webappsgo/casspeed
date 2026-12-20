package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// StartupSettings contains the small set of settings that must be available
// before a privileged process drops to its service identity.
type StartupSettings struct {
	Port          any
	Address       string
	Daemonize     bool
	PIDFile       bool
	PIDFileSet    bool
	Peek          bool
	AuditFilename string
	AuditGroup    string
}

// PeekStartupSettings reads only listener and PID settings from server.yml
// and server.d drop-ins, plus the audit permission settings from logs.yml.
func PeekStartupSettings(configDir string) StartupSettings {
	defaults := Default()
	defaultPort := defaults.Server.Port
	if strings.TrimSpace(fmt.Sprint(defaultPort)) == "" || fmt.Sprint(defaultPort) == "<nil>" {
		if _, err := os.Stat("/.dockerenv"); err == nil || os.Getenv("KUBERNETES_SERVICE_HOST") != "" || os.Getenv("container") != "" {
			defaultPort = 80
		} else {
			defaultPort = 64580
		}
	}
	settings := StartupSettings{Port: defaultPort, AuditFilename: defaults.Server.Logs.Audit.Filename, PIDFile: defaults.Server.PIDFile}
	for _, path := range startupConfigFiles(configDir) {
		values, err := readStartupMap(path)
		if err != nil {
			continue
		}
		server, _ := values["server"].(map[string]any)
		if server == nil {
			continue
		}
		if value, ok := server["port"]; ok && strings.TrimSpace(fmt.Sprint(value)) != "" {
			settings.Port = value
		}
		if value, ok := server["address"].(string); ok {
			settings.Address = value
		}
		if value, ok := server["daemonize"].(bool); ok {
			settings.Daemonize = value
		}
		if value, ok := server["pidfile"].(bool); ok {
			settings.PIDFile = value
		}
	}
	logPath := filepath.Join(configDir, "server.d", "logs.yml")
	if values, err := readStartupMap(logPath); err == nil {
		if audit, ok := mapAtPath(values, []string{"server", "logs", "audit"}); ok {
			if settingsMap, ok := audit.(map[string]any); ok {
				if filename, ok := settingsMap["filename"].(string); ok && validStartupAuditFilename(filename) {
					settings.AuditFilename = filename
				}
				if group, ok := settingsMap["group"].(string); ok {
					settings.AuditGroup = strings.TrimSpace(group)
				}
			}
		}
	}
	return settings
}

func startupConfigFiles(configDir string) []string {
	baseFile := filepath.Join(configDir, "server.yml")
	if _, err := os.Lstat(baseFile); os.IsNotExist(err) {
		legacyFile := filepath.Join(configDir, "server.yaml")
		if _, legacyErr := os.Lstat(legacyFile); legacyErr == nil {
			baseFile = legacyFile
		}
	}
	files := []string{baseFile}
	dropInDir := filepath.Join(configDir, "server.d")
	entries, err := os.ReadDir(dropInDir)
	if err != nil {
		return files
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (filepath.Ext(name) != ".yml" && filepath.Ext(name) != ".yaml") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		info, statErr := os.Lstat(filepath.Join(dropInDir, name))
		if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		files = append(files, filepath.Join(dropInDir, name))
	}
	return files
}

func readStartupMap(path string) (map[string]any, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("startup config is not a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	if err := yaml.Unmarshal(data, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func validStartupAuditFilename(value string) bool {
	if len(value) < 1 || len(value) > 64 || !isASCIIAlphaNumeric(value[0]) {
		return false
	}
	for _, char := range value {
		if !isASCIIAlphaNumeric(byte(char)) && char != '.' && char != '_' && char != '-' {
			return false
		}
	}
	return true
}

func isASCIIAlphaNumeric(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}
