package paths

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	serviceManager "github.com/casapps/casspeed/src/svcmgr"
)

var (
	readOnlyWarnings sync.Map
	resolvedPathLogs sync.Map
)

// Paths represents all application paths
type Paths struct {
	Config    string // Configuration directory
	Data      string // Data directory
	Cache     string // Cache directory
	Log       string // Log directory
	Backup    string // Backup directory
	DB        string // Database directory
	PID       string // PID file path
	SSL       string // SSL certificates directory
	Security  string // Security databases directory (GeoIP, etc.)
	Container bool   // Whether this process is running inside a container
}

// Detect automatically determines appropriate paths for current OS and privilege level
func Detect(configOverride, dataOverride, cacheOverride, logOverride, backupOverride string) (*Paths, error) {
	isRoot := isRunningAsRoot()
	initSystem := serviceManager.DetectInitSystem(runtime.GOOS, os.Stat, exec.LookPath, func() bool {
		out, err := exec.Command("pgrep", "-x", "s6-svscan").Output()
		return err == nil && len(out) != 0
	})
	isContainer := initSystem != "systemd" && initSystem != "openrc" && isRunningInContainer()

	var paths *Paths
	var err error

	// Container paths take highest priority
	if isContainer {
		paths = containerPaths()
	} else {
		switch runtime.GOOS {
		case "linux":
			if isRoot {
				paths = linuxPrivilegedPaths()
			} else {
				paths = linuxUserPaths()
			}
		case "darwin":
			if isRoot {
				paths = darwinPrivilegedPaths()
			} else {
				paths = darwinUserPaths()
			}
		case "freebsd", "openbsd", "netbsd":
			if isRoot {
				paths = bsdPrivilegedPaths()
			} else {
				paths = bsdUserPaths()
			}
		case "windows":
			if isRoot {
				paths = windowsPrivilegedPaths()
			} else {
				paths = windowsUserPaths()
			}
		default:
			return nil, fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
		}
	}
	paths.Container = isRunningInContainer()

	// Apply overrides
	if configOverride != "" {
		paths.Config = configOverride
		paths.SSL = filepath.Join(configOverride, "ssl")
	}
	if dataOverride != "" {
		paths.Data = dataOverride
		paths.DB = filepath.Join(dataOverride, "db")
		paths.Security = filepath.Join(dataOverride, "security")
	}
	if cacheOverride != "" {
		paths.Cache = cacheOverride
	}
	if logOverride != "" {
		paths.Log = logOverride
	}
	if backupOverride != "" {
		paths.Backup = backupOverride
	}

	return paths, err
}

// Ensure creates all directories if they don't exist
func (p *Paths) Ensure() error {
	generalMode := os.FileMode(0755)
	if !isRunningAsRoot() {
		generalMode = 0700
	}
	dirs := []string{
		p.Config,
		p.Data,
		p.Cache,
		p.Log,
	}
	if p.DB != "" && filepath.Dir(p.DB) != "." {
		dirs = append(dirs, filepath.Dir(p.DB))
	}
	dirs = append(dirs,
		p.DB,
		p.Backup,
		filepath.Join(p.SSL, "letsencrypt"),
		filepath.Join(p.SSL, "local"),
		filepath.Join(p.Security, "geoip"),
		filepath.Join(p.Security, "blocklists"),
		filepath.Join(p.Security, "cve"),
		filepath.Join(p.Security, "trivy"),
		filepath.Join(p.Config, "server.d"),
		filepath.Join(p.Data, "assets"),
		filepath.Join(p.Config, "tor"),
		filepath.Join(p.Config, "i2p"),
		filepath.Join(p.Data, "tor", "site"),
	)

	for _, dir := range dirs {
		mode := generalMode
		if isPrivatePath(p, dir) {
			mode = 0700
		}
		if err := os.MkdirAll(dir, mode); err != nil {
			return fmt.Errorf("failed to create directory %s: %w", dir, err)
		}
		logResolvedAppPath(dir)
		if err := chmodOrWarnReadOnly(dir, mode); err != nil {
			return fmt.Errorf("failed to set directory permissions %s: %w", dir, err)
		}
	}
	if err := enforcePrivatePaths(p); err != nil {
		return err
	}

	// Ensure PID file directory exists
	pidDir := filepath.Dir(p.PID)
	if err := os.MkdirAll(pidDir, generalMode); err != nil {
		return fmt.Errorf("failed to create PID directory %s: %w", pidDir, err)
	}
	if err := chmodOrWarnReadOnly(pidDir, generalMode); err != nil {
		return fmt.Errorf("failed to set PID directory permissions %s: %w", pidDir, err)
	}

	return nil
}

func isPrivatePath(paths *Paths, candidate string) bool {
	for _, root := range []string{paths.SSL, paths.Security, paths.DB, filepath.Join(paths.Config, "server.d"), filepath.Join(paths.Data, "assets"), filepath.Join(paths.Config, "tor"), filepath.Join(paths.Config, "i2p"), filepath.Join(paths.Data, "tor")} {
		if candidate == root || strings.HasPrefix(candidate, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func enforcePrivatePaths(paths *Paths) error {
	for _, root := range []string{paths.SSL, paths.Security, paths.DB, filepath.Join(paths.Config, "server.d"), filepath.Join(paths.Data, "assets"), filepath.Join(paths.Config, "tor"), filepath.Join(paths.Config, "i2p"), filepath.Join(paths.Data, "tor")} {
		if err := os.MkdirAll(root, 0700); err != nil {
			return fmt.Errorf("failed to create private path %s: %w", root, err)
		}
		err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			mode := os.FileMode(0600)
			if entry.IsDir() {
				mode = 0700
			}
			if err := chmodOrWarnReadOnly(path, mode); err != nil {
				return fmt.Errorf("failed to secure private path %s: %w", path, err)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("failed to enforce private path %s: %w", root, err)
		}
	}
	for _, file := range []string{filepath.Join(paths.Config, "server.yml"), filepath.Join(paths.Config, "secrets.yml")} {
		if _, err := os.Lstat(file); err == nil {
			logResolvedAppPath(file)
			if err := chmodOrWarnReadOnly(file, 0600); err != nil {
				return fmt.Errorf("failed to secure private configuration file %s: %w", file, err)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("inspect private configuration file %s: %w", file, err)
		}
	}
	return nil
}

func logResolvedAppPath(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		return
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		log.Printf("WARN: cannot resolve app path %s: %v", path, err)
		return
	}
	if _, loaded := resolvedPathLogs.LoadOrStore(path, struct{}{}); !loaded {
		log.Printf("INFO: resolved app path %s -> %s", path, target)
	}
}

func chmodOrWarnReadOnly(path string, mode os.FileMode) error {
	if err := os.Chmod(path, mode); err == nil {
		return nil
	} else {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return fmt.Errorf("change permissions: %w; inspect path: %v", err, statErr)
		}
		if info.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("change permissions: %w; existing mode %04o is group or world writable", err, info.Mode().Perm())
		}
		if _, loaded := readOnlyWarnings.LoadOrStore(path, struct{}{}); !loaded {
			log.Printf("WARN: using read-only app path %s without changing permissions", path)
		}
		return nil
	}
}

// isRunningAsRoot checks if process is running with elevated privileges
func isRunningAsRoot() bool {
	return IsRunningAsRoot()
}

// IsRunningAsRoot reports whether this process has root privileges.
func IsRunningAsRoot() bool {
	if runtime.GOOS == "windows" {
		// Windows admin check: defaults to false (user paths)
		// Could implement using Windows API but not critical
		return false
	}
	return os.Geteuid() == 0
}

// isRunningInContainer checks if running in a container
func isRunningInContainer() bool {
	// Check for /.dockerenv file
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	// Check for container environment variables
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	if os.Getenv("container") != "" {
		return true
	}
	return false
}

// Linux privileged paths
func linuxPrivilegedPaths() *Paths {
	return &Paths{
		Config:   "/etc/casapps/casspeed",
		Data:     "/var/lib/casapps/casspeed",
		Cache:    "/var/cache/casapps/casspeed",
		Log:      "/var/log/casapps/casspeed",
		Backup:   "/var/backups/casapps/casspeed",
		DB:       "/var/lib/casapps/casspeed/db",
		PID:      "/var/run/casapps/casspeed/casspeed.pid",
		SSL:      "/etc/casapps/casspeed/ssl",
		Security: "/var/lib/casapps/casspeed/security",
	}
}

// Linux user paths
func linuxUserPaths() *Paths {
	home, _ := os.UserHomeDir()
	return &Paths{
		Config:   filepath.Join(home, ".config/casapps/casspeed"),
		Data:     filepath.Join(home, ".local/share/casapps/casspeed"),
		Cache:    filepath.Join(home, ".cache/casapps/casspeed"),
		Log:      filepath.Join(home, ".local/log/casapps/casspeed"),
		Backup:   filepath.Join(home, ".local/share/Backups/casapps/casspeed"),
		DB:       filepath.Join(home, ".local/share/casapps/casspeed/db"),
		PID:      filepath.Join(home, ".local/share/casapps/casspeed/casspeed.pid"),
		SSL:      filepath.Join(home, ".config/casapps/casspeed/ssl"),
		Security: filepath.Join(home, ".local/share/casapps/casspeed/security"),
	}
}

// macOS privileged paths
func darwinPrivilegedPaths() *Paths {
	return &Paths{
		Config:   "/Library/Application Support/casapps/casspeed",
		Data:     "/Library/Application Support/casapps/casspeed/data",
		Cache:    "/Library/Caches/casapps/casspeed",
		Log:      "/Library/Logs/casapps/casspeed",
		Backup:   "/Library/Backups/casapps/casspeed",
		DB:       "/Library/Application Support/casapps/casspeed/data/db",
		PID:      "/var/run/casapps/casspeed/casspeed.pid",
		SSL:      "/Library/Application Support/casapps/casspeed/ssl",
		Security: "/Library/Application Support/casapps/casspeed/data/security",
	}
}

// macOS user paths
func darwinUserPaths() *Paths {
	home, _ := os.UserHomeDir()
	return &Paths{
		Config:   filepath.Join(home, "Library/Application Support/casapps/casspeed"),
		Data:     filepath.Join(home, "Library/Application Support/casapps/casspeed"),
		Cache:    filepath.Join(home, "Library/Caches/casapps/casspeed"),
		Log:      filepath.Join(home, "Library/Logs/casapps/casspeed"),
		Backup:   filepath.Join(home, "Library/Backups/casapps/casspeed"),
		DB:       filepath.Join(home, "Library/Application Support/casapps/casspeed/db"),
		PID:      filepath.Join(home, "Library/Application Support/casapps/casspeed/casspeed.pid"),
		SSL:      filepath.Join(home, "Library/Application Support/casapps/casspeed/ssl"),
		Security: filepath.Join(home, "Library/Application Support/casapps/casspeed/security"),
	}
}

// BSD privileged paths
func bsdPrivilegedPaths() *Paths {
	return &Paths{
		Config:   "/usr/local/etc/casapps/casspeed",
		Data:     "/var/db/casapps/casspeed",
		Cache:    "/var/cache/casapps/casspeed",
		Log:      "/var/log/casapps/casspeed",
		Backup:   "/var/backups/casapps/casspeed",
		DB:       "/var/db/casapps/casspeed/db",
		PID:      "/var/run/casapps/casspeed/casspeed.pid",
		SSL:      "/usr/local/etc/casapps/casspeed/ssl",
		Security: "/var/db/casapps/casspeed/security",
	}
}

// BSD user paths
func bsdUserPaths() *Paths {
	home, _ := os.UserHomeDir()
	return &Paths{
		Config:   filepath.Join(home, ".config/casapps/casspeed"),
		Data:     filepath.Join(home, ".local/share/casapps/casspeed"),
		Cache:    filepath.Join(home, ".cache/casapps/casspeed"),
		Log:      filepath.Join(home, ".local/log/casapps/casspeed"),
		Backup:   filepath.Join(home, ".local/share/Backups/casapps/casspeed"),
		DB:       filepath.Join(home, ".local/share/casapps/casspeed/db"),
		PID:      filepath.Join(home, ".local/share/casapps/casspeed/casspeed.pid"),
		SSL:      filepath.Join(home, ".config/casapps/casspeed/ssl"),
		Security: filepath.Join(home, ".local/share/casapps/casspeed/security"),
	}
}

// Windows privileged paths
func windowsPrivilegedPaths() *Paths {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = "C:\\ProgramData"
	}
	return &Paths{
		Config:   filepath.Join(programData, "casapps\\casspeed"),
		Data:     filepath.Join(programData, "casapps\\casspeed\\data"),
		Cache:    filepath.Join(programData, "casapps\\casspeed\\cache"),
		Log:      filepath.Join(programData, "casapps\\casspeed\\logs"),
		Backup:   filepath.Join(programData, "Backups\\casapps\\casspeed"),
		DB:       filepath.Join(programData, "casapps\\casspeed\\data\\db"),
		PID:      filepath.Join(programData, "casapps\\casspeed\\casspeed.pid"),
		SSL:      filepath.Join(programData, "casapps\\casspeed\\ssl"),
		Security: filepath.Join(programData, "casapps\\casspeed\\data\\security"),
	}
}

// Windows user paths
func windowsUserPaths() *Paths {
	appData := os.Getenv("AppData")
	localAppData := os.Getenv("LocalAppData")
	if appData == "" {
		u, _ := user.Current()
		appData = filepath.Join(u.HomeDir, "AppData\\Roaming")
	}
	if localAppData == "" {
		u, _ := user.Current()
		localAppData = filepath.Join(u.HomeDir, "AppData\\Local")
	}
	return &Paths{
		Config:   filepath.Join(appData, "casapps\\casspeed"),
		Data:     filepath.Join(localAppData, "casapps\\casspeed"),
		Cache:    filepath.Join(localAppData, "casapps\\casspeed\\cache"),
		Log:      filepath.Join(localAppData, "casapps\\casspeed\\logs"),
		Backup:   filepath.Join(localAppData, "Backups\\casapps\\casspeed"),
		DB:       filepath.Join(localAppData, "casapps\\casspeed\\db"),
		PID:      filepath.Join(localAppData, "casapps\\casspeed\\casspeed.pid"),
		SSL:      filepath.Join(appData, "casapps\\casspeed\\ssl"),
		Security: filepath.Join(localAppData, "casapps\\casspeed\\security"),
	}
}

// Container paths
func containerPaths() *Paths {
	return &Paths{
		Config:   "/config/casspeed",
		Data:     "/data/casspeed",
		Cache:    "/data/casspeed/cache",
		Log:      "/data/log/casspeed",
		Backup:   "/data/backups/casspeed",
		DB:       "/data/db/sqlite",
		PID:      "/data/casspeed/casspeed.pid",
		SSL:      "/config/casspeed/ssl",
		Security: "/data/casspeed/security",
	}
}
