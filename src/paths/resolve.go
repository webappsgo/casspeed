package paths

import (
	"fmt"
	"os"
	"path/filepath"
)

// ResolvePath follows a path's links and canonicalizes its parent for a file
// that may not exist yet.
func ResolvePath(path string) (string, error) {
	current, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("make path absolute: %w", err)
	}
	seen := make(map[string]struct{})
	for range 256 {
		if _, exists := seen[current]; exists {
			return "", fmt.Errorf("resolve path %s: symbolic link loop", path)
		}
		seen[current] = struct{}{}
		info, statErr := os.Lstat(current)
		if statErr != nil && !os.IsNotExist(statErr) {
			return "", fmt.Errorf("inspect path %s: %w", current, statErr)
		}
		if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			target, readErr := os.Readlink(current)
			if readErr != nil {
				return "", fmt.Errorf("read symbolic link %s: %w", current, readErr)
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(current), target)
			}
			current, err = filepath.Abs(target)
			if err != nil {
				return "", fmt.Errorf("resolve symbolic link target: %w", err)
			}
			continue
		}
		parent, parentErr := filepath.EvalSymlinks(filepath.Dir(current))
		if parentErr != nil {
			return "", fmt.Errorf("resolve parent directory for %s: %w", current, parentErr)
		}
		return filepath.Join(parent, filepath.Base(current)), nil
	}
	return "", fmt.Errorf("resolve path %s: too many symbolic links", path)
}
