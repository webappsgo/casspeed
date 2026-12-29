//go:build e2e

package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildE2EClient(t *testing.T) string {
	t.Helper()
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate CLI end-to-end test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(sourceFile), "..", ".."))
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatalf("create isolated CLI binary directory: %v", err)
	}
	binary := filepath.Join(binDir, "casspeed-cli")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", binary, "./src/client")
	command.Dir = projectRoot
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-buildvcs=false")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build CLI for end-to-end coverage: %v\n%s", err, strings.TrimSpace(string(output)))
	}
	return binary
}

func runE2EClient(t *testing.T, binary string, env []string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = append(os.Environ(), env...)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("run CLI command %q: %v", strings.Join(args, " "), err)
	return -1, stdout.String(), stderr.String()
}

func TestCLIEndToEndCommandsAndCompletions(t *testing.T) {
	binary := buildE2EClient(t)
	profileRoot := t.TempDir()
	env := []string{
		"HOME=" + profileRoot,
		"XDG_CONFIG_HOME=" + filepath.Join(profileRoot, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(profileRoot, "cache"),
		"XDG_DATA_HOME=" + filepath.Join(profileRoot, "data"),
		"TERM=dumb",
	}

	for _, shell := range []string{"bash", "zsh", "fish", "powershell", "pwsh"} {
		t.Run("completion_"+shell, func(t *testing.T) {
			code, output, stderr := runE2EClient(t, binary, env, "--shell", "completions", shell)
			if code != 0 || strings.TrimSpace(output) == "" || stderr != "" {
				t.Fatalf("completion output for %s: code=%d stdout_empty=%t stderr_empty=%t", shell, code, strings.TrimSpace(output) == "", stderr == "")
			}
		})
		t.Run("init_"+shell, func(t *testing.T) {
			code, output, stderr := runE2EClient(t, binary, env, "--shell", "init", shell)
			if code != 0 || strings.TrimSpace(output) == "" || stderr != "" {
				t.Fatalf("init output for %s: code=%d stdout_empty=%t stderr_empty=%t", shell, code, strings.TrimSpace(output) == "", stderr == "")
			}
		})
	}
	for _, shell := range []string{"sh", "dash", "ksh"} {
		t.Run("init_"+shell, func(t *testing.T) {
			code, output, stderr := runE2EClient(t, binary, env, "--shell", "init", shell)
			if code != 0 || !strings.Contains(output, "no programmable completions") || stderr != "" {
				t.Fatalf("safe init output for %s: code=%d stdout=%q stderr_empty=%t", shell, code, output, stderr == "")
			}
		})
	}

	code, output, stderr := runE2EClient(t, binary, env, "--server", baseURL, "--format", "json", "health")
	if code != 0 || !strings.Contains(output, `"ok"`) || stderr != "" {
		t.Fatalf("health command: code=%d stdout_empty=%t stderr_empty=%t", code, strings.TrimSpace(output) == "", stderr == "")
	}

	code, output, stderr = runE2EClient(t, binary, env, "--server", baseURL, "api", "GET", "/api/v1/server/about")
	if code != 0 || !strings.Contains(output, `"ok"`) || stderr != "" {
		t.Fatalf("API command: code=%d stdout_empty=%t stderr_empty=%t", code, strings.TrimSpace(output) == "", stderr == "")
	}

	code, output, stderr = runE2EClient(t, binary, env, "--server", baseURL, "--update", "check")
	if code != 0 || !strings.Contains(output, "CLI update") || stderr != "" {
		t.Fatalf("update check: code=%d stdout_empty=%t stderr_empty=%t", code, strings.TrimSpace(output) == "", stderr == "")
	}

	invalidToken := "usr_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	code, _, stderr = runE2EClient(t, binary, env, "--server", baseURL, "--token", invalidToken, "history")
	if code != 77 || !strings.Contains(stderr, "token was rejected") || strings.Contains(stderr, invalidToken) {
		safeStderr := strings.ReplaceAll(stderr, invalidToken, "[redacted]")
		t.Fatalf("invalid token handling: code=%d expected_rejection=%t token_redacted=%t stderr=%q", code, strings.Contains(stderr, "token was rejected"), !strings.Contains(stderr, invalidToken), safeStderr)
	}
}

func TestCLIConfiguredServerFallsBackToClusterCandidate(t *testing.T) {
	binary := buildE2EClient(t)
	profileRoot := t.TempDir()
	configDir := filepath.Join(profileRoot, "config", "casapps", "casspeed")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("create CLI profile directory: %v", err)
	}
	configPath := filepath.Join(configDir, "cli.yml")
	config := "server:\n  primary: http://127.0.0.1:1\n  cluster:\n    - " + baseURL + "\n"
	if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
		t.Fatalf("write CLI fallback profile: %v", err)
	}
	env := []string{
		"HOME=" + profileRoot,
		"XDG_CONFIG_HOME=" + filepath.Join(profileRoot, "config"),
		"XDG_CACHE_HOME=" + filepath.Join(profileRoot, "cache"),
		"XDG_DATA_HOME=" + filepath.Join(profileRoot, "data"),
		"TERM=dumb",
	}
	code, output, stderr := runE2EClient(t, binary, env, "--format", "json", "health")
	if code != 0 || !strings.Contains(output, `"ok"`) || stderr != "" {
		t.Fatalf("configured cluster fallback: code=%d stdout_empty=%t stderr_empty=%t", code, strings.TrimSpace(output) == "", stderr == "")
	}
}
