//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"
)

const e2eSecretsPath = "/e2e-run/config/secrets.yml"

func TestUnreadableSecretsFileRetainsAndHotReloadsCredentials(t *testing.T) {
	original, err := os.ReadFile(e2eSecretsPath)
	if err != nil {
		t.Fatalf("read isolated E2E secrets file: %v", err)
	}
	if !bytes.Contains(original, []byte(operatorToken)) {
		t.Fatal("isolated E2E secrets file does not contain the configured operator credential")
	}
	defer func() {
		if err := os.WriteFile(e2eSecretsPath, original, 0600); err != nil {
			t.Errorf("restore isolated E2E secrets file: %v", err)
			return
		}
		if err := os.Chmod(e2eSecretsPath, 0600); err != nil {
			t.Errorf("restore isolated E2E secrets permissions: %v", err)
			return
		}
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if e2eOperatorAuthStatus(t, operatorToken) == http.StatusOK {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Errorf("restored operator credential was not hot-loaded")
	}()

	if status := e2eOperatorAuthStatus(t, operatorToken); status != http.StatusOK {
		t.Fatalf("initial operator credential returned HTTP %d", status)
	}
	malformed := []byte("server:\n  token: [broken\n")
	if err := os.WriteFile(e2eSecretsPath, malformed, 0600); err != nil {
		t.Fatalf("write malformed secrets file: %v", err)
	}
	waitForE2EHealth(t, func(status string, reasons []string) bool {
		return status == "degraded" && slices.Contains(reasons, "secrets_unreadable")
	})
	if status := e2eOperatorAuthStatus(t, operatorToken); status != http.StatusOK {
		t.Fatalf("last-good operator credential returned HTTP %d while secrets.yml was malformed", status)
	}
	actualMalformed, err := os.ReadFile(e2eSecretsPath)
	if err != nil {
		t.Fatalf("read malformed secrets file after reload: %v", err)
	}
	if !bytes.Equal(actualMalformed, malformed) {
		t.Fatal("configuration reload changed the malformed secrets file")
	}

	const replacementToken = "adm_0123456789ABCDEFGHIJKLMNOPQRSTUV"
	repaired := bytes.Replace(original, []byte(operatorToken), []byte(replacementToken), 1)
	if bytes.Equal(repaired, original) {
		t.Fatal("could not prepare replacement operator credential")
	}
	if err := os.WriteFile(e2eSecretsPath, repaired, 0600); err != nil {
		t.Fatalf("repair secrets file: %v", err)
	}
	waitForE2EHealth(t, func(status string, reasons []string) bool {
		return status != "" && !slices.Contains(reasons, "secrets_unreadable")
	})
	if status := e2eOperatorAuthStatus(t, replacementToken); status != http.StatusOK {
		t.Fatalf("reloaded operator credential returned HTTP %d", status)
	}
	if status := e2eOperatorAuthStatus(t, operatorToken); status != http.StatusUnauthorized {
		t.Fatalf("replaced operator credential returned HTTP %d; want 401", status)
	}
	if err := os.Chmod(e2eSecretsPath, 0600); err != nil {
		t.Fatalf("secure repaired secrets file: %v", err)
	}
}

func e2eOperatorAuthStatus(t *testing.T, token string) int {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/v1/server/administration/security/auth/saml/providers", nil)
	if err != nil {
		t.Fatalf("create operator-authentication probe: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("probe operator authentication: %v", err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	return response.StatusCode
}

func waitForE2EHealth(t *testing.T, condition func(string, []string) bool) {
	t.Helper()
	client := &http.Client{Timeout: 5 * time.Second}
	deadline := time.Now().Add(20 * time.Second)
	lastStatusCode := 0
	lastHealthStatus := ""
	var lastReasons []string
	var lastDecodeErr error
	for time.Now().Before(deadline) {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/v1/server/healthz", nil)
		if err == nil {
			request.Header.Set("Accept", "application/json")
			response, requestErr := client.Do(request)
			if requestErr == nil {
				var health struct {
					Status          string   `json:"status"`
					DegradedReasons []string `json:"degraded_reasons"`
				}
				decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&health)
				_ = response.Body.Close()
				lastStatusCode = response.StatusCode
				lastHealthStatus = health.Status
				lastReasons = append(lastReasons[:0], health.DegradedReasons...)
				lastDecodeErr = decodeErr
				if response.StatusCode == http.StatusOK && decodeErr == nil && condition(health.Status, health.DegradedReasons) {
					return
				}
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("server health did not reach the expected secrets watcher state; last response: HTTP %d, status=%q, reasons=%v, decode error=%v", lastStatusCode, lastHealthStatus, lastReasons, lastDecodeErr)
}
