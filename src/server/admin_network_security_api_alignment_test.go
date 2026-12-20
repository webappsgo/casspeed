package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func TestAdminBlockedIPAPICoversCreateReadDeleteAndExpiredPurge(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()

	post := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/blocked-ips", strings.NewReader(`{"cidr":"192.0.2.7/24","type":"permanent","reason":"abuse"}`))
	created := httptest.NewRecorder()
	server.handleAdminBlockedIPsAPI(created, post)
	if created.Code != http.StatusCreated {
		t.Fatalf("create block status = %d: %s", created.Code, created.Body.String())
	}
	var createdBody struct {
		Block adminIPBlock `json:"block"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	if createdBody.Block.CIDR != "192.0.2.0/24" || createdBody.Block.IP != "" || createdBody.Block.Type != "permanent" || createdBody.Block.Reason != "abuse" || createdBody.Block.AutoBlocked {
		t.Fatalf("created block = %#v", createdBody.Block)
	}
	if createdBody.Block.BlockedBy != "operator" {
		t.Fatalf("manual block actor = %q, want operator", createdBody.Block.BlockedBy)
	}

	duplicate := httptest.NewRecorder()
	server.handleAdminBlockedIPsAPI(duplicate, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"cidr":"192.0.2.0/24","type":"permanent","reason":"duplicate"}`)))
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate block status = %d: %s", duplicate.Code, duplicate.Body.String())
	}

	get := httptest.NewRecorder()
	server.handleAdminBlockedIPAPI(get, adminNetworkRequestWithParam(http.MethodGet, "ip", "192.0.2.0_24"))
	if get.Code != http.StatusOK || !strings.Contains(get.Body.String(), `"cidr":"192.0.2.0/24"`) {
		t.Fatalf("block detail response = %d: %s", get.Code, get.Body.String())
	}

	state, err := server.loadAdminNetworkSecurityState()
	if err != nil {
		t.Fatal(err)
	}
	expiredAt := time.Now().UTC().Add(-time.Minute)
	state.Blocks = append(state.Blocks,
		adminIPBlock{IP: "198.51.100.2", Type: "temporary", Reason: "expired", BlockedAt: expiredAt.Add(-time.Hour), ExpiresAt: &expiredAt},
		adminIPBlock{IP: "198.51.100.3", Type: "temporary", Reason: "released", BlockedAt: expiredAt.Add(-time.Hour), ExpiresAt: &expiredAt, ReleasedAt: &expiredAt},
		adminIPBlock{IP: "198.51.100.4", Type: "permanent", Reason: "permanent", BlockedAt: expiredAt.Add(-time.Hour), ExpiresAt: &expiredAt},
	)
	if err := server.saveAdminNetworkSecurityState(state); err != nil {
		t.Fatal(err)
	}
	purged := httptest.NewRecorder()
	server.handleAdminExpiredBlocksAPI(purged, httptest.NewRequest(http.MethodDelete, "/api/v1/server/administration/security/blocked-ips/expired", nil))
	var purgeBody struct {
		Removed int `json:"removed"`
	}
	if err := json.Unmarshal(purged.Body.Bytes(), &purgeBody); err != nil {
		t.Fatal(err)
	}
	if purged.Code != http.StatusOK || purgeBody.Removed != 1 {
		t.Fatalf("expired purge = %d %#v: %s", purged.Code, purgeBody, purged.Body.String())
	}
	state, err = server.loadAdminNetworkSecurityState()
	if err != nil || len(state.Blocks) != 3 {
		t.Fatalf("expired purge removed retained history or permanent blocks: %#v err=%v", state.Blocks, err)
	}

	deleted := httptest.NewRecorder()
	server.handleAdminBlockedIPAPI(deleted, adminNetworkRequestWithParam(http.MethodDelete, "ip", "192.0.2.0_24"))
	if deleted.Code != http.StatusOK {
		t.Fatalf("unblock status = %d: %s", deleted.Code, deleted.Body.String())
	}
	history := httptest.NewRecorder()
	server.handleAdminBlockedIPAPI(history, adminNetworkRequestWithParam(http.MethodGet, "ip", "192.0.2.0_24"))
	if history.Code != http.StatusOK || !strings.Contains(history.Body.String(), `"released_at"`) {
		t.Fatalf("released block history status = %d: %s", history.Code, history.Body.String())
	}
}

func TestAdminBlockedIPAPIExtendBulkAndExport(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()
	for _, ip := range []string{"192.0.2.41", "192.0.2.42"} {
		body := `{"ip":"` + ip + `","type":"temporary","reason":"test","expires_at":"` + time.Now().UTC().Add(time.Hour).Format(time.RFC3339) + `"}`
		response := httptest.NewRecorder()
		server.handleAdminBlockedIPsAPI(response, httptest.NewRequest(http.MethodPost, "/blocks", strings.NewReader(body)))
		if response.Code != http.StatusCreated {
			t.Fatalf("create %s status = %d: %s", ip, response.Code, response.Body.String())
		}
	}
	patch := httptest.NewRecorder()
	patchRequest := adminNetworkRequestWithParam(http.MethodPatch, "ip", "192.0.2.41")
	patchRequest.Body = io.NopCloser(strings.NewReader(`{"extend":"2h"}`))
	server.handleAdminBlockedIPAPI(patch, patchRequest)
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), `"type":"extended"`) {
		t.Fatalf("extend response = %d: %s", patch.Code, patch.Body.String())
	}
	bulk := httptest.NewRecorder()
	server.handleAdminBlockedIPBulkAPI(bulk, httptest.NewRequest(http.MethodPost, "/blocks/bulk", strings.NewReader(`{"action":"unblock","ips":["192.0.2.41","192.0.2.42","192.0.2.43"]}`)))
	if bulk.Code != http.StatusOK || !strings.Contains(bulk.Body.String(), `"unblocked":2`) || !strings.Contains(bulk.Body.String(), `"192.0.2.43"`) {
		t.Fatalf("bulk unblock response = %d: %s", bulk.Code, bulk.Body.String())
	}
	export := httptest.NewRecorder()
	server.handleAdminBlockedIPExportAPI(export, httptest.NewRequest(http.MethodGet, "/blocks/export?format=json", nil))
	if export.Code != http.StatusOK || strings.Contains(export.Body.String(), "192.0.2.41") || strings.Contains(export.Body.String(), "192.0.2.42") {
		t.Fatalf("JSON export included released rows: %d %s", export.Code, export.Body.String())
	}
	if got := export.Header().Get("Content-Disposition"); got != `attachment; filename="blocked-ips.json"` {
		t.Fatalf("JSON export disposition = %q", got)
	}
}

func TestScheduledIPBlockCleanupExpiresTemporaryBlocksOnly(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()
	expiredAt := time.Now().UTC().Add(-time.Minute)
	future := time.Now().UTC().Add(time.Hour)
	if err := server.saveAdminNetworkSecurityState(adminNetworkSecurityState{Blocks: []adminIPBlock{
		{IP: "198.51.100.8", Type: "temporary", ExpiresAt: &expiredAt},
		{IP: "198.51.100.9", Type: "temporary", ExpiresAt: &future},
		{IP: "198.51.100.10", Type: "permanent", ExpiresAt: &expiredAt},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := server.cleanupExpiredIPBlocks(context.Background()); err != nil {
		t.Fatal(err)
	}
	state, err := server.loadAdminNetworkSecurityState()
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Blocks) != 2 || state.Blocks[0].IP != "198.51.100.9" || state.Blocks[1].IP != "198.51.100.10" {
		t.Fatalf("remaining IP blocks = %#v", state.Blocks)
	}
}

func TestAdminExtendedIPBlockHasFixed24HourExpiry(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()
	expiresAt := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	bodyInput := `{"ip":"192.0.2.88","type":"extended","reason":"repeat offense","expires_at":"` + expiresAt + `"}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/blocked-ips", strings.NewReader(bodyInput))
	response := httptest.NewRecorder()
	server.handleAdminBlockedIPsAPI(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create extended block returned %d: %s", response.Code, response.Body.String())
	}
	var body struct {
		Block adminIPBlock `json:"block"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Block.ExpiresAt == nil || body.Block.Type != "extended" {
		t.Fatalf("extended block = %#v", body.Block)
	}
	duration := body.Block.ExpiresAt.Sub(body.Block.BlockedAt)
	if duration < 24*time.Hour-time.Second || duration > 24*time.Hour+time.Second {
		t.Fatalf("extended block duration = %s, want 24h", duration)
	}
}

func TestAdminAllowlistAPICoversAddCheckRemoveAndValidation(t *testing.T) {
	server := minimalServer()
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")

	created := httptest.NewRecorder()
	server.handleAdminAllowlistAPI(created, httptest.NewRequest(http.MethodPost, "/api/v1/server/administration/security/allowlist", strings.NewReader(`{"cidr":"192.0.2.7/24","description":"office"}`)))
	if created.Code != http.StatusCreated {
		t.Fatalf("allowlist create status = %d: %s", created.Code, created.Body.String())
	}
	var createdBody struct {
		Entry adminAllowlistEntry `json:"entry"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil {
		t.Fatal(err)
	}
	if createdBody.Entry.CIDR != "192.0.2.0/24" || createdBody.Entry.Description != "office" || createdBody.Entry.AddedBy != "operator" || createdBody.Entry.ID != "MTkyLjAuMi4wLzI0" {
		t.Fatalf("created allowlist entry = %#v", createdBody.Entry)
	}
	listed := httptest.NewRecorder()
	server.handleAdminAllowlistAPI(listed, httptest.NewRequest(http.MethodGet, "/", nil))
	var listedBody struct {
		Entries []adminAllowlistEntry `json:"entries"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listedBody); err != nil {
		t.Fatal(err)
	}
	if listed.Code != http.StatusOK || len(listedBody.Entries) != 1 || listedBody.Entries[0].ID != "MTkyLjAuMi4wLzI0" {
		t.Fatalf("allowlist GET did not return canonical CIDR ID: %d %s", listed.Code, listed.Body.String())
	}

	duplicate := httptest.NewRecorder()
	server.handleAdminAllowlistAPI(duplicate, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"cidr":"192.0.2.0/24"}`)))
	if duplicate.Code != http.StatusConflict {
		t.Fatalf("duplicate allowlist status = %d: %s", duplicate.Code, duplicate.Body.String())
	}
	invalid := httptest.NewRecorder()
	server.handleAdminAllowlistAPI(invalid, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"cidr":"not-an-ip"}`)))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid allowlist status = %d: %s", invalid.Code, invalid.Body.String())
	}

	check := httptest.NewRecorder()
	server.handleAdminAllowlistCheckAPI(check, adminNetworkRequestWithParam(http.MethodGet, "ip", "192.0.2.18"))
	var checkBody struct {
		IP          string               `json:"ip"`
		Allowlisted bool                 `json:"allowlisted"`
		Entry       *adminAllowlistEntry `json:"entry"`
	}
	if err := json.Unmarshal(check.Body.Bytes(), &checkBody); err != nil {
		t.Fatal(err)
	}
	if check.Code != http.StatusOK || checkBody.IP != "192.0.2.18" || !checkBody.Allowlisted || checkBody.Entry == nil || checkBody.Entry.CIDR != "192.0.2.0/24" {
		t.Fatalf("allowlist check = %d %#v: %s", check.Code, checkBody, check.Body.String())
	}

	removed := httptest.NewRecorder()
	server.handleAdminAllowlistEntryAPI(removed, adminNetworkRequestWithParam(http.MethodDelete, "id", createdBody.Entry.ID))
	if removed.Code != http.StatusOK {
		t.Fatalf("allowlist remove status = %d: %s", removed.Code, removed.Body.String())
	}
	for _, invalidID := range []string{"MTkyLjAuMi4wLzI0=", "MTkyLjAuMi43LzI0", "%%%"} {
		badID := httptest.NewRecorder()
		server.handleAdminAllowlistEntryAPI(badID, adminNetworkRequestWithParam(http.MethodDelete, "id", invalidID))
		if badID.Code != http.StatusBadRequest {
			t.Fatalf("invalid allowlist ID %q status = %d, want %d", invalidID, badID.Code, http.StatusBadRequest)
		}
	}
	check = httptest.NewRecorder()
	server.handleAdminAllowlistCheckAPI(check, adminNetworkRequestWithParam(http.MethodGet, "ip", "192.0.2.18"))
	if check.Code != http.StatusOK || strings.Contains(check.Body.String(), `"allowlisted":true`) {
		t.Fatalf("removed CIDR remained allowlisted: %d %s", check.Code, check.Body.String())
	}
}

func TestAdminNetworkSecurityAPIMethodAndAvailabilityErrors(t *testing.T) {
	server := minimalServer()
	server.DataDir = t.TempDir()

	methodNotAllowed := httptest.NewRecorder()
	server.handleAdminBlockedIPsAPI(methodNotAllowed, httptest.NewRequest(http.MethodPut, "/", nil))
	if methodNotAllowed.Code != http.StatusMethodNotAllowed || methodNotAllowed.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("blocked-IP unsupported method = %d, Allow %q", methodNotAllowed.Code, methodNotAllowed.Header().Get("Allow"))
	}
	lockedAccounts := httptest.NewRecorder()
	server.handleAdminLockedAccountsAPI(lockedAccounts, httptest.NewRequest(http.MethodGet, "/", nil))
	if lockedAccounts.Code != http.StatusServiceUnavailable {
		t.Fatalf("locked-account status without a lockout store = %d: %s", lockedAccounts.Code, lockedAccounts.Body.String())
	}

	invalidKind := httptest.NewRecorder()
	server.handleAdminLockedAccountAPI(invalidKind, adminNetworkRequestWithParams(http.MethodDelete, map[string]string{"kind": "service", "id": "1"}))
	if invalidKind.Code != http.StatusBadRequest {
		t.Fatalf("invalid lockout kind status = %d: %s", invalidKind.Code, invalidKind.Body.String())
	}
	invalidID := httptest.NewRecorder()
	server.handleAdminLockedAccountAPI(invalidID, adminNetworkRequestWithParams(http.MethodDelete, map[string]string{"kind": "admin", "id": "01"}))
	if invalidID.Code != http.StatusBadRequest {
		t.Fatalf("non-canonical admin ID status = %d: %s", invalidID.Code, invalidID.Body.String())
	}
	adminUnavailable := httptest.NewRecorder()
	server.handleAdminLockedAccountAPI(adminUnavailable, adminNetworkRequestWithParams(http.MethodDelete, map[string]string{"kind": "admin", "id": "1"}))
	if adminUnavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("admin unlock status without a lockout store = %d: %s", adminUnavailable.Code, adminUnavailable.Body.String())
	}
}

func TestAdminSecuritySettingsAPIRoundTripsAndRejectsInvalidPatches(t *testing.T) {
	server := minimalServer()
	server.ConfigPath = filepath.Join(t.TempDir(), "server.yml")

	read := httptest.NewRecorder()
	server.handleAdminSecuritySettingsAPI(read, httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/security/settings", nil))
	if read.Code != http.StatusOK || !strings.Contains(read.Body.String(), `"settings"`) {
		t.Fatalf("security settings GET = %d: %s", read.Code, read.Body.String())
	}

	patch := httptest.NewRecorder()
	server.handleAdminSecuritySettingsAPI(patch, httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/settings", strings.NewReader(`{"allowlist":[{"cidr":"192.0.2.0/24","description":"office"}]}`)))
	if patch.Code != http.StatusOK || !strings.Contains(patch.Body.String(), "192.0.2.0/24") {
		t.Fatalf("security settings PATCH = %d: %s", patch.Code, patch.Body.String())
	}
	if len(server.Config.Server.Security.Allowlist) != 1 || server.Config.Server.Security.Allowlist[0].CIDR != "192.0.2.0/24" {
		t.Fatalf("security allowlist after PATCH = %#v", server.Config.Server.Security.Allowlist)
	}

	invalid := httptest.NewRecorder()
	server.handleAdminSecuritySettingsAPI(invalid, httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/security/settings", strings.NewReader(`{"allowlist":[{"cidr":"invalid"}]}`)))
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid security settings PATCH = %d: %s", invalid.Code, invalid.Body.String())
	}
	if len(server.Config.Server.Security.Allowlist) != 1 || server.Config.Server.Security.Allowlist[0].CIDR != "192.0.2.0/24" {
		t.Fatalf("invalid PATCH changed settings: %#v", server.Config.Server.Security.Allowlist)
	}
}

func adminNetworkRequestWithParam(method, name, value string) *http.Request {
	return adminNetworkRequestWithParams(method, map[string]string{name: value})
}

func adminNetworkRequestWithParams(method string, params map[string]string) *http.Request {
	route := chi.NewRouteContext()
	for name, value := range params {
		route.URLParams.Add(name, value)
	}
	request := httptest.NewRequest(method, "/api/v1/server/administration/security", nil)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}
