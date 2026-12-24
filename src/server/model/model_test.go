package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUserIDString(t *testing.T) {
	for _, test := range []struct {
		id   int64
		want string
	}{{0, "0"}, {42, "42"}, {-7, "-7"}} {
		if got := UserIDString(test.id); got != test.want {
			t.Errorf("UserIDString(%d) = %q, want %q", test.id, got, test.want)
		}
	}
	if got := UserIDString("opaque-user-id"); got != "opaque-user-id" {
		t.Fatalf("UserIDString(text ID) = %q, want opaque value unchanged", got)
	}
}

func TestHealthChecksMarshalJSONAndTextLinesUseStableDynamicOrder(t *testing.T) {
	checks := HealthChecks{
		Database: "healthy", Cache: "degraded", Disk: "healthy", Scheduler: "healthy",
		Dynamic:      map[string]string{"zeta": "down", "alpha": "healthy", "beta": "degraded"},
		DynamicOrder: []string{"beta", "missing", "beta"},
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatal(err)
	}
	const wantJSON = `{"database":"healthy","cache":"degraded","disk":"healthy","scheduler":"healthy","beta":"degraded","alpha":"healthy","zeta":"down"}`
	if string(encoded) != wantJSON {
		t.Fatalf("HealthChecks JSON = %s, want %s", encoded, wantJSON)
	}
	wantLines := []string{"checks.beta: degraded", "checks.alpha: healthy", "checks.zeta: down"}
	if got := checks.TextLines(); !reflect.DeepEqual(got, wantLines) {
		t.Fatalf("HealthChecks.TextLines() = %#v, want %#v", got, wantLines)
	}
}

func TestHealthChecksOmitOptionalChecksAndExposeDynamicSchemas(t *testing.T) {
	encoded, err := json.Marshal(HealthChecks{Database: "healthy", Cache: "healthy", Disk: "healthy", Scheduler: "healthy"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"tor"`) || strings.Contains(string(encoded), `"i2p"`) || strings.Contains(string(encoded), "Dynamic") {
		t.Fatalf("HealthChecks JSON includes omitted fields: %s", encoded)
	}
	for name, schema := range map[string]map[string]any{
		"checks": (HealthChecks{}).OpenAPISchema(),
		"stats":  (HealthStats{}).OpenAPISchema(),
	} {
		if schema["type"] != "object" || schema["additionalProperties"] == nil {
			t.Errorf("%s schema = %#v, want object with dynamic properties", name, schema)
		}
	}
}

func TestTokenInfoProjectionsExposeMetadataWithoutSecrets(t *testing.T) {
	now := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	token := &APIToken{
		ID: "token-id", Name: "automation", TokenPrefix: "usr_", TokenLast4: "wxyz",
		Token: "usr_very-secret-token", Scope: "speedtest", ExpiresAt: &expires,
		LastUsed: now, CreatedAt: now,
	}
	userInfo := UserTokenInfoFromToken(token)
	adminInfo := AdminTokenInfoFromToken(token)
	if userInfo.ID != token.ID || userInfo.Name != token.Name || userInfo.TokenPrefix != token.TokenPrefix || userInfo.Scope != token.Scope || userInfo.ExpiresAt == nil || userInfo.LastUsedAt == nil {
		t.Fatalf("user token projection = %#v", userInfo)
	}
	if adminInfo.ID != token.ID || adminInfo.TokenLast4 != token.TokenLast4 || adminInfo.LastUsedAt == nil {
		t.Fatalf("admin token projection = %#v", adminInfo)
	}
	for name, value := range map[string]any{"user": userInfo, "admin": adminInfo} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), token.Token) {
			t.Errorf("%s token projection exposed its raw secret: %s", name, encoded)
		}
	}
	if got := UserTokenInfoFromToken(nil); got != (UserTokenInfo{}) {
		t.Errorf("nil user token projection = %#v, want zero value", got)
	}
	if got := AdminTokenInfoFromToken(nil); got != (AdminTokenInfo{}) {
		t.Errorf("nil admin token projection = %#v, want zero value", got)
	}
}
