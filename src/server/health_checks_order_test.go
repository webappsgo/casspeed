package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestHealthChecksMarshalInContractOrder(t *testing.T) {
	checks := healthChecks{
		Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok", Tor: "degraded", I2P: "ok",
		Dynamic:      map[string]string{"geoip_country": "ok", "blocklist_feed": "ready", "cve_nvd": "degraded"},
		DynamicOrder: []string{"blocklist_feed", "geoip_country", "cve_nvd"},
	}
	encoded, err := json.Marshal(checks)
	if err != nil {
		t.Fatalf("marshal health checks: %v", err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal health checks: %v", err)
	}
	if len(decoded) != 9 {
		t.Fatalf("health check count = %d, want 9", len(decoded))
	}
	want := []string{"database", "cache", "disk", "scheduler", "tor", "i2p", "blocklist_feed", "geoip_country", "cve_nvd"}
	last := -1
	for _, name := range want {
		position := strings.Index(string(encoded), `"`+name+`"`)
		if position <= last {
			t.Fatalf("health check %q is out of contract order in %s", name, encoded)
		}
		last = position
	}
}
