package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestCanonicalIPOrPrefix(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
		valid bool
	}{
		{name: "ipv4", input: "192.0.2.1", want: "192.0.2.1/32", valid: true},
		{name: "mapped ipv4", input: "::ffff:192.0.2.1", want: "192.0.2.1/32", valid: true},
		{name: "canonical cidr", input: "192.0.2.1/24", want: "192.0.2.0/24", valid: true},
		{name: "ipv6", input: "2001:0db8::1", want: "2001:db8::1/128", valid: true},
		{name: "invalid", input: "not-an-ip", valid: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			canonical, prefix, err := canonicalIPOrPrefix(test.input)
			if (err == nil) != test.valid {
				t.Fatalf("validity = %t, want %t; error = %v", err == nil, test.valid, err)
			}
			if !test.valid {
				return
			}
			if got := prefix.String(); got != test.want {
				t.Errorf("prefix = %q, want %q", got, test.want)
			}
			if prefix.Bits() == prefix.Addr().BitLen() && canonical != prefix.Addr().String() {
				t.Errorf("canonical address = %q, want %q", canonical, prefix.Addr())
			}
		})
	}
}

func TestNetworkSecurityMiddlewareUsesPeerAddressAndHonorsAllowlist(t *testing.T) {
	s := &Server{DataDir: t.TempDir(), Config: config.Default()}
	if err := s.saveAdminNetworkSecurityState(adminNetworkSecurityState{Blocks: []adminIPBlock{{IP: "198.51.100.8", Type: "permanent", Reason: "test"}}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.51.100.8:42100"
	blockedResponse := httptest.NewRecorder()
	s.networkSecurityMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("blocked request reached next handler") })).ServeHTTP(blockedResponse, request)
	if blockedResponse.Code != http.StatusForbidden {
		t.Fatalf("blocked response status = %d, want %d", blockedResponse.Code, http.StatusForbidden)
	}

	s.Config.Server.Security.Allowlist = []config.SecurityAllowlistEntry{{CIDR: "198.51.100.8", Description: "trusted test"}}
	allowedResponse := httptest.NewRecorder()
	s.networkSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAllowlisted(r.Context()) {
			t.Error("allowlisted request did not receive the allowlist context flag")
		}
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(allowedResponse, request)
	if allowedResponse.Code != http.StatusNoContent {
		t.Fatalf("allowlisted response status = %d, want %d", allowedResponse.Code, http.StatusNoContent)
	}
}
