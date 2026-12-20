package server

import (
	"strings"
	"testing"
)

func TestRedactDebugQuery(t *testing.T) {
	got := redactDebugQuery("user=alice&access_token=secret&Password=hidden&tag=public")
	for _, value := range []string{"secret", "hidden"} {
		if strings.Contains(got, value) {
			t.Fatalf("redacted query contains %q: %q", value, got)
		}
	}
	for _, value := range []string{"user=alice", "access_token=xxxxx", "Password=xxxxx", "tag=public"} {
		if !strings.Contains(got, value) {
			t.Fatalf("redacted query %q does not contain %q", got, value)
		}
	}
	if got := redactDebugQuery("token=%zz"); got != "[redacted]" {
		t.Fatalf("malformed query = %q, want full redaction", got)
	}
}
