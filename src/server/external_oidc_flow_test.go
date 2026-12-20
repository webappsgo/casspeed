package server

import (
	"testing"
)

func TestNormalizeExternalOIDCUsername(t *testing.T) {
	tests := map[string]string{
		"@Alice":                   "Alice",
		"person@example.test":      "person",
		"  @person@example.test  ": "person",
		"":                         "",
	}
	for input, expected := range tests {
		if got := normalizeExternalOIDCUsername(input); got != expected {
			t.Errorf("normalizeExternalOIDCUsername(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestMapExternalOIDCRolePrecedence(t *testing.T) {
	mapping := map[string][]string{"admin": {"administrators"}, "moderator": {"reviewers"}, "user": {"members"}}
	if got := mapExternalOIDCRole([]string{"members", "reviewers", "administrators"}, mapping); got != "admin" {
		t.Fatalf("role precedence returned %q, want admin", got)
	}
	if got := mapExternalOIDCRole([]string{"unknown"}, mapping); got != "user" {
		t.Fatalf("unmapped groups returned %q, want user", got)
	}
}
