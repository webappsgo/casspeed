package main

import "testing"

func TestCLIEmojiUsesPlainFallbackWithNoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if got := cliEmoji("✅", "[OK]"); got != "[OK]" {
		t.Fatalf("cliEmoji() = %q, want plain fallback", got)
	}
}
