package output

import "testing"

func TestColorAndEmojiPriority(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	t.Setenv("TERM", "xterm")
	SetSettings(Settings{})
	defer SetSettings(Settings{})
	if ColorEnabled(nil) {
		t.Fatal("NO_COLOR should disable automatic color")
	}
	if EmojiEnabled() {
		t.Fatal("NO_COLOR should disable automatic emojis")
	}
	forced := true
	if colorEnabled(&forced, false) || emojiEnabled(false) {
		t.Fatal("explicit color must not enable color when stdout is not a TTY")
	}
	if colorEnabled(&forced, true) {
		t.Fatal("NO_COLOR must disable explicit color")
	}
	emojis := true
	SetSettings(Settings{Color: "yes", Emoji: &emojis})
	if ColorEnabled(nil) || EmojiEnabled() {
		t.Fatal("explicit output settings must not enable output when stdout is not a TTY")
	}
	if colorEnabled(nil, true) || emojiEnabled(true) {
		t.Fatal("NO_COLOR must disable explicit output settings")
	}
	if !UsePlainBanner() {
		t.Fatal("NO_COLOR should retain the plain banner layout")
	}
	t.Setenv("TERM", "dumb")
	if colorEnabled(nil, true) {
		t.Fatal("TERM=dumb should block configured color")
	}
	t.Setenv("NO_COLOR", "")
	if !colorEnabled(&forced, true) {
		t.Fatal("explicit CLI color should override TERM=dumb for ANSI color")
	}
	if emojiEnabled(true) {
		t.Fatal("TERM=dumb must disable emojis")
	}
	t.Setenv("TERM", "xterm")
	if !colorEnabled(nil, true) || !emojiEnabled(true) {
		t.Fatal("capable TTY should enable configured color and emojis")
	}
	SetSettings(Settings{Color: "false"})
	if colorEnabled(nil, true) {
		t.Fatal("falsey color setting should disable color")
	}
	forced = false
	if colorEnabled(&forced, true) {
		t.Fatal("explicit --color=off should disable ANSI output")
	}
}
