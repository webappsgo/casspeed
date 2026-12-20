package output

import (
	"os"
	"strings"
	"sync"

	"golang.org/x/term"
)

type Settings struct {
	Color string
	Emoji *bool
}

var settings struct {
	sync.RWMutex
	value Settings
}

func SetSettings(value Settings) {
	settings.Lock()
	settings.value = value
	settings.Unlock()
}

func currentSettings() Settings {
	settings.RLock()
	defer settings.RUnlock()
	return settings.value
}

func ColorEnabled(forceColor *bool) bool {
	return colorEnabled(forceColor, term.IsTerminal(int(os.Stdout.Fd())))
}

func colorEnabled(forceColor *bool, stdoutTTY bool) bool {
	if !stdoutTTY {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if forceColor != nil {
		return *forceColor
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	current := currentSettings()
	if value := strings.ToLower(strings.TrimSpace(current.Color)); value != "" && value != "auto" {
		return !isFalse(value)
	}
	return true
}

func isFalse(value string) bool {
	switch value {
	case "0", "n", "f", "no", "false", "off", "disable", "disabled", "nope", "nah", "nay", "nein", "non", "niet", "iie", "lie", "negative", "reject", "block", "revoke", "deny", "never", "noway":
		return true
	default:
		return false
	}
}

func EmojiEnabled() bool {
	return emojiEnabled(term.IsTerminal(int(os.Stdout.Fd())))
}

func emojiEnabled(stdoutTTY bool) bool {
	if !stdoutTTY {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	if current := currentSettings(); current.Emoji != nil {
		return *current.Emoji
	}
	return true
}

func UsePlainBanner() bool {
	if os.Getenv("TERM") == "dumb" || os.Getenv("NO_COLOR") != "" {
		return true
	}
	return false
}
