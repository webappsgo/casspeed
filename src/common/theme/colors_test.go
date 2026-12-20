package theme

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestThemePaletteMatchesSharedCSS(t *testing.T) {
	cssPath := filepath.Join("..", "..", "server", "static", "css", "common.css")
	data, err := os.ReadFile(cssPath)
	if err != nil {
		t.Fatalf("read common CSS: %v", err)
	}
	css := string(data)
	for _, test := range []struct {
		name    string
		palette ThemePalette
		marker  string
	}{
		{name: "dark", palette: ThemePaletteDark, marker: "--color-bg: #282a36;"},
		{name: "light", palette: ThemePaletteLight, marker: "--color-bg: #ffffff;"},
	} {
		t.Run(test.name, func(t *testing.T) {
			start := strings.Index(css, test.marker)
			if start < 0 {
				t.Fatalf("CSS does not contain theme marker %q", test.marker)
			}
			end := strings.Index(css[start:], "\n  }")
			if end < 0 {
				t.Fatal("could not find end of CSS theme block")
			}
			block := css[start : start+end]
			for _, token := range []struct{ name, value string }{
				{"--color-bg", test.palette.Background},
				{"--color-text", test.palette.Foreground},
				{"--color-primary", test.palette.Primary},
				{"--color-secondary", test.palette.Secondary},
				{"--color-accent", test.palette.Accent},
				{"--color-success", test.palette.Success},
				{"--color-warning", test.palette.Warning},
				{"--color-error", test.palette.Error},
				{"--color-info", test.palette.Info},
				{"--color-bg-card", test.palette.Surface},
				{"--color-bg-secondary", test.palette.SurfaceAlt},
				{"--color-border", test.palette.Border},
				{"--color-muted", test.palette.Muted},
			} {
				if !strings.Contains(block, token.name+": "+token.value+";") {
					t.Errorf("CSS %s does not map %s to %s", test.name, token.name, token.value)
				}
			}
		})
	}
}

func TestThemeAutoLightPaletteMatchesSharedCSS(t *testing.T) {
	cssPath := filepath.Join("..", "..", "server", "static", "css", "common.css")
	data, err := os.ReadFile(cssPath)
	if err != nil {
		t.Fatalf("read common CSS: %v", err)
	}
	css := string(data)
	start := strings.Index(css, "@media (prefers-color-scheme: light)")
	if start < 0 {
		t.Fatal("CSS does not define the auto light color-scheme override")
	}
	block := css[start:]
	for _, token := range []struct{ name, value string }{
		{"--color-bg", ThemePaletteLight.Background},
		{"--color-text", ThemePaletteLight.Foreground},
		{"--color-primary", ThemePaletteLight.Primary},
		{"--color-secondary", ThemePaletteLight.Secondary},
		{"--color-accent", ThemePaletteLight.Accent},
		{"--color-success", ThemePaletteLight.Success},
		{"--color-warning", ThemePaletteLight.Warning},
		{"--color-error", ThemePaletteLight.Error},
		{"--color-info", ThemePaletteLight.Info},
		{"--color-bg-card", ThemePaletteLight.Surface},
		{"--color-bg-secondary", ThemePaletteLight.SurfaceAlt},
		{"--color-border", ThemePaletteLight.Border},
		{"--color-muted", ThemePaletteLight.Muted},
	} {
		if !strings.Contains(block, token.name+": "+token.value+";") {
			t.Errorf("auto light CSS does not map %s to canonical value %s", token.name, token.value)
		}
	}
}

func TestTerminalPaletteSelection(t *testing.T) {
	if got := GetTerminalPalette("light"); got != TerminalPaletteLight {
		t.Fatalf("light palette = %#v, want %#v", got, TerminalPaletteLight)
	}
	if got := GetTerminalPalette("dark"); got != TerminalPaletteDark {
		t.Fatalf("dark palette = %#v, want %#v", got, TerminalPaletteDark)
	}
}
