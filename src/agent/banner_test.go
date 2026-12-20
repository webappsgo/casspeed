package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestWrapBannerUsesRuneBoundariesAndPositiveWidths(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
		width int
		want  []string
	}{
		{name: "empty", value: "", width: 5, want: []string{""}},
		{name: "within width", value: "speed", width: 5, want: []string{"speed"}},
		{name: "wrap exact chunks", value: "abcdef", width: 3, want: []string{"abc", "def"}},
		{name: "unicode runes", value: "速度測試", width: 2, want: []string{"速度", "測試"}},
		{name: "non-positive width", value: "ab", width: 0, want: []string{"a", "b"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := wrapBanner(test.value, test.width)
			if strings.Join(got, "|") != strings.Join(test.want, "|") {
				t.Fatalf("wrapBanner(%q, %d) = %#v, want %#v", test.value, test.width, got, test.want)
			}
		})
	}
}

type closedBannerWriter struct{}

func (closedBannerWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteAgentLineReturnsWriterFailure(t *testing.T) {
	if err := writeAgentLine(closedBannerWriter{}, "agent output"); err != io.ErrClosedPipe {
		t.Fatalf("writeAgentLine() error = %v, want %v", err, io.ErrClosedPipe)
	}
}

func TestPrintAgentBannerReturnsWriterFailure(t *testing.T) {
	err := printAgentBanner(closedBannerWriter{}, "agent", "1.0.0", "production", "speed.example", "host", nil, nil, "en")
	if err != io.ErrClosedPipe {
		t.Fatalf("printAgentBanner() error = %v, want %v", err, io.ErrClosedPipe)
	}
}

func TestPrintAgentBannerUsesLocalizedPlainLayout(t *testing.T) {
	t.Setenv("TERM", "dumb")
	var output bytes.Buffer
	if err := printAgentBanner(&output, "CasSpeed Agent", "1.2.3", "production", "speed.example", "workstation", []string{"home", "fiber"}, nil, "fr"); err != nil {
		t.Fatal(err)
	}
	text := output.String()
	for _, want := range []string{"CasSpeed Agent v1.2.3", "Mode : production", "Serveur : speed.example", "Nom d’hôte : workstation", "Étiquettes : home, fiber", "[OK] Connecté"} {
		if !strings.Contains(text, want) {
			t.Errorf("banner output missing %q: %q", want, text)
		}
	}
	if strings.Contains(text, "\033[") || strings.Contains(text, "🤖") {
		t.Fatalf("plain banner contains color or emoji control: %q", text)
	}
}
