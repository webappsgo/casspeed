package server

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestComponentSpacingTypographyAndRadiiUseTokens(t *testing.T) {
	css, err := os.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component stylesheet: %v", err)
	}
	declaration := regexp.MustCompile(`(?:font-size|margin(?:-[a-z-]+)?|padding(?:-[a-z-]+)?|gap|border-radius)\s*:\s*([^;{}]+)`)
	literalLength := regexp.MustCompile(`(?:^|\s)-?\d+(?:\.\d+)?(?:px|rem|em)(?:$|\s|,)`)
	for _, match := range declaration.FindAllSubmatch(css, -1) {
		value := strings.TrimSpace(string(match[1]))
		if value == "-1px" || strings.Contains(value, "var(") {
			continue
		}
		if literalLength.MatchString(value) {
			t.Errorf("component design-token property has a raw length: %q", value)
		}
	}
}

func TestComponentResponsiveAndTouchRulesUseCanonicalModes(t *testing.T) {
	css, err := os.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read component stylesheet: %v", err)
	}
	stylesheet := string(css)
	if strings.Contains(stylesheet, "@media (max-width:") || strings.Contains(stylesheet, "47.999rem") {
		t.Fatal("component stylesheet must use mobile-base rules with canonical min-width breakpoints")
	}
	if strings.Contains(stylesheet, "44px") || !strings.Contains(stylesheet, "min-block-size: var(--size-md)") {
		t.Fatal("interactive component targets must use the shared minimum touch-size token")
	}
}
