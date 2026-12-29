package server

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/swagger"
)

var complianceStandardHeadingPattern = regexp.MustCompile(`^#### .+ \(([a-z0-9_]+): true\)$`)

func TestComplianceControlInventoryMatchesAI(t *testing.T) {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate compliance inventory test source")
	}
	projectRoot := filepath.Clean(filepath.Join(filepath.Dir(filename), "..", ".."))
	contents, err := os.ReadFile(filepath.Join(projectRoot, "AI.md"))
	if err != nil {
		t.Fatalf("read AI.md compliance table: %v", err)
	}
	expected, err := parseAIComplianceControls(string(contents))
	if err != nil {
		t.Fatal(err)
	}
	if len(expected) != len(casspeedComplianceControls) {
		t.Fatalf("compiled compliance inventory has %d rows, AI.md has %d", len(casspeedComplianceControls), len(expected))
	}
	for index, want := range expected {
		if got := casspeedComplianceControls[index]; got != want {
			t.Errorf("compliance control %d = %#v, want %#v", index, got, want)
		}
	}
}

func TestCCPAOptOutAssessmentTracksConfiguredSaleState(t *testing.T) {
	server := &Server{Config: config.Default()}
	control := complianceControlDefinition{Standard: "ccpa", Label: "Opt-out of sale"}
	status, evidence := server.assessComplianceControl(control)
	if status != "pass" || !strings.Contains(evidence, "privacy.data.sold=false") || !strings.Contains(evidence, "opt-out control is hidden") {
		t.Fatalf("non-sale assessment = %q, %q", status, evidence)
	}

	server.Config.Server.Privacy.Data.Sold = true
	status, evidence = server.assessComplianceControl(control)
	if status != "fail" || !strings.Contains(evidence, "server/ccpa: absent") {
		t.Fatalf("missing sale opt-out route assessment = %q, %q", status, evidence)
	}
	server.routeRegistry = &routeRegistry{routes: []swagger.Route{{Method: "POST", Path: "/server/ccpa"}}}
	status, evidence = server.assessComplianceControl(control)
	if status != "pass" || !strings.Contains(evidence, "privacy.data.sold=true") || !strings.Contains(evidence, "server/ccpa: present") {
		t.Fatalf("sale-enabled assessment = %q, %q", status, evidence)
	}
}

func parseAIComplianceControls(markdown string) ([]complianceControlDefinition, error) {
	controls := make([]complianceControlDefinition, 0)
	standard := ""
	inTable := false
	for _, line := range strings.Split(markdown, "\n") {
		if match := complianceStandardHeadingPattern.FindStringSubmatch(line); len(match) == 2 {
			standard = match[1]
			inTable = false
			continue
		}
		if standard == "" {
			continue
		}
		if !strings.HasPrefix(line, "|") {
			if inTable {
				standard = ""
				inTable = false
			}
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		if len(cells) != 2 {
			return nil, fmt.Errorf("malformed AI.md compliance control row: %s", line)
		}
		label, detail := strings.TrimSpace(cells[0]), strings.TrimSpace(cells[1])
		if label == "Control" {
			inTable = true
			continue
		}
		if !inTable || label == "" || strings.Trim(label, "- ") == "" {
			continue
		}
		kind := ""
		for _, marker := range []struct{ text, kind string }{
			{"**Server and operator:**", "server_operator"},
			{"**Server:**", "server"},
			{"**Operator:**", "operator"},
		} {
			if strings.HasPrefix(detail, marker.text) {
				kind = marker.kind
				detail = strings.TrimSpace(strings.TrimPrefix(detail, marker.text))
				break
			}
		}
		if kind == "" && strings.HasPrefix(detail, "N/A") {
			kind = "not_applicable"
		}
		if kind == "" {
			return nil, fmt.Errorf("unclassified AI.md compliance control: %s: %s", standard, label)
		}
		controls = append(controls, complianceControlDefinition{Standard: standard, Label: label, Kind: kind, Detail: detail})
	}
	return controls, nil
}
