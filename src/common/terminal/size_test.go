package terminal

import "testing"

func TestSizeForClassifiesTerminalBreakpoints(t *testing.T) {
	tests := []struct {
		cols, rows int
		want       SizeMode
	}{
		{39, 24, SizeModeMicro},
		{80, 9, SizeModeMicro},
		{40, 24, SizeModeMinimal},
		{80, 15, SizeModeMinimal},
		{60, 24, SizeModeCompact},
		{80, 23, SizeModeCompact},
		{80, 24, SizeModeStandard},
		{119, 39, SizeModeStandard},
		{120, 40, SizeModeWide},
		{199, 59, SizeModeWide},
		{200, 60, SizeModeUltrawide},
		{399, 79, SizeModeUltrawide},
		{400, 80, SizeModeMassive},
	}
	for _, test := range tests {
		got := SizeFor(test.cols, test.rows)
		if got.Cols != test.cols || got.Rows != test.rows || got.Mode != test.want {
			t.Errorf("SizeFor(%d, %d) = %+v, want mode %v", test.cols, test.rows, got, test.want)
		}
	}
}

func TestSizeForUsesStandardDefaultsForUnknownDimensions(t *testing.T) {
	got := SizeFor(0, -1)
	if got != (TerminalSize{Cols: 80, Rows: 24, Mode: SizeModeStandard}) {
		t.Fatalf("SizeFor unknown dimensions = %+v", got)
	}
}

func TestSizeModeCapabilities(t *testing.T) {
	if SizeModeMicro.ShowBorders() || SizeModeMicro.ShowSidebar() || SizeModeMicro.ShowIcons() || SizeModeMicro.ShowASCIIArt() {
		t.Fatal("micro mode should omit all decorative capabilities")
	}
	if !SizeModeMinimal.ShowIcons() || SizeModeMinimal.ShowBorders() {
		t.Fatal("minimal mode should show icons without borders")
	}
	if !SizeModeWide.ShowSidebar() || !SizeModeStandard.ShowASCIIArt() {
		t.Fatal("wide and standard capabilities are missing")
	}
}
