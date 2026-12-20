package terminal

import (
	"os"

	"golang.org/x/term"
)

// SizeMode identifies a terminal layout class from its columns and rows.
type SizeMode int

const (
	// SizeModeMicro applies below 40 columns or 10 rows.
	SizeModeMicro SizeMode = iota
	// SizeModeMinimal applies from 40 columns and 10 rows.
	SizeModeMinimal
	// SizeModeCompact applies from 60 columns and 16 rows.
	SizeModeCompact
	// SizeModeStandard applies from 80 columns and 24 rows.
	SizeModeStandard
	// SizeModeWide applies from 120 columns and 40 rows.
	SizeModeWide
	// SizeModeUltrawide applies from 200 columns and 60 rows.
	SizeModeUltrawide
	// SizeModeMassive applies from 400 columns and 80 rows.
	SizeModeMassive
)

// TerminalSize is the current terminal geometry and its responsive mode.
type TerminalSize struct {
	Cols int
	Rows int
	Mode SizeMode
}

// GetTerminalSize reads the current standard output dimensions.
func GetTerminalSize() TerminalSize {
	cols, rows, _ := term.GetSize(int(os.Stdout.Fd()))
	if cols == 0 {
		cols = 80
	}
	if rows == 0 {
		rows = 24
	}
	return SizeFor(cols, rows)
}

// SizeFor classifies explicit terminal dimensions, defaulting unknown values.
func SizeFor(cols, rows int) TerminalSize {
	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}
	return TerminalSize{Cols: cols, Rows: rows, Mode: calculateMode(cols, rows)}
}

func calculateMode(cols, rows int) SizeMode {
	switch {
	case cols < 40 || rows < 10:
		return SizeModeMicro
	case cols < 60 || rows < 16:
		return SizeModeMinimal
	case cols < 80 || rows < 24:
		return SizeModeCompact
	case cols < 120 || rows < 40:
		return SizeModeStandard
	case cols < 200 || rows < 60:
		return SizeModeWide
	case cols < 400 || rows < 80:
		return SizeModeUltrawide
	default:
		return SizeModeMassive
	}
}

// ShowASCIIArt reports whether the terminal can show full-width decorative art.
func (s SizeMode) ShowASCIIArt() bool { return s >= SizeModeStandard }

// ShowBorders reports whether the layout can include borders.
func (s SizeMode) ShowBorders() bool { return s >= SizeModeCompact }

// ShowSidebar reports whether the layout can reserve a sidebar.
func (s SizeMode) ShowSidebar() bool { return s >= SizeModeWide }

// ShowIcons reports whether the layout can include icon glyphs.
func (s SizeMode) ShowIcons() bool { return s >= SizeModeMinimal }
