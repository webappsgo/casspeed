package server

import (
	"os"
	"testing"
)

func TestSetupTokenDisclosureRequiresTTY(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = reader.Close()
		_ = writer.Close()
	}()
	if isInteractiveTTY(reader, writer) {
		t.Fatal("pipe must not be treated as an interactive terminal")
	}
	if isInteractiveTTY(nil, writer) {
		t.Fatal("nil input must not be treated as an interactive terminal")
	}
}
