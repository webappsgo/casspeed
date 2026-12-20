package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/casapps/casspeed/src/client/tui"
)

func TestClientTUIDraftStorePersistsAcrossRestart(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "casapps", "casspeed", "cli.yml")
	store := newClientTUIDraftStore(configPath)
	want := tui.Draft{Action: "share", Argument: "test-123"}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(filepath.Dir(configPath), "draft", "tui.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("draft file permissions = %04o, want 0600", info.Mode().Perm())
	}

	restarted := newClientTUIDraftStore(configPath)
	got, err := restarted.Load()
	if err != nil || got != want {
		t.Fatalf("reloaded draft = %#v, %v; want %#v", got, err, want)
	}
	if err := restarted.Clear(); err != nil {
		t.Fatal(err)
	}
	got, err = restarted.Load()
	if err != nil || got != (tui.Draft{}) {
		t.Fatalf("cleared draft = %#v, %v; want empty", got, err)
	}
}
