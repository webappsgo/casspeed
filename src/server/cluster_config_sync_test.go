package server

import (
	"context"
	"errors"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
)

type sharedConfigTestStore struct {
	store.Store
	store.SharedClusterNodeStore
	values  map[string]store.SharedConfigEntry
	version int64
	failKey string
}

func (s *sharedConfigTestStore) IsSharedClusterStore() bool { return true }

func (s *sharedConfigTestStore) ListSharedConfig(context.Context) ([]store.SharedConfigEntry, int64, error) {
	entries := make([]store.SharedConfigEntry, 0, len(s.values))
	for _, entry := range s.values {
		entries = append(entries, entry)
	}
	return entries, s.version, nil
}

func (s *sharedConfigTestStore) SeedSharedConfig(context.Context, map[string]string, string) (bool, error) {
	return false, nil
}

func (s *sharedConfigTestStore) CompareAndSwapSharedConfig(_ context.Context, key, value string, expectedRevision int64, updatedBy string) (int64, error) {
	if key == s.failKey {
		return 0, errors.New("injected persistence failure")
	}
	current, exists := s.values[key]
	if exists && current.Revision != expectedRevision || !exists && expectedRevision != 0 {
		return 0, store.ErrSharedConfigConflict
	}
	revision := int64(1)
	if exists {
		revision = current.Revision + 1
	}
	s.values[key] = store.SharedConfigEntry{Key: key, Value: value, UpdatedBy: updatedBy, Revision: revision}
	s.version++
	return revision, nil
}

func TestSaveSharedConfigValuesPreservesAppRowsAndTombstonesRemovedKeys(t *testing.T) {
	shared := &sharedConfigTestStore{values: map[string]store.SharedConfigEntry{
		"app.product.title":              {Key: "app.product.title", Value: `"Project title"`, Revision: 3},
		"assets.logo.svg":                {Key: "assets.logo.svg", Value: `"YQ=="`, Revision: 2},
		"branding.server.branding.title": {Key: "branding.server.branding.title", Value: `"Old title"`, Revision: 1},
	}}
	values := map[string]string{"branding.server.branding.title": `"New title"`}
	if err := saveSharedConfigValues(context.Background(), shared, values, "node:local"); err != nil {
		t.Fatal(err)
	}
	if got := shared.values["branding.server.branding.title"].Value; got != `"New title"` {
		t.Fatalf("shared branding value = %q", got)
	}
	if got := shared.values["app.product.title"].Value; got != `"Project title"` {
		t.Fatalf("project app value was not retained: %q", got)
	}
	if got := shared.values["assets.logo.svg"].Value; got != `"YQ=="` {
		t.Fatalf("shared asset was not retained: %q", got)
	}
}

func TestSaveSharedConfigValuesRollsBackEarlierCASOnFailure(t *testing.T) {
	shared := &sharedConfigTestStore{
		values:  map[string]store.SharedConfigEntry{"first.value": {Key: "first.value", Value: `"old"`, Revision: 4}},
		failKey: "second.value",
	}
	err := saveSharedConfigValues(context.Background(), shared, map[string]string{
		"first.value":  `"new"`,
		"second.value": `"cannot-save"`,
	}, "node:local")
	if err == nil {
		t.Fatal("save unexpectedly succeeded")
	}
	if got := shared.values["first.value"].Value; got != `"old"` {
		t.Fatalf("partial shared write was not compensated: %q", got)
	}
}

func TestSharedAssetSyncUsesRevisionedCreateAndTombstone(t *testing.T) {
	shared := &sharedConfigTestStore{values: make(map[string]store.SharedConfigEntry)}
	s := &Server{Store: shared, Config: config.Default()}
	revision, synced, err := s.saveSharedAsset("logo.svg", []byte("a"))
	if err != nil || !synced || revision != 1 {
		t.Fatalf("saveSharedAsset() = (%d, %t, %v)", revision, synced, err)
	}
	if got := shared.values["assets.logo.svg"].Value; got != `"YQ=="` {
		t.Fatalf("stored asset value = %q", got)
	}
	if err := s.removeSharedAsset("logo.svg", revision); err != nil {
		t.Fatal(err)
	}
	if got := shared.values["assets.logo.svg"].Value; got != "null" {
		t.Fatalf("removed asset tombstone = %q", got)
	}
}
