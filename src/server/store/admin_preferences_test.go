package store

import (
	"context"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/server/model"
)

func TestAdminPreferencesAreScopedAndUpdated(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	first := &model.Admin{Username: "first-admin", Password: "password-hash"}
	second := &model.Admin{Username: "second-admin", Password: "password-hash"}
	for _, account := range []*model.Admin{first, second} {
		if err := st.CreateAdmin(ctx, account); err != nil {
			t.Fatal(err)
		}
	}
	if value, err := st.GetAdminPreference(ctx, first.ID, "update_dismissed_version"); err != nil || value != "" {
		t.Fatalf("missing preference = %q, %v", value, err)
	}
	if err := st.SetAdminPreference(ctx, first.ID, "update_dismissed_version", "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAdminPreference(ctx, first.ID, "update_dismissed_version", "1.2.4"); err != nil {
		t.Fatal(err)
	}
	if value, err := st.GetAdminPreference(ctx, first.ID, "update_dismissed_version"); err != nil || value != "1.2.4" {
		t.Fatalf("updated preference = %q, %v", value, err)
	}
	if value, err := st.GetAdminPreference(ctx, second.ID, "update_dismissed_version"); err != nil || value != "" {
		t.Fatalf("other administrator preference = %q, %v", value, err)
	}
}

func TestAdminPreferenceRejectsInvalidValues(t *testing.T) {
	st := newTestStore(t)
	for _, input := range []struct {
		adminID int
		key     string
		value   string
	}{
		{adminID: 0, key: "update_dismissed_version", value: "1.2.3"},
		{adminID: 1, key: "Bad Key", value: "1.2.3"},
		{adminID: 1, key: "update_dismissed_version", value: strings.Repeat("v", 257)},
		{adminID: 1, key: "update_dismissed_version", value: "1.2.3\x00"},
	} {
		if err := st.SetAdminPreference(context.Background(), input.adminID, input.key, input.value); err == nil {
			t.Errorf("accepted invalid preference: %#v", input)
		}
	}
}
