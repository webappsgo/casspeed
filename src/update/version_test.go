package update

import "testing"

func TestValidateMinimumVersionMatchesReleaseChannel(t *testing.T) {
	tests := []struct {
		name    string
		channel string
		value   string
		valid   bool
	}{
		{name: "empty means disabled", channel: "stable", value: "", valid: true},
		{name: "stable", channel: "stable", value: "1.2.3", valid: true},
		{name: "stable rejects beta", channel: "stable", value: "20260101000000-beta"},
		{name: "beta", channel: "beta", value: "20260101000000-beta", valid: true},
		{name: "beta rejects invalid timestamp", channel: "beta", value: "20261301000000-beta"},
		{name: "devel", channel: "devel", value: "a1b2c3d", valid: true},
		{name: "devel requires lowercase hex", channel: "devel", value: "A1b2c3d"},
		{name: "unknown channel", channel: "rolling", value: "1.2.3"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateMinimumVersion(test.channel, test.value)
			if (err == nil) != test.valid {
				t.Fatalf("ValidateMinimumVersion(%q, %q) error = %v, want valid=%t", test.channel, test.value, err, test.valid)
			}
		})
	}
}

func TestValidateAgentMinimumVersionHasNoDevelOrdering(t *testing.T) {
	for _, test := range []struct {
		channel string
		value   string
		valid   bool
	}{
		{channel: "stable", value: "1.2.3", valid: true},
		{channel: "beta", value: "20261204040506-beta", valid: true},
		{channel: "devel", value: "", valid: true},
		{channel: "devel", value: "abcdef0", valid: false},
	} {
		err := ValidateAgentMinimumVersion(test.channel, test.value)
		if (err == nil) != test.valid {
			t.Errorf("ValidateAgentMinimumVersion(%q, %q) error = %v, want valid=%t", test.channel, test.value, err, test.valid)
		}
	}
}
