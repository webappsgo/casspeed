package config

import (
	"testing"
	"time"
)

func TestParseClusterPruneAfter(t *testing.T) {
	for _, test := range []struct {
		value string
		want  time.Duration
		valid bool
	}{
		{"", time.Hour, false}, {"0", 0, true}, {"1h", time.Hour, true}, {"60m", time.Hour, true},
		{"2d", 48 * time.Hour, true}, {"2", 2 * time.Hour, true}, {"1m", time.Minute, true}, {"59s", time.Hour, false},
		{"invalid", time.Hour, false},
	} {
		got, valid := parseClusterPruneAfter(test.value)
		if got != test.want || valid != test.valid {
			t.Errorf("parseClusterPruneAfter(%q) = %s, %t; want %s, %t", test.value, got, valid, test.want, test.valid)
		}
	}
}
