package store

import (
	"testing"
	"time"
)

func TestParseAppSecretUpdatedAtTimestampBoundaries(t *testing.T) {
	t.Parallel()

	fixtures := []struct {
		value string
		epoch int64
	}{
		{value: "2038-01-19T03:14:07Z", epoch: 2147483647},
		{value: "2038-01-19T03:14:08Z", epoch: 2147483648},
		{value: "2040-01-01T00:00:00Z", epoch: 2208988800},
		{value: "9999-12-31T23:59:59Z", epoch: 253402300799},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.value, func(t *testing.T) {
			t.Parallel()
			parsed, err := parseAppSecretUpdatedAt(fixture.value)
			if err != nil {
				t.Fatalf("parse timestamp: %v", err)
			}
			if got := parsed.UTC().Unix(); got != fixture.epoch {
				t.Fatalf("parsed Unix seconds = %d, want %d", got, fixture.epoch)
			}
			encoded := parsed.UTC().Format(time.RFC3339)
			if encoded != fixture.value {
				t.Fatalf("RFC 3339 round trip = %q, want %q", encoded, fixture.value)
			}
		})
	}
}
