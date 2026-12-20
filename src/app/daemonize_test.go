package app

import (
	"errors"
	"reflect"
	"testing"
)

func TestMaybeDaemonizeStartsOnlyManualParentOnce(t *testing.T) {
	tests := []struct {
		name        string
		requested   bool
		inContainer bool
		isChild     bool
		wantParent  bool
	}{
		{name: "foreground", requested: false},
		{name: "container", requested: true, inContainer: true},
		{name: "child", requested: true, isChild: true},
		{name: "manual daemon", requested: true, wantParent: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			launches := 0
			parent, err := maybeDaemonize(test.requested, test.inContainer, test.isChild, func() error {
				launches++
				return nil
			})
			if err != nil || parent != test.wantParent {
				t.Fatalf("maybeDaemonize() = %t, %v; want parent=%t", parent, err, test.wantParent)
			}
			wantLaunches := 0
			if test.wantParent {
				wantLaunches = 1
			}
			if launches != wantLaunches {
				t.Fatalf("daemon launch count = %d, want %d", launches, wantLaunches)
			}
		})
	}
}

func TestMaybeDaemonizeReportsSpawnFailureWithoutExitingParent(t *testing.T) {
	spawnErr := errors.New("spawn failed")
	parent, err := maybeDaemonize(true, false, false, func() error { return spawnErr })
	if parent || !errors.Is(err, spawnErr) {
		t.Fatalf("daemon spawn failure = parent %t, err %v", parent, err)
	}
}

func TestDaemonChildEnvironmentReplacesExistingMarker(t *testing.T) {
	got := daemonChildEnvironmentValues([]string{"PATH=/bin", daemonChildEnvironment + "=0", "LANG=C"})
	want := []string{"PATH=/bin", "LANG=C", daemonChildEnvironment + "=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("daemon child environment = %#v, want %#v", got, want)
	}
}
