//go:build windows

package svcmgr

import (
	"errors"
	"testing"
)

func TestWindowsElevationDoesNotRetryCompletedChild(t *testing.T) {
	childErr := windowsChildExitError{code: 23}
	runasCalled := false
	err := runWindowsEscalation(func() error { return childErr }, func() error {
		runasCalled = true
		return nil
	})
	var got windowsChildExitError
	if !errors.As(err, &got) {
		t.Fatalf("runWindowsEscalation() error = %v, want child exit error", err)
	}
	if runasCalled {
		t.Fatal("runas retried after the elevated child had already exited")
	}
}

func TestWindowsElevationFallsBackOnlyWhenUACLaunchFails(t *testing.T) {
	runasCalled := false
	err := runWindowsEscalation(func() error { return errors.New("UAC unavailable") }, func() error {
		runasCalled = true
		return nil
	})
	if err != nil {
		t.Fatalf("runWindowsEscalation() error = %v", err)
	}
	if !runasCalled {
		t.Fatal("runas fallback was not attempted after UAC launch failed")
	}
}
