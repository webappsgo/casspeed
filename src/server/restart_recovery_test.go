package server

import (
	"errors"
	"testing"
)

func TestRecoveredServerRestartOutcomePolicies(t *testing.T) {
	restartError := errors.New("restart launch failed")
	shutdownError := errors.New("shutdown failed")
	tests := []struct {
		name          string
		shutdown      func() error
		restart       func() error
		retryable     bool
		wantStarted   bool
		wantRetryable bool
		wantError     error
		wantShutdown  bool
		wantRestart   bool
	}{
		{
			name:          "unix exec failure keeps service available for retry",
			restart:       func() error { return restartError },
			retryable:     true,
			wantRetryable: true,
			wantError:     restartError,
			wantRestart:   true,
		},
		{
			name:        "unix exec success replaces the process",
			restart:     func() error { return nil },
			wantStarted: true,
			wantRestart: true,
		},
		{
			name: "windows shutdown failure skips process launch",
			shutdown: func() error {
				return shutdownError
			},
			restart:      func() error { return restartError },
			wantError:    shutdownError,
			wantShutdown: true,
		},
		{
			name:         "windows launch failure returns to the service supervisor",
			shutdown:     func() error { return nil },
			restart:      func() error { return restartError },
			wantError:    restartError,
			wantShutdown: true,
			wantRestart:  true,
		},
		{
			name:         "windows launch success hands off after shutdown",
			shutdown:     func() error { return nil },
			restart:      func() error { return nil },
			wantStarted:  true,
			wantShutdown: true,
			wantRestart:  true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			shutdownCalled := false
			restartCalled := false
			shutdown := test.shutdown
			if shutdown != nil {
				shutdown = func() error {
					shutdownCalled = true
					return test.shutdown()
				}
			}
			restart := func() error {
				restartCalled = true
				return test.restart()
			}
			started, retryable, err := restartRecoveredWith(shutdown, restart, test.retryable)
			if started != test.wantStarted || retryable != test.wantRetryable || !errors.Is(err, test.wantError) {
				t.Fatalf("restart result = (%t, %t, %v), want (%t, %t, %v)", started, retryable, err, test.wantStarted, test.wantRetryable, test.wantError)
			}
			if shutdownCalled != test.wantShutdown || restartCalled != test.wantRestart {
				t.Fatalf("shutdown/restart called = %t/%t, want %t/%t", shutdownCalled, restartCalled, test.wantShutdown, test.wantRestart)
			}
		})
	}
}

func TestRecoveredWindowsServiceReturnsRestartStatusToSupervisor(t *testing.T) {
	shutdownCalled := false
	started, retryable, err := restartRecoveredWithSupervisor(func() error {
		shutdownCalled = true
		return nil
	})
	if !shutdownCalled || started || retryable || !errors.Is(err, ErrDatabaseRecoveryRestart) {
		t.Fatalf("supervisor handoff = shutdown:%t started:%t retryable:%t err:%v", shutdownCalled, started, retryable, err)
	}
}
