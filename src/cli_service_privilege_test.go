package main

import "testing"

type processExitError struct {
	code int
}

func (e processExitError) Error() string { return "child process failed" }
func (e processExitError) ExitCode() int { return e.code }

func TestServiceEscalationExitCodePreservesChildStatus(t *testing.T) {
	if got := serviceEscalationExitCode(processExitError{code: 23}); got != 23 {
		t.Fatalf("serviceEscalationExitCode() = %d, want 23", got)
	}
	if got := serviceEscalationExitCode(processExitError{code: -1}); got != 77 {
		t.Fatalf("serviceEscalationExitCode() = %d, want fallback 77", got)
	}
}
