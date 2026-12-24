//go:build windows

package main

import (
	"context"
	"testing"

	"golang.org/x/sys/windows/svc"
)

func TestWindowsServiceStopCancelsServerContext(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 1)
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	statuses := make(chan svc.Status, 3)
	service := &windowsServerService{run: func(ctx context.Context, _ []string) int {
		<-ctx.Done()
		return 0
	}}
	specific, code := service.Execute(nil, requests, statuses)
	if specific || code != 0 {
		t.Fatalf("service stop result = specific:%t code:%d", specific, code)
	}
	for _, state := range []svc.State{svc.StartPending, svc.Running, svc.StopPending} {
		if status := <-statuses; status.State != state {
			t.Fatalf("reported state = %v, want %v", status.State, state)
		}
	}
}

func TestWindowsServiceReturnsFailedRestartCodeToSCM(t *testing.T) {
	statuses := make(chan svc.Status, 2)
	service := &windowsServerService{run: func(context.Context, []string) int { return 75 }}
	specific, code := service.Execute(nil, make(chan svc.ChangeRequest), statuses)
	if !specific || code != 75 {
		t.Fatalf("service restart result = specific:%t code:%d, want service-specific code 75", specific, code)
	}
	if status := <-statuses; status.State != svc.StartPending {
		t.Fatalf("first service state = %v, want start pending", status.State)
	}
	if status := <-statuses; status.State != svc.Running {
		t.Fatalf("second service state = %v, want running", status.State)
	}
}
