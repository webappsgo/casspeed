//go:build !windows

package svcmgr

import (
	"errors"
	"reflect"
	"testing"
)

func TestUnixEscalationOrderAndConsentOnlyFallback(t *testing.T) {
	tests := []struct {
		goos string
		want []string
	}{
		{goos: "linux", want: []string{"sudo", "doas", "pkexec"}},
		{goos: "darwin", want: []string{"sudo", "osascript"}},
		{goos: "openbsd", want: []string{"doas", "sudo"}},
	}
	for _, tt := range tests {
		if got := unixEscalationMethods(tt.goos); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("unixEscalationMethods(%q) = %v, want %v", tt.goos, got, tt.want)
		}
	}
	if !methodAllowedAfterConsent("linux", "su") || !methodAllowedAfterConsent("openbsd", "su") {
		t.Fatal("su is not available as the post-consent Unix fallback")
	}
	if methodAllowedAfterConsent("darwin", "su") || methodAllowedAfterConsent("linux", "sudo") {
		t.Fatal("an unsupported method was allowed as the post-consent fallback")
	}
}

func TestTryEscalationMethodsRetriesInOrderAndStopsOnSuccess(t *testing.T) {
	var called []string
	wantErr := errors.New("sudo denied")
	err := tryEscalationMethods([]string{"sudo", "doas", "pkexec"}, func(method string) error {
		called = append(called, method)
		if method == "sudo" {
			return wantErr
		}
		return nil
	})
	if err != nil {
		t.Fatalf("tryEscalationMethods() error = %v", err)
	}
	if want := []string{"sudo", "doas"}; !reflect.DeepEqual(called, want) {
		t.Fatalf("methods called = %v, want %v", called, want)
	}
}

func TestCanEscalateUnixUsesOnlyDetectedMethods(t *testing.T) {
	tests := []struct {
		name       string
		goos       string
		group      bool
		sudo       bool
		doas       bool
		doasExists bool
		pkexec     bool
		graphical  bool
		want       bool
	}{
		{name: "sudo group", goos: "linux", group: true, want: true},
		{name: "passwordless sudo", goos: "linux", sudo: true, want: true},
		{name: "permitted doas", goos: "openbsd", doas: true, doasExists: true, want: true},
		{name: "unpermitted doas", goos: "linux", doasExists: true},
		{name: "graphical pkexec", goos: "linux", pkexec: true, graphical: true, want: true},
		{name: "headless pkexec", goos: "linux", pkexec: true},
		{name: "su alone never qualifies", goos: "linux"},
		{name: "darwin admin group", goos: "darwin", group: true, want: true},
		{name: "darwin sudo", goos: "darwin", sudo: true, want: true},
		{name: "darwin ignores doas", goos: "darwin", doas: true, doasExists: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := canEscalateUnix(tt.goos, tt.group, tt.sudo, tt.doas, tt.doasExists, tt.pkexec, tt.graphical)
			if got != tt.want {
				t.Fatalf("canEscalateUnix() = %t, want %t", got, tt.want)
			}
		})
	}
}
