//go:build !windows

package svcmgr

import "testing"

func TestIsWindowsServiceReturnsFalseOnOtherPlatforms(t *testing.T) {
	isService, err := IsWindowsService()
	if err != nil {
		t.Fatalf("IsWindowsService() error = %v", err)
	}
	if isService {
		t.Fatal("IsWindowsService() = true on a non-Windows platform")
	}
}
