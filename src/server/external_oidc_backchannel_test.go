package server

import (
	"testing"
	"time"
)

func TestOIDCBackchannelLogoutAudienceAndReplay(t *testing.T) {
	if !oidcLogoutAudienceContains("client-a", "client-a") {
		t.Fatal("single audience was not accepted")
	}
	if !oidcLogoutAudienceContains([]any{"other", "client-a"}, "client-a") {
		t.Fatal("matching audience in array was not accepted")
	}
	if oidcLogoutAudienceContains([]any{"other"}, "client-a") {
		t.Fatal("unmatched audience was accepted")
	}
	key := "test-provider:test-jti"
	if oidcBackchannelReplaySeen(key, time.Now()) {
		t.Fatal("new token was marked as a replay")
	}
	oidcBackchannelRemember(key, time.Now().Add(time.Minute))
	if !oidcBackchannelReplaySeen(key, time.Now()) {
		t.Fatal("remembered token was not marked as a replay")
	}
	if oidcBackchannelReplaySeen(key, time.Now().Add(2*time.Minute)) {
		t.Fatal("expired replay entry remained active")
	}
}
