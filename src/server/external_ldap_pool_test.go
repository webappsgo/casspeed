package server

import (
	"context"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-ldap/ldap/v3"
)

func TestLDAPPoolLimitsBoundConnectionsAndIdleReuse(t *testing.T) {
	maxConns, maxIdle := ldapPoolLimits(config.LDAPPoolConfig{MaxConns: 4, MaxIdle: 9})
	if maxConns != 4 || maxIdle != 4 {
		t.Fatalf("ldapPoolLimits() = (%d, %d), want (4, 4)", maxConns, maxIdle)
	}
	maxConns, maxIdle = ldapPoolLimits(config.LDAPPoolConfig{})
	if maxConns != defaultLDAPPoolMaxConns || maxIdle != 0 {
		t.Fatalf("ldapPoolLimits() defaults = (%d, %d)", maxConns, maxIdle)
	}
	_, maxIdle = ldapPoolLimits(config.LDAPPoolConfig{MaxConns: 2, MaxIdle: 0})
	if maxIdle != 0 {
		t.Fatalf("zero max_idle = %d, want no idle connections", maxIdle)
	}
}

func TestLDAPPoolSignatureChangesWithTransportAndCredentials(t *testing.T) {
	provider := config.LDAPProviderConfig{
		Name: "corp", Server: "ldaps://directory.example.test:636", BindDN: "cn=readonly,dc=example,dc=test",
		BindPassword: "first-password", TLSMode: "ldaps", TLSVerify: true,
	}
	first, err := ldapPoolSignature(provider)
	if err != nil {
		t.Fatalf("ldapPoolSignature() error = %v", err)
	}
	provider.BindPassword = "rotated-password"
	second, err := ldapPoolSignature(provider)
	if err != nil {
		t.Fatalf("ldapPoolSignature() after password change error = %v", err)
	}
	if first == second || first == provider.BindPassword || second == provider.BindPassword {
		t.Fatal("pool signature did not invalidate on password rotation or exposed the password")
	}
	provider.BindPassword = "rotated-password"
	provider.TLSMode = "starttls"
	third, err := ldapPoolSignature(provider)
	if err != nil {
		t.Fatalf("ldapPoolSignature() after TLS change error = %v", err)
	}
	if second == third {
		t.Fatal("pool signature did not invalidate on transport changes")
	}
}

func TestLDAPPoolAcquireWaitsAtConnectionLimit(t *testing.T) {
	pool := &ldapServicePool{
		maxConns: 1, total: 1, active: make(map[*ldap.Conn]struct{}),
		notify: make(chan struct{}, 1), done: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := pool.acquire(ctx); err != context.Canceled {
		t.Fatalf("acquire() error = %v, want context canceled while pool is full", err)
	}
}

func TestLDAPPoolCloseWakesBlockedAcquisitions(t *testing.T) {
	pool := &ldapServicePool{
		maxConns: 1, total: 1, active: make(map[*ldap.Conn]struct{}),
		notify: make(chan struct{}, 1), done: make(chan struct{}),
	}
	result := make(chan error, 1)
	go func() {
		_, err := pool.acquire(context.Background())
		result <- err
	}()
	if err := pool.close(); err != nil {
		t.Fatalf("close() error = %v", err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("acquire() succeeded after the pool was closed")
		}
	case <-time.After(time.Second):
		t.Fatal("close() did not wake a blocked acquisition")
	}
}

func TestLDAPPoolManagerInvalidatesNamedPool(t *testing.T) {
	manager := newLDAPServicePoolManager(nil)
	pool := &ldapServicePool{
		maxConns: 1, maxIdle: 1, active: make(map[*ldap.Conn]struct{}),
		notify: make(chan struct{}, 1),
	}
	manager.pools["corp"] = pool
	if err := manager.Invalidate("corp"); err != nil {
		t.Fatalf("Invalidate() returned an error: %v", err)
	}
	if !pool.closed {
		t.Fatal("Invalidate() left the stale pool open")
	}
	if _, exists := manager.pools["corp"]; exists {
		t.Fatal("Invalidate() left the pool registered")
	}
}
