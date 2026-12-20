package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-ldap/ldap/v3"
)

const defaultLDAPPoolMaxConns = 10

type ldapPoolDialFunc func(context.Context, config.LDAPProviderConfig) (*ldap.Conn, error)

// LDAPServicePoolManager owns reusable service-bind connections by provider name.
type LDAPServicePoolManager struct {
	mu     sync.Mutex
	pools  map[string]*ldapServicePool
	dial   ldapPoolDialFunc
	closed bool
}

type ldapServicePool struct {
	mu        sync.Mutex
	openingWG sync.WaitGroup
	provider  config.LDAPProviderConfig
	signature string
	maxConns  int
	maxIdle   int
	total     int
	opening   int
	idle      []*ldap.Conn
	active    map[*ldap.Conn]struct{}
	notify    chan struct{}
	done      chan struct{}
	closeDone chan struct{}
	closeErr  error
	closed    bool
	dial      ldapPoolDialFunc
}

// LDAPServicePoolLease exclusively borrows one service-bound connection.
type LDAPServicePoolLease struct {
	pool     *ldapServicePool
	conn     *ldap.Conn
	released atomic.Bool
}

// NewLDAPServicePoolManager creates an LDAP service connection pool manager.
func NewLDAPServicePoolManager() *LDAPServicePoolManager {
	return newLDAPServicePoolManager(dialLDAPServiceConnection)
}

func newLDAPServicePoolManager(dial ldapPoolDialFunc) *LDAPServicePoolManager {
	if dial == nil {
		dial = dialLDAPServiceConnection
	}
	return &LDAPServicePoolManager{pools: make(map[string]*ldapServicePool), dial: dial}
}

// Acquire returns an exclusively borrowed connection authenticated as the configured service account.
func (m *LDAPServicePoolManager) Acquire(ctx context.Context, provider config.LDAPProviderConfig) (*LDAPServicePoolLease, error) {
	if provider.Name == "" {
		return nil, fmt.Errorf("LDAP provider name is required for connection pooling")
	}
	signature, err := ldapPoolSignature(provider)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, fmt.Errorf("LDAP service pool manager is closed")
	}
	pool := m.pools[provider.Name]
	if pool != nil && pool.signature != signature {
		delete(m.pools, provider.Name)
		if err := pool.close(); err != nil {
			m.mu.Unlock()
			return nil, fmt.Errorf("close stale LDAP provider pool: %w", err)
		}
		pool = nil
	}
	if pool == nil {
		maxConns, maxIdle := ldapPoolLimits(provider.Pool)
		pool = &ldapServicePool{
			provider: provider, signature: signature, maxConns: maxConns, maxIdle: maxIdle,
			active: make(map[*ldap.Conn]struct{}), notify: make(chan struct{}, 1), done: make(chan struct{}), closeDone: make(chan struct{}), dial: m.dial,
		}
		m.pools[provider.Name] = pool
	}
	m.mu.Unlock()
	return pool.acquire(ctx)
}

// Invalidate closes all pooled connections for a provider, including borrowed ones.
func (m *LDAPServicePoolManager) Invalidate(providerName string) error {
	m.mu.Lock()
	pool := m.pools[providerName]
	delete(m.pools, providerName)
	m.mu.Unlock()
	if pool != nil {
		return pool.close()
	}
	return nil
}

// Close shuts down every pool and prevents new acquisitions.
func (m *LDAPServicePoolManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	pools := make([]*ldapServicePool, 0, len(m.pools))
	for _, pool := range m.pools {
		pools = append(pools, pool)
	}
	m.pools = make(map[string]*ldapServicePool)
	m.mu.Unlock()

	var errs []error
	for _, pool := range pools {
		if err := pool.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Conn returns the borrowed connection. It is valid only until Release.
func (l *LDAPServicePoolLease) Conn() *ldap.Conn {
	if l == nil || l.released.Load() {
		return nil
	}
	return l.conn
}

// Release returns the connection to the pool after restoring its service-account bind.
// Set broken when an LDAP operation reported a network or protocol error.
func (l *LDAPServicePoolLease) Release(broken bool) error {
	if l == nil || !l.released.CompareAndSwap(false, true) {
		return nil
	}
	pool := l.pool
	conn := l.conn
	if !broken {
		var err error
		if pool.provider.BindDN != "" {
			err = conn.Bind(pool.provider.BindDN, pool.provider.BindPassword)
		} else {
			err = conn.UnauthenticatedBind("")
		}
		if err != nil {
			broken = true
			if !ldapIsNetworkFailure(err) {
				backoff, _ := ldapDuration(pool.provider.BindFailureBackoff, 30*time.Second)
				recordLDAPServiceFailure(ldapFailureKey(pool.provider.Name, pool.provider.BindDN, pool.provider.BindPassword), time.Now(), backoff)
			}
		}
	}
	closeConnection := broken
	pool.mu.Lock()
	if _, borrowed := pool.active[conn]; !borrowed {
		closeConnection = true
	} else {
		delete(pool.active, conn)
		if pool.closed || closeConnection || len(pool.idle) >= pool.maxIdle {
			pool.total--
			closeConnection = true
		} else {
			pool.idle = append(pool.idle, conn)
		}
	}
	pool.signalLocked()
	pool.mu.Unlock()
	if closeConnection {
		return conn.Close()
	}
	return nil
}

func (p *ldapServicePool) acquire(ctx context.Context) (*LDAPServicePoolLease, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, fmt.Errorf("LDAP service pool is closed")
		}
		idleCount := len(p.idle)
		if idleCount > 0 {
			conn := p.idle[idleCount-1]
			p.idle = p.idle[:idleCount-1]
			p.active[conn] = struct{}{}
			p.mu.Unlock()
			return &LDAPServicePoolLease{pool: p, conn: conn}, nil
		}
		if p.total < p.maxConns {
			p.total++
			p.opening++
			p.openingWG.Add(1)
			p.mu.Unlock()
			conn, err := p.dial(ctx, p.provider)
			if err != nil {
				p.mu.Lock()
				if !p.closed {
					p.opening--
					p.total--
				}
				p.signalLocked()
				p.mu.Unlock()
				p.openingWG.Done()
				return nil, err
			}
			p.mu.Lock()
			if p.closed {
				p.signalLocked()
				p.mu.Unlock()
				_ = conn.Close()
				p.openingWG.Done()
				return nil, fmt.Errorf("LDAP service pool was invalidated during connection setup")
			}
			p.opening--
			p.active[conn] = struct{}{}
			p.mu.Unlock()
			p.openingWG.Done()
			return &LDAPServicePoolLease{pool: p, conn: conn}, nil
		}
		notify := p.notify
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-notify:
		case <-p.done:
		}
	}
}

func (p *ldapServicePool) close() error {
	p.mu.Lock()
	if p.closed {
		closeDone := p.closeDone
		p.mu.Unlock()
		if closeDone != nil {
			<-closeDone
		}
		p.mu.Lock()
		err := p.closeErr
		p.mu.Unlock()
		return err
	}
	p.closed = true
	connections := append([]*ldap.Conn(nil), p.idle...)
	for conn := range p.active {
		connections = append(connections, conn)
	}
	p.idle = nil
	p.active = make(map[*ldap.Conn]struct{})
	p.total = 0
	p.opening = 0
	if p.done != nil {
		close(p.done)
	}
	p.signalLocked()
	p.mu.Unlock()
	var errs []error
	for _, conn := range connections {
		if err := conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	p.openingWG.Wait()
	err := errors.Join(errs...)
	p.mu.Lock()
	p.closeErr = err
	if p.closeDone != nil {
		close(p.closeDone)
	}
	p.mu.Unlock()
	return err
}

func (p *ldapServicePool) signalLocked() {
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

func ldapPoolLimits(cfg config.LDAPPoolConfig) (maxConns, maxIdle int) {
	maxConns = cfg.MaxConns
	if maxConns <= 0 {
		maxConns = defaultLDAPPoolMaxConns
	}
	maxIdle = cfg.MaxIdle
	if maxIdle < 0 {
		maxIdle = 0
	}
	if maxIdle > maxConns {
		maxIdle = maxConns
	}
	return maxConns, maxIdle
}

func ldapPoolSignature(provider config.LDAPProviderConfig) (string, error) {
	material := struct {
		Server, BindDN, BindPassword, TLSMode, ConnectTimeout, RequestTimeout, BindFailureBackoff string
		TLSVerify                                                                                 bool
		Pool                                                                                      config.LDAPPoolConfig
		FailoverServers                                                                           []string
	}{
		Server: provider.Server, BindDN: provider.BindDN, BindPassword: provider.BindPassword,
		TLSMode: provider.TLSMode, TLSVerify: provider.TLSVerify,
		ConnectTimeout: provider.ConnectTimeout, RequestTimeout: provider.RequestTimeout,
		BindFailureBackoff: provider.BindFailureBackoff,
		Pool:               provider.Pool, FailoverServers: append([]string(nil), provider.FailoverServers...),
	}
	encoded, err := json.Marshal(material)
	if err != nil {
		return "", fmt.Errorf("fingerprint LDAP pool settings: %w", err)
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func dialLDAPServiceConnection(ctx context.Context, provider config.LDAPProviderConfig) (*ldap.Conn, error) {
	serviceKey := ldapFailureKey(provider.Name, provider.BindDN, provider.BindPassword)
	if err := waitLDAPServiceBackoff(ctx, serviceKey); err != nil {
		return nil, err
	}
	connectTimeout, err := ldapDuration(provider.ConnectTimeout, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP connect timeout: %w", err)
	}
	requestTimeout, err := ldapDuration(provider.RequestTimeout, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP request timeout: %w", err)
	}
	backoff, err := ldapDuration(provider.BindFailureBackoff, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP service bind backoff: %w", err)
	}
	addresses := append([]string{provider.Server}, provider.FailoverServers...)
	var lastErr error
	for _, address := range addresses {
		retries := 0
		if provider.Pool.Reconnect {
			retries = 1
		}
		for attempt := 0; attempt <= retries; attempt++ {
			conn, dialErr := dialLDAP(ctx, address, provider.TLSMode, provider.TLSVerify, connectTimeout, requestTimeout)
			if dialErr != nil {
				lastErr = dialErr
				if ldapIsNetworkFailure(dialErr) && ctx.Err() == nil {
					continue
				}
				return nil, dialErr
			}
			conn.SetTimeout(requestTimeout)
			if provider.BindDN != "" {
				if bindErr := conn.Bind(provider.BindDN, provider.BindPassword); bindErr != nil {
					_ = conn.Close()
					lastErr = &ldapServiceBindError{err: bindErr}
					if ldapIsNetworkFailure(bindErr) && ctx.Err() == nil {
						continue
					}
					recordLDAPServiceFailure(serviceKey, time.Now(), backoff)
					return nil, lastErr
				}
			}
			clearLDAPFailure(ldapAuthFailures.services, serviceKey)
			return conn, nil
		}
	}
	return nil, lastErr
}
