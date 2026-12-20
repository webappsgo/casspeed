package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

const (
	keyserverMaxAttempts = 8
	keyserverMaxBackoff  = 6 * time.Hour
)

var keyserverHostPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

var keyserverNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}

type keyserverRecord struct {
	Attempts    int        `json:"attempts"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Permanent   bool       `json:"permanent,omitempty"`
}

type keyserverState map[string]map[string]keyserverRecord

// PublishKey submits the active public key and records each host's durable retry state.
func (m *SecurityKeypairManager) PublishKey(ctx context.Context, hosts []string, now time.Time) error {
	m.publishMu.Lock()
	defer m.publishMu.Unlock()
	publicKey, metadata, err := m.PublicKey(ctx)
	if err != nil {
		return fmt.Errorf("load public key for publishing: %w", err)
	}
	if metadata == nil || metadata.Revoked || len(hosts) == 0 {
		return nil
	}
	statePath := filepath.Join(m.configDir, "keyservers.state")
	state, err := readKeyserverState(statePath)
	if err != nil {
		return err
	}
	if state[metadata.Fingerprint] == nil {
		state[metadata.Fingerprint] = make(map[string]keyserverRecord)
	}
	var failures []error
	changed := false
	for _, rawHost := range hosts {
		host := strings.ToLower(strings.TrimSpace(rawHost))
		if !keyserverHostPattern.MatchString(host) || strings.Contains(host, "..") {
			failures = append(failures, fmt.Errorf("invalid keyserver host %q", rawHost))
			continue
		}
		record := state[metadata.Fingerprint][host]
		if record.PublishedAt != nil || record.Permanent || record.Attempts >= keyserverMaxAttempts || record.NextAttempt != nil && now.Before(*record.NextAttempt) {
			continue
		}
		record.Attempts++
		publisher := m.keyserverPublisher
		if publisher == nil {
			publisher = publishOpenPGPKey
		}
		status, publishErr := publisher(ctx, host, publicKey)
		if publishErr == nil && status == http.StatusOK {
			publishedAt := now.UTC()
			record.PublishedAt = &publishedAt
			record.NextAttempt = nil
			record.LastError = ""
		} else {
			record.LastError = fmt.Sprintf("keyserver returned HTTP %d", status)
			if status >= 300 && status < 400 || status >= 200 && status < 300 && status != http.StatusOK || status >= 400 && status < 500 && status != http.StatusTooManyRequests {
				record.Permanent = true
				record.NextAttempt = nil
			} else if record.Attempts < keyserverMaxAttempts {
				delay := keyserverRetryDelay(record.Attempts)
				next := now.UTC().Add(delay)
				record.NextAttempt = &next
			} else {
				record.NextAttempt = nil
			}
			if publishErr == nil {
				publishErr = fmt.Errorf("keyserver returned HTTP %d", status)
			}
			record.LastError = publishErr.Error()
			failures = append(failures, fmt.Errorf("publish key to %s: %w", host, publishErr))
		}
		state[metadata.Fingerprint][host] = record
		changed = true
		if err := writeKeyserverState(statePath, state); err != nil {
			return err
		}
	}
	if changed {
		if err := savePublishedKeyserverMetadata(ctx, m, metadata, state[metadata.Fingerprint]); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func keyserverRetryDelay(attempt int) time.Duration {
	if attempt <= 1 {
		return time.Minute
	}
	if attempt >= 10 {
		return keyserverMaxBackoff
	}
	delay := time.Minute << (attempt - 1)
	if delay > keyserverMaxBackoff {
		return keyserverMaxBackoff
	}
	return delay
}

func savePublishedKeyserverMetadata(ctx context.Context, manager *SecurityKeypairManager, metadata *store.SecurityKeypairMetadata, records map[string]keyserverRecord) error {
	type publishedKeyserver struct {
		Host        string    `json:"host"`
		PublishedAt time.Time `json:"published_at"`
	}
	entries := make([]publishedKeyserver, 0, len(records))
	for host, record := range records {
		if record.PublishedAt != nil {
			entries = append(entries, publishedKeyserver{Host: host, PublishedAt: record.PublishedAt.UTC()})
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Host < entries[j].Host })
	data, err := json.Marshal(entries)
	if err != nil {
		return fmt.Errorf("encode published keyserver metadata: %w", err)
	}
	metadata.KeyserversPublished = string(data)
	if err := manager.store.SaveSecurityKeypairMetadata(ctx, *metadata); err != nil {
		return fmt.Errorf("save published keyserver metadata: %w", err)
	}
	return nil
}

func (s *Server) configuredKeyservers() []string {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	if s.Config == nil {
		return nil
	}
	return append([]string(nil), s.Config.Web.Security.Keyservers...)
}

func readKeyserverState(path string) (keyserverState, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(keyserverState), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read keyserver state: %w", err)
	}
	var state keyserverState
	if err := json.Unmarshal(data, &state); err != nil || state == nil {
		return nil, errors.New("keyserver state is invalid")
	}
	return state, nil
}

func writeKeyserverState(path string, state keyserverState) error {
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("encode keyserver state: %w", err)
	}
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("create keyserver state directory: %w", err)
	}
	temporary, err := os.CreateTemp(directory, ".keyservers-*.tmp")
	if err != nil {
		return fmt.Errorf("create keyserver state file: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure keyserver state file: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write keyserver state: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync keyserver state: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close keyserver state: %w", err)
	}
	if err := os.Rename(temporaryPath, path); err != nil {
		return fmt.Errorf("install keyserver state: %w", err)
	}
	return nil
}

func publishOpenPGPKey(ctx context.Context, host string, publicKey []byte) (int, error) {
	var endpoint string
	var contentType string
	var body io.Reader
	if host == "keys.openpgp.org" {
		endpoint = "https://keys.openpgp.org/vks/v1/upload"
		payload, err := json.Marshal(map[string]string{"keytext": string(publicKey)})
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(payload)
		contentType = "application/json"
	} else {
		endpoint = "https://" + host + "/pks/add"
		body = strings.NewReader(url.Values{"keytext": {string(publicKey)}}.Encode())
		contentType = "application/x-www-form-urlencoded"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return 0, err
	}
	request.Header.Set("Content-Type", contentType)
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: keyserverTransport()}
	defer client.CloseIdleConnections()
	response, err := client.Do(request)
	if err != nil {
		return 0, err
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 64*1024))
	if err != nil {
		return response.StatusCode, err
	}
	if host == "keys.openpgp.org" && response.StatusCode == http.StatusOK {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		fingerprint, fingerprintErr := PGPFingerprint(publicKey)
		if err := json.Unmarshal(responseBody, &result); err != nil || fingerprintErr != nil || !strings.EqualFold(result.Fingerprint, fingerprint) || result.Status == "" {
			return response.StatusCode, errors.New("VKS returned an invalid success response")
		}
	}
	return response.StatusCode, nil
}

func keyserverTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok || !isPublicUnicastAddress(ip) {
				return nil, errors.New("keyserver resolved to a non-public address")
			}
		}
		var lastErr error
		for _, address := range addresses {
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), port))
			if err == nil {
				return connection, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errors.New("keyserver host has no addresses")
		}
		return nil, lastErr
	}}
}

func isPublicUnicastAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	for _, prefix := range keyserverNonPublicPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
