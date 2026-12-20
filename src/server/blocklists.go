package server

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const fireholBlocklistURL = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"

var errBlocklistUpdateThrottled = errors.New("blocklist update was throttled")

var blocklistCache sync.Map

var blocklistUpdateLocks sync.Map

var blocklistUpdateAttempts = struct {
	sync.Mutex
	times map[string]time.Time
}{times: make(map[string]time.Time)}

var validBlocklistSourceID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

var blockedRequestCount = struct {
	sync.Mutex
	day   string
	count int
}{}

func recordBlockedRequest(now time.Time) int {
	blockedRequestCount.Lock()
	defer blockedRequestCount.Unlock()
	day := now.UTC().Format("2006-01-02")
	if blockedRequestCount.day != day {
		blockedRequestCount.day = day
		blockedRequestCount.count = 0
	}
	blockedRequestCount.count++
	return blockedRequestCount.count
}

func blockedRequestsToday() int {
	blockedRequestCount.Lock()
	defer blockedRequestCount.Unlock()
	if blockedRequestCount.day != time.Now().UTC().Format("2006-01-02") {
		return 0
	}
	return blockedRequestCount.count
}

var protectedBlocklistRanges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
}

type blocklistSnapshot struct {
	modified   time.Time
	sourceType string
	ips        []netip.Prefix
	domains    []string
}

func normalizeBlocklistDomain(raw string) (string, error) {
	raw = strings.TrimSpace(strings.ToLower(strings.TrimSuffix(raw, ".")))
	wildcard := strings.HasPrefix(raw, "*.")
	if wildcard {
		raw = strings.TrimPrefix(raw, "*.")
	}
	ascii, err := idna.Lookup.ToASCII(raw)
	if err != nil || ascii == "" || strings.ContainsAny(ascii, "/:@") {
		return "", fmt.Errorf("invalid domain")
	}
	if _, err := netip.ParseAddr(ascii); err != nil {
		if suffix, _ := publicsuffix.PublicSuffix(ascii); suffix == ascii && wildcard {
			return "", fmt.Errorf("wildcard public suffix is not allowed")
		}
	} else {
		return "", fmt.Errorf("domain source entries cannot be IP literals")
	}
	if wildcard {
		return "*." + ascii, nil
	}
	return ascii, nil
}

func parseBlocklistDocument(reader io.Reader, sourceType string, trusted ...netip.Prefix) ([]string, int, error) {
	return parseBlocklistDocumentFormat(reader, sourceType, "auto", trusted...)
}

func parseBlocklistDocumentFormat(reader io.Reader, sourceType, format string, trusted ...netip.Prefix) ([]string, int, error) {
	limited := &io.LimitedReader{R: reader, N: (50 << 20) + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	entries := make([]string, 0)
	skipped := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		lineFormat := format
		if lineFormat == "" || lineFormat == "auto" {
			lineFormat = "plain"
			if sourceType == "ip" {
				if len(fields) > 1 {
					if _, err := netip.ParseAddr(fields[0]); err == nil {
						lineFormat = "hosts"
					}
				} else if _, err := netip.ParsePrefix(fields[0]); err == nil {
					lineFormat = "cidr"
				}
			}
		}
		if lineFormat == "hosts" {
			if sourceType != "ip" || len(fields) < 2 {
				skipped++
				continue
			}
			line = fields[0]
		} else {
			line = fields[0]
		}
		if sourceType == "ip" {
			prefix, err := netip.ParsePrefix(line)
			if err == nil {
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked()
				if prefix.Bits() > prefix.Addr().BitLen() || overlapsProtectedBlocklistRange(prefix, trusted) {
					skipped++
					continue
				}
				entries = append(entries, prefix.String())
				continue
			}
			if lineFormat == "cidr" {
				skipped++
				continue
			}
			address, err := netip.ParseAddr(line)
			if err == nil {
				address = address.Unmap()
				prefix = netip.PrefixFrom(address, address.BitLen())
				if overlapsProtectedBlocklistRange(prefix, trusted) {
					skipped++
					continue
				}
				entries = append(entries, prefix.String())
				continue
			}
		} else {
			domain, err := normalizeBlocklistDomain(line)
			if err == nil {
				entries = append(entries, domain)
				continue
			}
		}
		skipped++
	}
	if err := scanner.Err(); err != nil {
		return nil, skipped, err
	}
	if limited.N == 0 {
		return nil, skipped, errors.New("blocklist exceeds 50 MiB expanded limit")
	}
	if len(entries) == 0 {
		return nil, skipped, errors.New("blocklist contains no valid entries")
	}
	return entries, skipped, nil
}

func overlapsProtectedBlocklistRange(candidate netip.Prefix, additional []netip.Prefix) bool {
	protectedRanges := append(append([]netip.Prefix(nil), protectedBlocklistRanges...), additional...)
	for _, protected := range protectedRanges {
		if candidate.Addr().Is4() != protected.Addr().Is4() {
			continue
		}
		if candidate.Contains(protected.Addr()) || protected.Contains(candidate.Addr()) {
			return true
		}
	}
	return false
}

func (s *Server) blocklistTrustedPrefixes() []netip.Prefix {
	if s.Config == nil {
		return nil
	}
	s.configMu.RLock()
	proxyConfig := s.Config.Server.TrustedProxies
	s.configMu.RUnlock()
	var prefixes []netip.Prefix
	if address, err := netip.ParseAddr(strings.Trim(proxyConfig.ListenAddress, "[]")); err == nil {
		bits := 64
		if address.Is4() {
			bits = 24
		}
		prefixes = append(prefixes, netip.PrefixFrom(address, bits).Masked())
	}
	for _, entry := range proxyConfig.Additional {
		entry = strings.TrimSpace(entry)
		if address, err := netip.ParseAddr(entry); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(address.Unmap(), address.Unmap().BitLen()))
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		lookupContext, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		addresses, err := net.DefaultResolver.LookupNetIP(lookupContext, "ip", strings.TrimSuffix(entry, "."))
		cancel()
		if err == nil {
			for _, address := range addresses {
				address = address.Unmap()
				prefixes = append(prefixes, netip.PrefixFrom(address, address.BitLen()))
			}
		}
	}
	return prefixes
}

func (s *Server) blocklistDirectory() string {
	return filepath.Join(s.DataDir, "security", "blocklists")
}

func (s *Server) configuredBlocklistSources() []config.BlocklistSource {
	if s.Config == nil {
		return nil
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	sources := make([]config.BlocklistSource, 0, len(s.Config.Server.Security.Blocklists.ExtraSources)+1)
	sources = append(sources, config.BlocklistSource{ID: "firehol_level1", Type: "ip", URL: fireholBlocklistURL, Format: "plain", Enabled: true})
	for _, source := range s.Config.Server.Security.Blocklists.ExtraSources {
		if source.Enabled {
			sources = append(sources, source)
		}
	}
	return sources
}

func (s *Server) allBlocklistSources() []config.BlocklistSource {
	if s.Config == nil {
		return nil
	}
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	sources := []config.BlocklistSource{{ID: "firehol_level1", Type: "ip", URL: fireholBlocklistURL, Format: "plain", Enabled: true}}
	return append(sources, s.Config.Server.Security.Blocklists.ExtraSources...)
}

func (s *Server) updateBlocklists(ctx context.Context, only string) error {
	if s.Config == nil {
		return errors.New("server configuration is unavailable")
	}
	s.configMu.RLock()
	settings := s.Config.Server.Security.Blocklists
	s.configMu.RUnlock()
	if !settings.Enabled {
		return nil
	}
	if err := os.MkdirAll(s.blocklistDirectory(), 0700); err != nil {
		return err
	}
	if err := os.Chmod(s.blocklistDirectory(), 0700); err != nil {
		return err
	}
	client := blocklistHTTPClient()
	var failures []string
	updatedCount, throttledCount := 0, 0
	sources := s.configuredBlocklistSources()
	if only != "" {
		sources = s.allBlocklistSources()
	}
	for _, source := range sources {
		if only != "" && source.ID != only {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.updateBlocklistSource(ctx, client, source, false); errors.Is(err, errBlocklistUpdateThrottled) {
			throttledCount++
		} else if err != nil {
			failures = append(failures, source.ID+": "+err.Error())
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("blocklist update failed for %s: %v", source.ID, err)
			}
		} else {
			updatedCount++
		}
	}
	if only != "" {
		found := false
		for _, source := range s.allBlocklistSources() {
			if source.ID == only {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("blocklist source %q not found", only)
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("blocklist updates failed: %s", strings.Join(failures, "; "))
	}
	if throttledCount > 0 && updatedCount == 0 {
		return errBlocklistUpdateThrottled
	}
	return nil
}

func (s *Server) updateScheduledBlocklists(ctx context.Context) error {
	s.configMu.RLock()
	autoUpdate := s.Config != nil && s.Config.Server.Security.Blocklists.AutoUpdate
	s.configMu.RUnlock()
	if !autoUpdate {
		return nil
	}
	return s.updateBlocklists(ctx, "")
}

func (s *Server) updateBlocklistsWithResults(ctx context.Context, only string, force bool) ([]map[string]any, error) {
	if s.Config == nil {
		return nil, errors.New("server configuration is unavailable")
	}
	if only != "" {
		found := false
		for _, source := range s.allBlocklistSources() {
			if source.ID == only {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("blocklist source %q not found", only)
		}
	}
	s.configMu.RLock()
	enabled := s.Config.Server.Security.Blocklists.Enabled
	s.configMu.RUnlock()
	if !enabled {
		return []map[string]any{}, nil
	}
	sources := s.configuredBlocklistSources()
	if only != "" {
		sources = s.allBlocklistSources()
	}
	client := blocklistHTTPClient()
	results := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		if only != "" && source.ID != only {
			continue
		}
		if err := ctx.Err(); err != nil {
			return results, err
		}
		if err := s.updateBlocklistSource(ctx, client, source, force); errors.Is(err, errBlocklistUpdateThrottled) {
			results = append(results, map[string]any{"name": source.ID, "status": "skipped", "error_code": "UPDATE_THROTTLED", "message": "Update attempted within the last hour"})
			continue
		} else if err != nil {
			results = append(results, map[string]any{
				"name": source.ID, "status": "error", "error_code": "UPDATE_FAILED", "message": "Unable to update blocklist source",
			})
			continue
		}
		updatedAt := time.Now().UTC()
		if raw, err := os.ReadFile(filepath.Join(s.blocklistDirectory(), source.ID+".last_updated")); err == nil {
			if parsed, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(raw))); parseErr == nil {
				updatedAt = parsed
			}
		}
		results = append(results, map[string]any{"name": source.ID, "status": "updated", "updated_at": updatedAt})
	}
	return results, nil
}

func (s *Server) updateMissingBlocklists() {
	if strings.HasSuffix(os.Args[0], ".test") {
		return
	}
	s.configMu.RLock()
	enabled := s.Config != nil && s.Config.Server.Security.Blocklists.Enabled
	s.configMu.RUnlock()
	if !enabled {
		return
	}
	for _, source := range s.configuredBlocklistSources() {
		if _, err := os.Stat(filepath.Join(s.blocklistDirectory(), source.ID+".txt")); errors.Is(err, os.ErrNotExist) {
			if err := s.updateBlocklists(context.Background(), ""); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("initial blocklist download failed: %v", err)
			}
			return
		}
	}
}

func (s *Server) updateBlocklistSource(ctx context.Context, client *http.Client, source config.BlocklistSource, force bool) error {
	path := filepath.Join(s.blocklistDirectory(), source.ID+".txt")
	lockValue, _ := blocklistUpdateLocks.LoadOrStore(path, &sync.Mutex{})
	lock := lockValue.(*sync.Mutex)
	lock.Lock()
	defer lock.Unlock()
	blocklistUpdateAttempts.Lock()
	lastAttempt := blocklistUpdateAttempts.times[path]
	if !force && !lastAttempt.IsZero() && time.Since(lastAttempt) >= 0 && time.Since(lastAttempt) < time.Hour {
		blocklistUpdateAttempts.Unlock()
		return errBlocklistUpdateThrottled
	}
	blocklistUpdateAttempts.times[path] = time.Now().UTC()
	blocklistUpdateAttempts.Unlock()
	if !force {
		if raw, err := os.ReadFile(filepath.Join(s.blocklistDirectory(), source.ID+".last_updated")); err == nil {
			if updatedAt, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(raw))); parseErr == nil && time.Since(updatedAt) < time.Hour {
				return errBlocklistUpdateThrottled
			}
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream returned HTTP %d", response.StatusCode)
	}
	var body io.Reader = response.Body
	var compressed *gzip.Reader
	if strings.HasSuffix(strings.ToLower(request.URL.Path), ".gz") {
		compressed, err = gzip.NewReader(response.Body)
		if err != nil {
			return fmt.Errorf("open compressed blocklist: %w", err)
		}
		defer func() { _ = compressed.Close() }()
		body = compressed
	}
	entries, skipped, err := parseBlocklistDocumentFormat(body, source.Type, source.Format, s.blocklistTrustedPrefixes()...)
	if err != nil {
		return err
	}
	if err := writeAtomicBlocklist(path, strings.Join(entries, "\n")+"\n"); err != nil {
		return err
	}
	if err := writeAtomicBlocklist(filepath.Join(s.blocklistDirectory(), source.ID+".last_updated"), time.Now().UTC().Format(time.RFC3339)+"\n"); err != nil {
		return err
	}
	blocklistCache.Delete(path)
	if skipped > 0 && s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("blocklist %s skipped %d invalid or protected entries", source.ID, skipped)
	}
	return nil
}

func writeAtomicBlocklist(path, content string) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".blocklist-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := io.WriteString(file, content); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func (s *Server) blocklistIPMatch(ip netip.Addr) (string, bool, error) {
	sources, _, err := s.blocklistIPMatches(ip)
	if err != nil || len(sources) == 0 {
		return "", false, err
	}
	return sources[0], true, nil
}

func (s *Server) blocklistIPMatches(ip netip.Addr) ([]string, []string, error) {
	if s.Config == nil {
		return nil, nil, nil
	}
	s.configMu.RLock()
	enabled := s.Config.Server.Security.Blocklists.Enabled
	s.configMu.RUnlock()
	if !enabled {
		return nil, nil, nil
	}
	var sources, ranges []string
	for _, source := range s.configuredBlocklistSources() {
		if source.Type != "ip" {
			continue
		}
		path := filepath.Join(s.blocklistDirectory(), source.ID+".txt")
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		var snapshot blocklistSnapshot
		if cached, ok := blocklistCache.Load(path); ok {
			snapshot = cached.(blocklistSnapshot)
		}
		if !snapshot.modified.Equal(info.ModTime()) || snapshot.sourceType != source.Type {
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, nil, err
			}
			snapshot = blocklistSnapshot{modified: info.ModTime(), sourceType: source.Type}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if source.Type == "ip" {
					prefix, err := netip.ParsePrefix(line)
					if err == nil {
						snapshot.ips = append(snapshot.ips, prefix)
					}
				} else if domain, err := normalizeBlocklistDomain(line); err == nil {
					snapshot.domains = append(snapshot.domains, domain)
				}
			}
			blocklistCache.Store(path, snapshot)
		}
		for _, prefix := range snapshot.ips {
			if prefix.Contains(ip) {
				sources = append(sources, source.ID)
				ranges = append(ranges, prefix.String())
			}
		}
	}
	return sources, ranges, nil
}

func (s *Server) blocklistDomainMatch(r *http.Request) (string, bool, error) {
	if s.Config == nil {
		return "", false, nil
	}
	s.configMu.RLock()
	enabled := s.Config.Server.Security.Blocklists.Enabled
	s.configMu.RUnlock()
	if !enabled {
		return "", false, nil
	}
	candidates := requestBlocklistDomains(r)
	for _, source := range s.configuredBlocklistSources() {
		if source.Type != "domain" {
			continue
		}
		path := filepath.Join(s.blocklistDirectory(), source.ID+".txt")
		info, err := os.Stat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", false, err
		}
		var snapshot blocklistSnapshot
		if cached, ok := blocklistCache.Load(path); ok {
			snapshot = cached.(blocklistSnapshot)
		}
		if !snapshot.modified.Equal(info.ModTime()) || snapshot.sourceType != source.Type {
			data, err := os.ReadFile(path)
			if err != nil {
				return "", false, err
			}
			snapshot = blocklistSnapshot{modified: info.ModTime(), sourceType: source.Type}
			for _, line := range strings.Split(string(data), "\n") {
				if domain, err := normalizeBlocklistDomain(strings.TrimSpace(line)); err == nil {
					snapshot.domains = append(snapshot.domains, domain)
				}
			}
			blocklistCache.Store(path, snapshot)
		}
		for _, domain := range snapshot.domains {
			for _, candidate := range candidates {
				if domain == candidate || strings.HasPrefix(domain, "*.") && strings.HasSuffix(candidate, strings.TrimPrefix(domain, "*")) && candidate != strings.TrimPrefix(domain, "*.") {
					return source.ID, true, nil
				}
			}
		}
	}
	return "", false, nil
}

func requestBlocklistDomains(r *http.Request) []string {
	var values []string
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if parsed, err := url.Parse(origin); err == nil && parsed.Hostname() != "" {
		values = append(values, parsed.Hostname())
	}
	if r.Body == nil || r.ContentLength < 0 || r.ContentLength > 1<<20 || r.ContentLength == 0 {
		return normalizeDomainCandidates(values)
	}
	contentType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if contentType != "application/json" && contentType != "application/x-www-form-urlencoded" {
		return normalizeDomainCandidates(values)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil || len(body) > 1<<20 {
		return normalizeDomainCandidates(values)
	}
	if contentType == "application/x-www-form-urlencoded" {
		if form, err := url.ParseQuery(string(body)); err == nil {
			for key, items := range form {
				for _, item := range items {
					appendSubmittedDomain(&values, key, item)
				}
			}
		}
	} else {
		var payload any
		decoder := json.NewDecoder(bytes.NewReader(body))
		if decoder.Decode(&payload) == nil {
			collectSubmittedDomains(&values, payload)
		}
	}
	return normalizeDomainCandidates(values)
}

func collectSubmittedDomains(values *[]string, value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, nested := range typed {
			if text, ok := nested.(string); ok {
				appendSubmittedDomain(values, key, text)
			} else {
				collectSubmittedDomains(values, nested)
			}
		}
	case []any:
		for _, nested := range typed {
			collectSubmittedDomains(values, nested)
		}
	}
}

func appendSubmittedDomain(values *[]string, key, raw string) {
	key = strings.ToLower(strings.TrimSpace(key))
	if strings.Contains(key, "email") {
		if parsed, err := mail.ParseAddress(raw); err == nil {
			if at := strings.LastIndex(parsed.Address, "@"); at >= 0 {
				*values = append(*values, parsed.Address[at+1:])
			}
		}
	}
	if key == "url" || strings.HasSuffix(key, "_url") {
		if parsed, err := url.Parse(strings.TrimSpace(raw)); err == nil && parsed.Hostname() != "" {
			*values = append(*values, parsed.Hostname())
		}
	}
}

func normalizeDomainCandidates(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, err := netip.ParseAddr(strings.Trim(value, "[]")); err == nil {
			continue
		}
		domain, err := normalizeBlocklistDomain(value)
		if err == nil {
			result = append(result, domain)
		}
	}
	return result
}

func blocklistSourceStats(directory string, source config.BlocklistSource) map[string]any {
	path := filepath.Join(directory, source.ID+".txt")
	data, err := os.ReadFile(path)
	count := 0
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) != "" {
				count++
			}
		}
	}
	lastUpdated := ""
	if value, readErr := os.ReadFile(filepath.Join(directory, source.ID+".last_updated")); readErr == nil {
		lastUpdated = strings.TrimSpace(string(value))
	}
	status := "ready"
	if err != nil || lastUpdated == "" {
		status = "degraded"
	} else {
		if updated, parseErr := time.Parse(time.RFC3339, lastUpdated); parseErr != nil || time.Since(updated) > 72*time.Hour || updated.After(time.Now().UTC()) {
			status = "degraded"
		}
	}
	var fileSize int64
	if info, statErr := os.Stat(path); statErr == nil {
		fileSize = info.Size()
	}
	format := source.Format
	if format == "" {
		format = "auto"
	}
	return map[string]any{"name": source.ID, "id": source.ID, "type": source.Type, "format": format, "url": source.URL, "enabled": source.Enabled, "entries": count, "rule_count": count, "last_updated": lastUpdated, "last_error": "", "file_size": fileSize, "status": status}
}

func parseBlocklistURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Opaque != "" || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return errors.New("blocklist URL must use HTTPS")
	}
	return nil
}

func validateBlocklistURLTarget(ctx context.Context, raw string) error {
	if err := parseBlocklistURL(raw); err != nil {
		return err
	}
	parsed, _ := url.Parse(raw)
	if address, err := netip.ParseAddr(parsed.Hostname()); err == nil {
		if unsafeBlocklistAddress(address) {
			return errors.New("blocklist URL resolves to a prohibited address")
		}
		return nil
	}
	lookupContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(lookupContext, "ip", parsed.Hostname())
	if err != nil || len(addresses) == 0 {
		return errors.New("blocklist URL host could not be verified")
	}
	for _, address := range addresses {
		if unsafeBlocklistAddress(address) {
			return errors.New("blocklist URL resolves to a prohibited address")
		}
	}
	return nil
}

func unsafeBlocklistAddress(address netip.Addr) bool {
	if !address.IsValid() {
		return true
	}
	address = address.Unmap()
	if address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsUnspecified() || address.IsMulticast() {
		return true
	}
	return overlapsProtectedBlocklistRange(netip.PrefixFrom(address, address.BitLen()), nil)
}

func validBlocklistSource(source config.BlocklistSource) bool {
	return validBlocklistSourceID.MatchString(source.ID) && source.ID != "firehol_level1" &&
		(source.Type == "ip" || source.Type == "domain") && validBlocklistFormat(source.Type, source.Format) && parseBlocklistURL(source.URL) == nil
}

func validBlocklistFormat(sourceType, format string) bool {
	if format == "" {
		format = "auto"
	}
	if format != "auto" && format != "plain" && format != "cidr" && format != "hosts" {
		return false
	}
	return sourceType == "ip" || sourceType == "domain" && format != "cidr" && format != "hosts"
}

func decodeBlocklistPayload(w http.ResponseWriter, r *http.Request, limit int64, strict bool, value any) int {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if strict {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge
		}
		return http.StatusBadRequest
	}
	return 0
}

func writeBlocklistSuccess(w http.ResponseWriter, status int, data any) {
	writeUserJSON(w, status, map[string]any{"ok": true, "data": data})
}

func writeBlocklistError(w http.ResponseWriter, status int, code, message string) {
	writeUserJSON(w, status, map[string]any{"ok": false, "error": code, "message": message})
}

func writeBlocklistNoContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminBlocklistsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		settings := s.Config.Server.Security.Blocklists
		s.configMu.RUnlock()
		sources := []config.BlocklistSource{{ID: "firehol_level1", Type: "ip", URL: fireholBlocklistURL, Format: "plain", Enabled: true}}
		sources = append(sources, settings.ExtraSources...)
		stats := make([]map[string]any, 0, len(sources))
		total := 0
		for _, source := range sources {
			item := blocklistSourceStats(s.blocklistDirectory(), source)
			if count, ok := item["entries"].(int); ok {
				total += count
			}
			stats = append(stats, item)
		}
		writeBlocklistSuccess(w, http.StatusOK, map[string]any{"enabled": settings.Enabled, "action": settings.Action, "auto_update": settings.AutoUpdate, "reject_message": settings.RejectMessage, "log_blocked": settings.LogBlocked, "total_rules": total, "blocked_today": blockedRequestsToday(), "sources": stats})
	case http.MethodPatch:
		var input struct {
			Enabled       *bool   `json:"enabled"`
			AutoUpdate    *bool   `json:"auto_update"`
			Action        *string `json:"action"`
			RejectMessage *string `json:"reject_message"`
			LogBlocked    *bool   `json:"log_blocked"`
		}
		if status := decodeBlocklistPayload(w, r, 16<<10, true, &input); status != 0 {
			writeBlocklistError(w, status, "BAD_REQUEST", "Invalid blocklist settings")
			return
		}
		s.configMu.Lock()
		previous := s.Config.Server.Security.Blocklists
		updated := previous
		if input.Enabled != nil {
			updated.Enabled = *input.Enabled
		}
		if input.AutoUpdate != nil {
			updated.AutoUpdate = *input.AutoUpdate
		}
		if input.Action != nil {
			updated.Action = *input.Action
		}
		if input.RejectMessage != nil {
			updated.RejectMessage = *input.RejectMessage
		}
		if input.LogBlocked != nil {
			updated.LogBlocked = *input.LogBlocked
		}
		s.Config.Server.Security.Blocklists = updated
		if err := s.Config.Validate(); err != nil {
			s.Config.Server.Security.Blocklists = previous
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid blocklist settings")
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Security.Blocklists = previous
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to save blocklist settings")
			return
		}
		s.configMu.Unlock()
		writeBlocklistSuccess(w, http.StatusOK, map[string]any{"settings": updated})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeBlocklistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (s *Server) handleAdminBlocklistSourceAPI(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if r.Method == http.MethodPost {
		id = ""
	}
	if id == "firehol_level1" {
		writeBlocklistError(w, http.StatusForbidden, "FORBIDDEN", "The built-in blocklist source cannot be changed")
		return
	}
	if r.Method == http.MethodDelete {
		s.configMu.Lock()
		previous := append([]config.BlocklistSource(nil), s.Config.Server.Security.Blocklists.ExtraSources...)
		updated := make([]config.BlocklistSource, 0, len(previous))
		found := false
		for _, source := range previous {
			if source.ID == id {
				found = true
				continue
			}
			updated = append(updated, source)
		}
		if !found {
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusNotFound, "NOT_FOUND", "Blocklist source not found")
			return
		}
		s.Config.Server.Security.Blocklists.ExtraSources = updated
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Security.Blocklists.ExtraSources = previous
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to remove blocklist source")
			return
		}
		s.configMu.Unlock()
		writeBlocklistNoContent(w)
		return
	}
	var input struct {
		ID      json.RawMessage `json:"id"`
		Type    *string         `json:"type"`
		URL     *string         `json:"url"`
		Format  *string         `json:"format"`
		Enabled *bool           `json:"enabled"`
	}
	if status := decodeBlocklistPayload(w, r, 16<<10, true, &input); status != 0 {
		writeBlocklistError(w, status, "BAD_REQUEST", "Invalid blocklist source")
		return
	}
	var sourceID string
	if len(input.ID) > 0 {
		if err := json.Unmarshal(input.ID, &sourceID); err != nil {
			writeBlocklistError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Blocklist source id must be a string")
			return
		}
	}
	if r.Method == http.MethodPost && strings.TrimSpace(sourceID) == "" {
		writeBlocklistError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Blocklist source id is required")
		return
	}
	if r.Method == http.MethodPatch && len(input.ID) > 0 {
		writeBlocklistError(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "Blocklist source id is immutable")
		return
	}
	if input.URL != nil {
		validationContext, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		err := validateBlocklistURLTarget(validationContext, *input.URL)
		cancel()
		if err != nil {
			writeBlocklistError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Source URL is not a safe HTTPS destination")
			return
		}
	}
	s.configMu.Lock()
	previous := append([]config.BlocklistSource(nil), s.Config.Server.Security.Blocklists.ExtraSources...)
	updated := append([]config.BlocklistSource(nil), previous...)
	source := config.BlocklistSource{Format: "auto", Enabled: r.Method == http.MethodPost}
	if len(input.ID) > 0 {
		source.ID = strings.TrimSpace(sourceID)
	}
	if input.Type != nil {
		source.Type = *input.Type
	}
	if input.URL != nil {
		source.URL = *input.URL
	}
	if input.Format != nil {
		source.Format = *input.Format
	}
	if input.Enabled != nil {
		source.Enabled = *input.Enabled
	}
	if r.Method == http.MethodPost {
		for _, source := range updated {
			if source.ID == strings.TrimSpace(sourceID) {
				s.configMu.Unlock()
				writeBlocklistError(w, http.StatusConflict, "CONFLICT", "Blocklist source already exists")
				return
			}
		}
		updated = append(updated, source)
	} else if r.Method == http.MethodPatch {
		found := false
		for index := range updated {
			if updated[index].ID != id {
				continue
			}
			found = true
			if input.Type != nil {
				updated[index].Type = *input.Type
			}
			if input.URL != nil {
				updated[index].URL = *input.URL
			}
			if input.Format != nil {
				updated[index].Format = *input.Format
			}
			if input.Enabled != nil {
				updated[index].Enabled = *input.Enabled
			}
		}
		if !found {
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusNotFound, "NOT_FOUND", "Blocklist source not found")
			return
		}
		source.ID = id
		for _, current := range previous {
			if current.ID == id {
				if source.Type == "" {
					source.Type = current.Type
				}
				if source.URL == "" {
					source.URL = current.URL
				}
				if input.Format == nil {
					source.Format = current.Format
				}
				if input.Enabled == nil {
					source.Enabled = current.Enabled
				}
				break
			}
		}
	} else {
		s.configMu.Unlock()
		w.Header().Set("Allow", "POST, PATCH, DELETE")
		writeBlocklistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	for _, candidate := range updated {
		if candidate.ID == source.ID {
			source = candidate
			break
		}
	}
	if !validBlocklistSource(source) {
		s.configMu.Unlock()
		writeBlocklistError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Source requires a unique name, type ip/domain, and safe HTTPS URL")
		return
	}
	if r.Method == http.MethodPatch && (input.Type != nil || input.Format != nil) {
		cacheFile := filepath.Join(s.blocklistDirectory(), source.ID+".txt")
		if _, err := os.Stat(cacheFile); err == nil {
			cached, err := os.Open(cacheFile)
			if err != nil {
				s.configMu.Unlock()
				writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to validate cached blocklist")
				return
			}
			entries, skipped, parseErr := parseBlocklistDocumentFormat(cached, source.Type, source.Format)
			_ = cached.Close()
			if parseErr != nil || skipped != 0 || len(entries) == 0 {
				s.configMu.Unlock()
				writeBlocklistError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Cached entries do not match the requested source type or format")
				return
			}
		} else if !os.IsNotExist(err) {
			s.configMu.Unlock()
			writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to validate cached blocklist")
			return
		}
	}
	s.Config.Server.Security.Blocklists.ExtraSources = updated
	if err := s.Config.Validate(); err != nil {
		s.Config.Server.Security.Blocklists.ExtraSources = previous
		s.configMu.Unlock()
		writeBlocklistError(w, http.StatusBadRequest, "VALIDATION_FAILED", "Invalid blocklist source")
		return
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Security.Blocklists.ExtraSources = previous
		s.configMu.Unlock()
		writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to save blocklist source")
		return
	}
	s.configMu.Unlock()
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeBlocklistSuccess(w, status, map[string]any{"source": source})
}

func (s *Server) handleAdminBlocklistUpdateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeBlocklistError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed")
		return
	}
	var input struct {
		Force bool `json:"force"`
	}
	if r.ContentLength != 0 {
		if status := decodeBlocklistPayload(w, r, 16<<10, true, &input); status != 0 {
			writeBlocklistError(w, status, "BAD_REQUEST", "Invalid blocklist update request")
			return
		}
	}
	results, err := s.updateBlocklistsWithResults(r.Context(), chi.URLParam(r, "id"), input.Force)
	if err != nil {
		if strings.Contains(err.Error(), "not found") {
			writeBlocklistError(w, http.StatusNotFound, "NOT_FOUND", "Blocklist source not found")
			return
		}
		writeBlocklistError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "Unable to update blocklists")
		return
	}
	writeBlocklistSuccess(w, http.StatusOK, map[string]any{"started": true, "results": results})
}

func (s *Server) handleAdminBlocklistStatsAPI(w http.ResponseWriter, r *http.Request) {
	s.configMu.RLock()
	sources := append([]config.BlocklistSource(nil), s.Config.Server.Security.Blocklists.ExtraSources...)
	s.configMu.RUnlock()
	sources = append([]config.BlocklistSource{{ID: "firehol_level1", Type: "ip", URL: fireholBlocklistURL, Format: "plain", Enabled: true}}, sources...)
	stats := make([]map[string]any, 0, len(sources))
	total := 0
	for _, source := range sources {
		item := blocklistSourceStats(s.blocklistDirectory(), source)
		if count, ok := item["entries"].(int); ok {
			total += count
		}
		stats = append(stats, item)
	}
	active := 0
	var lastUpdated string
	for _, source := range sources {
		if source.Enabled {
			active++
		}
		if value, err := os.ReadFile(filepath.Join(s.blocklistDirectory(), source.ID+".last_updated")); err == nil {
			updated := strings.TrimSpace(string(value))
			if updated > lastUpdated {
				lastUpdated = updated
			}
		}
	}
	writeBlocklistSuccess(w, http.StatusOK, map[string]any{"total_sources": len(sources), "active_sources": active, "total_rules": total, "last_updated": lastUpdated, "blocked_today": blockedRequestsToday(), "sources": stats})
}

func (s *Server) handleAdminBlocklistCheckAPI(w http.ResponseWriter, r *http.Request) {
	address, err := netip.ParseAddr(strings.ReplaceAll(chi.URLParam(r, "ip"), "_", "/"))
	if err != nil {
		writeBlocklistError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid IP address")
		return
	}
	address = address.Unmap()
	sources, ranges, err := s.blocklistIPMatches(address)
	if err != nil {
		writeBlocklistError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "Blocklist data unavailable")
		return
	}
	var matchedRange string
	if len(ranges) != 0 {
		matchedRange = ranges[0]
	}
	writeBlocklistSuccess(w, http.StatusOK, map[string]any{"ip": address.String(), "blocked": len(sources) != 0, "source": firstString(sources), "matched_lists": sources, "matched_range": matchedRange})
}

func firstString(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
