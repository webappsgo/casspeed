package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"golang.org/x/net/publicsuffix"
)

type trustedProxyContextKey struct{}
type originalPeerContextKey struct{}
type requestBaseURLContextKey struct{}
type learnedDomainsContextKey struct{}

type learnedOriginSample struct {
	host       string
	observedAt time.Time
}

type trustedProxyDNSResult struct {
	addresses []net.IP
	expiresAt time.Time
}

var trustedProxyDNSCache = struct {
	sync.RWMutex
	entries map[string]trustedProxyDNSResult
}{entries: make(map[string]trustedProxyDNSResult)}

var publicIPCache = struct {
	sync.RWMutex
	loaded bool
	ipv4   string
	ipv6   string
}{}

var invalidDomainWarning sync.Once

var ipLookupServices = []string{
	"http://ifcfg.us",
	"http://ifconfig.co",
	"http://ifconfig.me/ip",
	"http://api.ipify.org",
	"http://icanhazip.com",
	"http://checkip.amazonaws.com",
}

const maxLearnedOriginSamples = 10000

func trustedProxyMiddleware(config config.TrustedProxyConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := context.WithValue(r.Context(), trustedProxyContextKey{}, config)
			ctx = context.WithValue(ctx, originalPeerContextKey{}, r.RemoteAddr)
			r = r.WithContext(ctx)
			if !isOverlayRequest(r) && isTrustedProxy(r) {
				clientIP := resolveClientIP(r, config)
				if clientIP == "" {
					clientIP = peerIP(r.RemoteAddr)
				}
				if clientIP != "" {
					r.RemoteAddr = clientIP
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (s *Server) learnProxyOrigins(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isTrustedProxy(r) && s.urlDetectionLearningEnabled() {
			rawHost := firstHeaderValue(r.Header.Get("X-Forwarded-Host"))
			if rawHost == "" {
				rawHost = r.Host
			}
			host, port, validHost := parseRequestHost(rawHost)
			domains := requestDomains()
			if validHost && (len(domains) == 0 || domainAllowed(host, domains)) {
				scheme := trustedProxyRequestScheme(r)
				if scheme != "" {
					schemeHost := host
					if port != "" && (port != "80" || scheme != "http") && (port != "443" || scheme != "https") {
						schemeHost = net.JoinHostPort(host, port)
					} else if port == "" && strings.Contains(host, ":") && net.ParseIP(host) != nil {
						schemeHost = "[" + host + "]"
					}
					origin := formatOrigin(scheme, schemeHost)
					liveReload := s.learnedOriginsLiveReloadEnabled()
					now := time.Now().UTC()
					s.originMutex.Lock()
					if s.learnedOrigins == nil {
						s.learnedOrigins = make(map[string]struct{})
					}
					_, existed := s.learnedOrigins[origin]
					if liveReload {
						s.learnedOrigins[origin] = struct{}{}
					}
					s.learnedProxyScheme = scheme
					s.learnedOriginSamples = append(s.learnedOriginSamples, learnedOriginSample{host: strings.ToLower(host), observedAt: now})
					s.pruneLearnedOriginSamplesLocked(now)
					s.originMutex.Unlock()
					if !existed && s.urlDetectionLogChangesEnabled() && s.Logger != nil && s.Logger.Server != nil {
						s.Logger.Server.Printf("trusted proxy learned origin %s", origin)
					}
					if persisted, ok := s.Store.(store.LearnedOriginSchemeStore); ok {
						ctx, cancel := context.WithTimeout(r.Context(), time.Second)
						if err := persisted.ObserveLearnedOriginScheme(ctx, strings.ToLower(schemeHost), scheme, now); err != nil && s.Logger != nil && s.Logger.Error != nil {
							s.Logger.Error.Printf("persist trusted-proxy learned origin failed")
						}
						cancel()
					} else if persisted, ok := s.Store.(store.LearnedOriginStore); ok {
						ctx, cancel := context.WithTimeout(r.Context(), time.Second)
						if err := persisted.ObserveLearnedOrigin(ctx, strings.ToLower(schemeHost), time.Now().UTC()); err != nil && s.Logger != nil && s.Logger.Error != nil {
							s.Logger.Error.Printf("persist trusted-proxy learned origin failed")
						}
						cancel()
					}
				}
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), learnedDomainsContextKey{}, s.learnedDomainPatterns()))
		next.ServeHTTP(w, r)
	})
}

func (s *Server) pruneLearnedOriginSamplesLocked(now time.Time) {
	window := 5 * time.Minute
	s.configMu.RLock()
	if s.Config != nil {
		if parsed, err := time.ParseDuration(strings.TrimSpace(s.Config.Server.URLDetection.SampleWindow)); err == nil && parsed > 0 {
			window = parsed
		}
	}
	s.configMu.RUnlock()
	cutoff := now.Add(-window)
	kept := s.learnedOriginSamples[:0]
	for _, sample := range s.learnedOriginSamples {
		if sample.observedAt.After(cutoff) {
			kept = append(kept, sample)
		}
	}
	if len(kept) > maxLearnedOriginSamples {
		sort.Slice(kept, func(i, j int) bool {
			return kept[i].observedAt.Before(kept[j].observedAt)
		})
		kept = kept[len(kept)-maxLearnedOriginSamples:]
	}
	s.learnedOriginSamples = kept
}

func (s *Server) learnedDomainPatterns() []string {
	if !s.urlDetectionLearningEnabled() || !s.learnedOriginsLiveReloadEnabled() {
		return nil
	}
	now := time.Now().UTC()
	s.originMutex.Lock()
	s.pruneLearnedOriginSamplesLocked(now)
	wildcard := s.inferredLearnedWildcardLocked()
	s.originMutex.Unlock()
	if wildcard == "" {
		return nil
	}
	return []string{wildcard}
}

func (s *Server) inferredLearnedWildcardLocked() string {
	minimum := 3
	s.configMu.RLock()
	if s.Config != nil && s.Config.Server.URLDetection.MinSamples > 0 {
		minimum = s.Config.Server.URLDetection.MinSamples
	}
	s.configMu.RUnlock()
	if len(s.learnedOriginSamples) < minimum {
		return ""
	}
	type pattern struct {
		count int
		hosts map[string]struct{}
	}
	patterns := make(map[string]*pattern)
	for _, sample := range s.learnedOriginSamples {
		base, err := publicsuffix.EffectiveTLDPlusOne(sample.host)
		if err != nil || net.ParseIP(sample.host) != nil {
			continue
		}
		entry := patterns[base]
		if entry == nil {
			entry = &pattern{hosts: make(map[string]struct{})}
			patterns[base] = entry
		}
		entry.count++
		entry.hosts[sample.host] = struct{}{}
	}
	bestBase := ""
	bestCount := 0
	for base, entry := range patterns {
		if entry.count >= minimum && len(entry.hosts) >= 2 && (entry.count > bestCount || entry.count == bestCount && base < bestBase) {
			bestBase, bestCount = base, entry.count
		}
	}
	if bestBase == "" {
		return ""
	}
	return "*." + bestBase
}

func (s *Server) urlDetectionLearningEnabled() bool {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.Config != nil && s.Config.Server.URLDetection.Learning
}

func (s *Server) learnedOriginsLiveReloadEnabled() bool {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.Config != nil && s.Config.Server.URLDetection.LiveReload
}

func (s *Server) urlDetectionLogChangesEnabled() bool {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	return s.Config != nil && s.Config.Server.URLDetection.LogChanges
}

func (s *Server) loadLearnedProxyOrigins() {
	persisted, ok := s.Store.(store.LearnedOriginSchemeStore)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	records, err := persisted.ListLearnedOriginRecords(ctx)
	cancel()
	if err != nil {
		return
	}
	s.originMutex.Lock()
	if s.learnedOrigins == nil {
		s.learnedOrigins = make(map[string]struct{})
	}
	latest := time.Time{}
	for _, record := range records {
		origin := formatOrigin(record.Scheme, record.Host)
		if origin != "" {
			s.learnedOrigins[origin] = struct{}{}
		}
		if record.ObservedAt.After(latest) {
			s.learnedProxyScheme = record.Scheme
			latest = record.ObservedAt
		}
		s.learnedOriginSamples = append(s.learnedOriginSamples, learnedOriginSample{host: strings.ToLower(record.Host), observedAt: record.ObservedAt})
	}
	s.pruneLearnedOriginSamplesLocked(time.Now().UTC())
	s.originMutex.Unlock()
}

func (s *Server) learnedOriginList() []string {
	s.originMutex.RLock()
	origins := make([]string, 0, len(s.learnedOrigins))
	for origin := range s.learnedOrigins {
		origins = append(origins, origin)
	}
	s.originMutex.RUnlock()
	if !s.learnedOriginsLiveReloadEnabled() {
		return uniqueOrigins(origins)
	}
	if persisted, ok := s.Store.(store.LearnedOriginSchemeStore); ok {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		records, err := persisted.ListLearnedOriginRecords(ctx)
		cancel()
		if err == nil {
			for _, record := range records {
				origins = append(origins, formatOrigin(record.Scheme, record.Host))
			}
		}
	} else if persisted, ok := s.Store.(store.LearnedOriginStore); ok {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		hosts, err := persisted.ListLearnedOrigins(ctx)
		cancel()
		if err == nil {
			for _, host := range hosts {
				origins = append(origins, "https://"+host)
			}
		}
	}
	return uniqueOrigins(origins)
}

func uniqueOrigins(origins []string) []string {
	seen := make(map[string]struct{}, len(origins))
	unique := origins[:0]
	for _, origin := range origins {
		if _, exists := seen[origin]; exists {
			continue
		}
		seen[origin] = struct{}{}
		unique = append(unique, origin)
	}
	origins = unique
	sort.Strings(origins)
	return origins
}

func trustedProxyRequestScheme(r *http.Request) string {
	for _, candidate := range []string{firstHeaderValue(r.Header.Get("X-Forwarded-Proto")), firstHeaderValue(r.Header.Get("X-Forwarded-Ssl")), firstHeaderValue(r.Header.Get("X-Url-Scheme"))} {
		switch strings.ToLower(candidate) {
		case "https", "on":
			return "https"
		case "http", "off":
			return "http"
		}
	}
	return ""
}

func formatOrigin(scheme, host string) string {
	if scheme != "http" && scheme != "https" || host == "" {
		return ""
	}
	return scheme + "://" + host
}

func (s *Server) schemeWithoutRequest() string {
	s.configMu.RLock()
	if s.Config != nil {
		if origin, err := config.NormalizePublicOrigin(s.Config.Server.PublicOrigin); err == nil && origin != "" {
			s.configMu.RUnlock()
			return strings.SplitN(origin, ":", 2)[0]
		}
		if serverServesHTTPS(s.Config) {
			s.configMu.RUnlock()
			return "https"
		}
	}
	s.configMu.RUnlock()
	s.originMutex.RLock()
	scheme := s.learnedProxyScheme
	s.originMutex.RUnlock()
	if s.learnedOriginsLiveReloadEnabled() {
		if persisted, ok := s.Store.(store.LearnedOriginSchemeStore); ok {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			records, err := persisted.ListLearnedOriginRecords(ctx)
			cancel()
			latest := time.Time{}
			if err == nil {
				for _, record := range records {
					if (record.Scheme == "http" || record.Scheme == "https") && record.ObservedAt.After(latest) {
						scheme = record.Scheme
						latest = record.ObservedAt
					}
				}
			}
		}
	}
	if scheme == "" {
		return "http"
	}
	return scheme
}

func serverServesHTTPS(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Server.SSL.Enabled {
		return true
	}
	parts := strings.Split(strings.TrimSpace(fmt.Sprint(cfg.Server.Port)), ",")
	for _, part := range parts {
		port, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && port == 443 {
			return true
		}
	}
	return len(parts) == 2
}

func (s *Server) BuildPublicURL(path string) string {
	if s == nil {
		return ""
	}
	s.configMu.RLock()
	var cfg *config.Config
	if s.Config != nil {
		copy := *s.Config
		cfg = &copy
	}
	s.configMu.RUnlock()
	if cfg == nil {
		return ""
	}
	origin, err := config.NormalizePublicOrigin(cfg.Server.PublicOrigin)
	if err != nil {
		return ""
	}
	if origin == "" {
		for _, domain := range requestDomains() {
			if strings.HasPrefix(domain, "*.") {
				continue
			}
			scheme := s.schemeWithoutRequest()
			learnedOrigin := false
			for _, learned := range s.learnedOriginList() {
				parsed, parseErr := url.Parse(learned)
				if parseErr == nil && strings.EqualFold(parsed.Scheme, scheme) && strings.EqualFold(parsed.Hostname(), domain) {
					origin = learned
					learnedOrigin = true
					break
				}
			}
			if origin == "" {
				origin = formatOrigin(scheme, domain)
			}
			if origin != "" {
				if port := s.listenerPort(cfg, scheme); port != "" && !learnedOrigin {
					parsed, _ := url.Parse(origin)
					if parsed != nil && parsed.Port() == "" {
						origin = strings.TrimRight(origin, "/") + ":" + port
					}
				}
				break
			}
		}
	}
	if origin == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	prefix := strings.TrimSpace(cfg.Server.BaseURL)
	if prefix != "" && prefix != "/" {
		path = strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
	}
	return strings.TrimRight(origin, "/") + path
}

func (s *Server) ownOriginAllowed(candidate string) bool {
	parsed, err := url.Parse(candidate)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	for _, origin := range s.ownOriginList() {
		if strings.EqualFold(origin, candidate) {
			return true
		}
	}
	return false
}

func (s *Server) sameOwnOriginPageRequest(r *http.Request) bool {
	value := strings.TrimSpace(r.Header.Get("Origin"))
	if value == "" {
		value = strings.TrimSpace(r.Header.Get("Referer"))
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil {
		return false
	}
	return s.ownOriginAllowed(parsed.Scheme + "://" + parsed.Host)
}

func (s *Server) ownOriginList() []string {
	if s == nil {
		return nil
	}
	s.configMu.RLock()
	var cfg *config.Config
	if s.Config != nil {
		copy := *s.Config
		cfg = &copy
	}
	s.configMu.RUnlock()
	if cfg == nil {
		return nil
	}
	var hosts []string
	if configured, err := config.NormalizePublicOrigin(cfg.Server.PublicOrigin); err == nil && configured != "" {
		hosts = append(hosts, configured)
	}
	domains := requestDomains()
	schemes := listenerSchemes(cfg)
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			continue
		}
		for _, scheme := range schemes {
			host := domain
			if port := s.listenerPort(cfg, scheme); port != "" {
				host = net.JoinHostPort(host, port)
			}
			hosts = append(hosts, formatOrigin(scheme, host))
		}
	}
	hosts = append(hosts, s.learnedOriginList()...)
	if cfg.Server.Tor.Expose {
		state := s.currentTorState()
		if state.Hostname != "" {
			hosts = append(hosts, "http://"+state.Hostname)
		}
	}
	if host := s.exposedI2PAddress(); host != "" {
		hosts = append(hosts, "http://"+host)
	}
	if len(domains) == 0 && strings.TrimSpace(cfg.Server.PublicOrigin) == "" {
		self := []string{"localhost", "127.0.0.1", "::1", mustHostname(), os.Getenv("HOSTNAME")}
		if interfaces, err := net.Interfaces(); err == nil {
			for _, networkInterface := range interfaces {
				addresses, addressErr := networkInterface.Addrs()
				if addressErr != nil {
					continue
				}
				for _, address := range addresses {
					if parsed, err := netip.ParsePrefix(address.String()); err == nil {
						self = append(self, parsed.Addr().String())
					}
				}
			}
		}
		for _, value := range self {
			host, _, ok := parseRequestHost(value)
			if !ok {
				continue
			}
			for _, scheme := range schemes {
				port := s.listenerPort(cfg, scheme)
				if port != "" {
					hosts = append(hosts, formatOrigin(scheme, net.JoinHostPort(host, port)))
				} else if strings.Contains(host, ":") && net.ParseIP(host) != nil {
					hosts = append(hosts, formatOrigin(scheme, "["+host+"]"))
				} else {
					hosts = append(hosts, formatOrigin(scheme, host))
				}
			}
		}
	}
	seen := make(map[string]struct{}, len(hosts))
	unique := hosts[:0]
	for _, host := range hosts {
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	return unique
}

func listenerSchemes(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	if cfg.Server.SSL.Enabled {
		return []string{"https"}
	}
	parts := strings.Split(strings.TrimSpace(fmt.Sprint(cfg.Server.Port)), ",")
	if len(parts) == 2 {
		return []string{"http", "https"}
	}
	if len(parts) == 1 && strings.TrimSpace(parts[0]) == "443" {
		return []string{"https"}
	}
	return []string{"http"}
}

func configuredListenerPort(cfg *config.Config, scheme string) string {
	if cfg == nil {
		return ""
	}
	parts := strings.Split(strings.TrimSpace(fmt.Sprint(cfg.Server.Port)), ",")
	if len(parts) == 1 && parts[0] == "" {
		return ""
	}
	index := 0
	if scheme == "https" && len(parts) == 2 {
		index = 1
	}
	if index >= len(parts) {
		return ""
	}
	port, err := strconv.Atoi(strings.TrimSpace(parts[index]))
	if err != nil || port < 1 || port > 65535 || scheme == "http" && port == 80 || scheme == "https" && port == 443 {
		return ""
	}
	return strconv.Itoa(port)
}

func (s *Server) listenerPort(cfg *config.Config, scheme string) string {
	if port := configuredListenerPort(cfg, scheme); port != "" {
		return port
	}
	if s == nil {
		return ""
	}
	s.listenerMu.Lock()
	listener := s.HTTP
	if scheme == "https" {
		listener = s.HTTPS
	}
	address := ""
	if listener != nil {
		address = listener.Addr
	}
	s.listenerMu.Unlock()
	_, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return ""
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 || scheme == "http" && port == 80 || scheme == "https" && port == 443 {
		return ""
	}
	return strconv.Itoa(port)
}

// BuildURL resolves an absolute request URL using only validated host data and trusted proxy headers.
func BuildURL(r *http.Request, path string) string {
	overlay := isOverlayRequest(r)
	trusted := !overlay && isTrustedProxy(r)
	domains := requestDomains()
	if learned, ok := r.Context().Value(learnedDomainsContextKey{}).([]string); ok {
		domains = append(domains, learned...)
	}
	hostValue := ""
	port := ""
	if overlay {
		if candidate, candidatePort, ok := parseRequestHost(r.Host); ok {
			hostValue, port = candidate, candidatePort
		}
	} else if trusted {
		for _, header := range []string{"X-Forwarded-Host", "X-Real-Host", "X-Original-Host"} {
			if candidate, candidatePort, ok := parseRequestHost(firstHeaderValue(r.Header.Get(header))); ok {
				hostValue, port = candidate, candidatePort
				break
			}
		}
	}
	if hostValue == "" {
		if candidate, candidatePort, ok := parseRequestHost(r.Host); ok && (len(domains) == 0 || domainAllowed(candidate, domains)) {
			hostValue, port = candidate, candidatePort
		}
	}
	if hostValue == "" {
		for _, domain := range domains {
			if candidate, _, ok := parseRequestHost(domain); ok {
				hostValue = candidate
				break
			}
		}
	}
	if hostValue == "" {
		for _, candidate := range []string{hostOnly(mustHostname()), hostOnly(os.Getenv("HOSTNAME"))} {
			if host, _, ok := parseRequestHost(candidate); ok {
				hostValue = host
				break
			}
		}
	}
	if hostValue == "" {
		hostValue = firstPublicIP()
	}
	if hostValue == "" || strings.EqualFold(hostValue, "localhost") {
		return ""
	}

	scheme := "http"
	proxySchemeSet := overlay
	if trusted {
		if reported := trustedProxyRequestScheme(r); reported != "" {
			scheme = reported
			proxySchemeSet = true
		}
	}
	if !proxySchemeSet {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	if trusted {
		if forwardedPort := firstHeaderValue(r.Header.Get("X-Forwarded-Port")); validPort(forwardedPort) {
			port = forwardedPort
		}
	}
	if port == "80" && scheme == "http" || port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" {
		hostValue = net.JoinHostPort(hostValue, port)
	} else if strings.Contains(hostValue, ":") && net.ParseIP(hostValue) != nil {
		hostValue = "[" + hostValue + "]"
	}

	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	prefix := ""
	if trusted {
		prefix = firstHeaderValue(r.Header.Get("X-Forwarded-Prefix"))
		if prefix == "" {
			prefix = firstHeaderValue(r.Header.Get("X-Forwarded-Path"))
		}
		if prefix == "" {
			prefix = firstHeaderValue(r.Header.Get("X-Script-Name"))
		}
	}
	if prefix == "" || !validBasePath(prefix) || prefix == "/" {
		prefix, _ = r.Context().Value(requestBaseURLContextKey{}).(string)
	}
	if validBasePath(prefix) && prefix != "/" {
		path = strings.TrimRight(prefix, "/") + "/" + strings.TrimLeft(path, "/")
	}
	return (&url.URL{Scheme: scheme, Host: hostValue, Path: path}).String()
}

func (s *Server) baseURLMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := ""
		if isTrustedProxy(r) {
			for _, header := range []string{"X-Forwarded-Prefix", "X-Forwarded-Path", "X-Script-Name"} {
				candidate := firstHeaderValue(r.Header.Get(header))
				if validBasePath(candidate) && candidate != "/" {
					prefix = strings.TrimRight(candidate, "/")
					break
				}
			}
		}
		if prefix == "" {
			s.configMu.RLock()
			if s.Config != nil {
				prefix = strings.TrimRight(strings.TrimSpace(s.Config.Server.BaseURL), "/")
			}
			s.configMu.RUnlock()
		}
		if prefix == "/" {
			prefix = ""
		}
		ctx := context.WithValue(r.Context(), requestBaseURLContextKey{}, prefix)
		r = r.WithContext(ctx)
		if prefix != "" {
			if r.URL.Path == prefix {
				r.URL.Path = "/"
				r.URL.RawPath = ""
			} else if strings.HasPrefix(r.URL.Path, prefix+"/") {
				r.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
				r.URL.RawPath = ""
			}
		}
		next.ServeHTTP(w, r)
	})
}

func firstPublicIP() string {
	ipv4, ipv6 := currentPublicIPAddresses()
	if ipv4 != "" {
		return ipv4
	}
	return ipv6
}

func refreshPublicIPAddresses() (string, string) {
	var ipv4, ipv6 string
	for _, network := range []string{"tcp4", "tcp6"} {
		for _, endpoint := range ipLookupServices {
			if ip := fetchIP(endpoint, network); ip != nil {
				if network == "tcp4" {
					ipv4 = ip.String()
				} else {
					ipv6 = ip.String()
				}
				break
			}
		}
	}
	if ipv6 == "" {
		if addresses, err := net.InterfaceAddrs(); err == nil {
			_, ipv6 = findPublicIPAddresses(addresses)
		}
	}
	publicIPCache.Lock()
	publicIPCache.loaded = true
	publicIPCache.ipv4, publicIPCache.ipv6 = ipv4, ipv6
	publicIPCache.Unlock()
	return ipv4, ipv6
}

func fetchIP(endpoint, network string) net.IP {
	if network != "tcp4" && network != "tcp6" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true,
	}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	response, err := client.Do(request)
	if err != nil {
		return nil
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 128))
	if err != nil {
		return nil
	}
	ip := net.ParseIP(strings.TrimSpace(string(body)))
	address, ok := netip.AddrFromSlice(ip)
	if !ok || !isPublicUnicastAddress(address) || (network == "tcp4") != (ip.To4() != nil) {
		return nil
	}
	return ip
}

func currentPublicIPAddresses() (string, string) {
	publicIPCache.RLock()
	loaded := publicIPCache.loaded
	ipv4, ipv6 := publicIPCache.ipv4, publicIPCache.ipv6
	publicIPCache.RUnlock()
	if !loaded {
		return refreshPublicIPAddresses()
	}
	return ipv4, ipv6
}

func findPublicIPAddresses(addresses []net.Addr) (string, string) {
	var ipv4, ipv6 string
	for _, address := range addresses {
		var ip net.IP
		switch value := address.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		address, ok := netip.AddrFromSlice(ip)
		if ip == nil || !ok || !isPublicUnicastAddress(address) {
			continue
		}
		if ip.To4() != nil && ipv4 == "" {
			ipv4 = ip.To4().String()
		} else if ip.To4() == nil && ipv6 == "" {
			ipv6 = ip.String()
		}
	}
	return ipv4, ipv6
}

func buildRequestURL(r *http.Request, path string) string {
	return BuildURL(r, path)
}

func isTrustedProxy(r *http.Request) bool {
	if isOverlayRequest(r) {
		return false
	}
	remoteAddr, ok := r.Context().Value(originalPeerContextKey{}).(string)
	if !ok || remoteAddr == "" {
		remoteAddr = r.RemoteAddr
	}
	return isTrustedPeerAddress(remoteAddr, trustedProxyConfig(r))
}

func trustedProxyConfig(r *http.Request) config.TrustedProxyConfig {
	proxyConfig, _ := r.Context().Value(trustedProxyContextKey{}).(config.TrustedProxyConfig)
	return proxyConfig
}

func isTrustedPeerAddress(remoteAddr string, proxyConfig config.TrustedProxyConfig) bool {
	remoteHost, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		remoteHost = remoteAddr
	}
	ip := net.ParseIP(strings.Trim(remoteHost, "[]"))
	if ip == nil {
		return false
	}
	return isTrustedIP(ip, proxyConfig)
}

func isTrustedIP(ip net.IP, proxyConfig config.TrustedProxyConfig) bool {
	if listenerIP := net.ParseIP(strings.Trim(proxyConfig.ListenAddress, "[]")); listenerIP != nil && listenerIP.To4() != nil {
		_, listenerSubnet, _ := net.ParseCIDR(listenerIP.String() + "/24")
		if listenerSubnet != nil && listenerSubnet.Contains(ip) {
			return true
		}
	}
	for _, cidr := range trustedPrivateNetworks {
		if cidr.Contains(ip) {
			return true
		}
	}
	for _, entry := range proxyConfig.Additional {
		entry = strings.TrimSpace(entry)
		if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return true
		}
		if _, network, parseErr := net.ParseCIDR(entry); parseErr == nil && network.Contains(ip) {
			return true
		}
		if validHostname(strings.ToLower(strings.TrimSuffix(entry, "."))) && trustedProxyDNSContains(entry, ip) {
			return true
		}
	}
	return false
}

func trustedProxyDNSContains(hostname string, ip net.IP) bool {
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	now := time.Now()
	trustedProxyDNSCache.RLock()
	cached, found := trustedProxyDNSCache.entries[hostname]
	trustedProxyDNSCache.RUnlock()
	if !found || !now.Before(cached.expiresAt) {
		cached = resolveTrustedProxyDNS(hostname, now)
	}
	for _, address := range cached.addresses {
		if address.Equal(ip) {
			return true
		}
	}
	return false
}

func refreshTrustedProxyDNS(proxyConfig config.TrustedProxyConfig) {
	for _, entry := range proxyConfig.Additional {
		entry = strings.TrimSpace(entry)
		if net.ParseIP(entry) == nil {
			if _, _, err := net.ParseCIDR(entry); err != nil && validHostname(strings.ToLower(strings.TrimSuffix(entry, "."))) {
				resolveTrustedProxyDNS(entry, time.Now())
			}
		}
	}
}

func resolveTrustedProxyDNS(hostname string, now time.Time) trustedProxyDNSResult {
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	addresses, err := net.DefaultResolver.LookupIP(ctx, "ip", hostname)
	cancel()
	if err != nil {
		addresses = nil
	}
	result := trustedProxyDNSResult{addresses: addresses, expiresAt: now.Add(5 * time.Minute)}
	trustedProxyDNSCache.Lock()
	trustedProxyDNSCache.entries[hostname] = result
	trustedProxyDNSCache.Unlock()
	return result
}

func resolveClientIP(r *http.Request, proxyConfig config.TrustedProxyConfig) string {
	header := strings.TrimSpace(proxyConfig.ClientIPHeader)
	if header == "" || strings.EqualFold(header, "auto") {
		for _, name := range []string{"X-Forwarded-For", "Forwarded", "CF-Connecting-IP", "True-Client-IP", "X-Real-IP", "X-Client-IP"} {
			if ip := clientIPFromHeader(r.Header.Get(name), name, proxyConfig); ip != "" {
				return ip
			}
		}
		return peerIP(r.RemoteAddr)
	}
	return clientIPFromHeader(r.Header.Get(header), header, proxyConfig)
}

func clientIPFromHeader(value, header string, proxyConfig config.TrustedProxyConfig) string {
	if value == "" {
		return ""
	}
	parts := strings.Split(value, ",")
	if strings.EqualFold(header, "Forwarded") {
		parts = nil
		for _, item := range strings.Split(value, ",") {
			for _, pair := range strings.Split(item, ";") {
				key, raw, found := strings.Cut(strings.TrimSpace(pair), "=")
				if found && strings.EqualFold(key, "for") {
					parts = append(parts, strings.Trim(raw, "\""))
				}
			}
		}
	}
	for index := len(parts) - 1; index >= 0; index-- {
		ip := parseForwardedIP(parts[index])
		if ip == nil {
			continue
		}
		if !isTrustedIP(ip, proxyConfig) {
			return ip.String()
		}
	}
	if len(parts) > 0 {
		if ip := parseForwardedIP(parts[0]); ip != nil {
			return ip.String()
		}
	}
	return ""
}

func parseForwardedIP(value string) net.IP {
	value = strings.TrimSpace(value)
	if ip := net.ParseIP(strings.Trim(value, "[]")); ip != nil {
		return ip
	}
	host, _, err := net.SplitHostPort(value)
	if err == nil {
		return net.ParseIP(strings.Trim(host, "[]"))
	}
	return nil
}

func peerIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.String()
	}
	return ""
}

var trustedPrivateNetworks = func() []*net.IPNet {
	entries := []string{"127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10"}
	networks := make([]*net.IPNet, 0, len(entries))
	for _, entry := range entries {
		_, network, _ := net.ParseCIDR(entry)
		networks = append(networks, network)
	}
	return networks
}()

func requestDomains() []string {
	var domains []string
	for _, raw := range strings.Split(os.Getenv("DOMAIN"), ",") {
		entry := normalizeDomainEntry(raw)
		if strings.HasPrefix(entry, "*.") && validHostname(strings.TrimPrefix(entry, "*.")) {
			domains = append(domains, strings.ToLower(entry))
		} else if host, _, ok := parseRequestHost(entry); ok {
			domains = append(domains, host)
		} else if strings.TrimSpace(raw) != "" {
			invalidDomainWarning.Do(func() { log.Printf("WARN: invalid DOMAIN entries were ignored") })
		}
	}
	if len(domains) >= 2 {
		base := ""
		sameBase := true
		for _, domain := range domains {
			if strings.HasPrefix(domain, "*.") || net.ParseIP(domain) != nil {
				sameBase = false
				break
			}
			root, err := publicsuffix.EffectiveTLDPlusOne(domain)
			if err != nil {
				sameBase = false
				break
			}
			if base == "" {
				base = root
			} else if !strings.EqualFold(base, root) {
				sameBase = false
				break
			}
		}
		wildcard := "*." + base
		if sameBase && base != "" && !containsString(domains, wildcard) {
			domains = append(domains, wildcard)
		}
	}
	return domains
}

func normalizeDomainEntry(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	wildcard := strings.HasPrefix(value, "*.")
	if wildcard {
		value = strings.TrimPrefix(value, "*")
	}
	if strings.HasPrefix(strings.ToLower(value), "http://") || strings.HasPrefix(strings.ToLower(value), "https://") {
		parsed, err := url.Parse(value)
		if err != nil || strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https" || parsed.User != nil {
			return ""
		}
		value = parsed.Host
	} else if slash := strings.IndexAny(value, "/?#"); slash >= 0 {
		value = value[:slash]
	}
	wildcard = wildcard || strings.HasPrefix(value, "*.")
	if wildcard && !strings.HasPrefix(value, "*.") {
		value = "*." + strings.TrimPrefix(value, ".")
	}
	if strings.HasPrefix(value, "*.") {
		host := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(value, "*."), "."))
		if validHostname(host) {
			return "*." + host
		}
		return ""
	}
	host, _, ok := parseRequestHost(value)
	if !ok {
		return ""
	}
	return host
}

func containsString(values []string, candidate string) bool {
	for _, value := range values {
		if strings.EqualFold(value, candidate) {
			return true
		}
	}
	return false
}

func domainAllowed(host string, domains []string) bool {
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			if strings.HasSuffix(host, strings.TrimPrefix(domain, "*")) {
				return true
			}
		} else if strings.EqualFold(host, domain) {
			return true
		}
	}
	return false
}

func parseRequestHost(value string) (string, string, bool) {
	value = strings.TrimSpace(value)
	if value == "" || strings.ContainsAny(value, "\r\n/\\@ \t") {
		return "", "", false
	}
	parsed, err := url.Parse("//" + value)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !validHostname(host) {
		return "", "", false
	}
	port := parsed.Port()
	if port != "" && !validPort(port) {
		return "", "", false
	}
	return host, port, true
}

func validHostname(host string) bool {
	if net.ParseIP(host) != nil {
		return true
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func validPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port > 0 && port <= 65535
}

func validBasePath(value string) bool {
	if value == "" {
		return true
	}
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "?#\\\r\n") {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." || segment == "." {
			return false
		}
	}
	return true
}

func firstHeaderValue(value string) string {
	value, _, _ = strings.Cut(value, ",")
	return strings.TrimSpace(value)
}

func hostOnly(value string) string {
	if host, _, ok := parseRequestHost(value); ok {
		return host
	}
	return ""
}

func mustHostname() string {
	hostname, err := os.Hostname()
	if err != nil {
		return ""
	}
	return hostname
}
