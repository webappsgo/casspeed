package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/go-ldap/ldap/v3"
)

type externalLDAPIdentity struct {
	Username    string
	Email       string
	DisplayName string
	ExternalID  string
	DN          string
	Groups      []string
	Attributes  map[string][]string
}

type ldapServiceBindError struct{ err error }

func (e *ldapServiceBindError) Error() string { return "LDAP service bind failed" }
func (e *ldapServiceBindError) Unwrap() error { return e.err }

type ldapUserBindError struct{ err error }

func (e *ldapUserBindError) Error() string { return "LDAP user credentials are invalid" }
func (e *ldapUserBindError) Unwrap() error { return e.err }

type ldapBackoffError struct{ Until time.Time }

func (e *ldapBackoffError) Error() string { return "LDAP authentication is temporarily backed off" }

type ldapFailureRecord struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

var ldapAuthFailures = struct {
	sync.Mutex
	users    map[string]ldapFailureRecord
	services map[string]ldapFailureRecord
}{users: make(map[string]ldapFailureRecord), services: make(map[string]ldapFailureRecord)}

func authenticateLDAP(ctx context.Context, provider config.LDAPProviderConfig, username, password string) (*externalLDAPIdentity, error) {
	return authenticateLDAPWithPool(ctx, provider, username, password, nil)
}

func authenticateLDAPWithPool(ctx context.Context, provider config.LDAPProviderConfig, username, password string, pools *LDAPServicePoolManager) (*externalLDAPIdentity, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, fmt.Errorf("LDAP username and password are required")
	}
	userKey := ldapFailureKey(provider.Name, strings.ToLower(username))
	if err := waitLDAPUserBackoff(ctx, userKey); err != nil {
		return nil, err
	}
	serviceKey := ldapFailureKey(provider.Name, provider.BindDN, provider.BindPassword)
	if err := waitLDAPServiceBackoff(ctx, serviceKey); err != nil {
		return nil, err
	}
	serviceBackoff, err := ldapDuration(provider.BindFailureBackoff, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP service bind backoff: %w", err)
	}
	if provider.UserFilter == "" || provider.BaseDN == "" || provider.Server == "" {
		return nil, fmt.Errorf("LDAP provider is missing its server, base DN, or user filter")
	}
	connectTimeout, err := ldapDuration(provider.ConnectTimeout, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP connect timeout: %w", err)
	}
	requestTimeout, err := ldapDuration(provider.RequestTimeout, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("invalid LDAP request timeout: %w", err)
	}
	addresses := append([]string{provider.Server}, provider.FailoverServers...)
	if pools != nil && provider.BindDN != "" {
		addresses = []string{provider.Server}
	}
	var lastErr error
	for _, address := range addresses {
		retries := 0
		if provider.Pool.Reconnect {
			retries = 1
		}
		for attempt := 0; attempt <= retries; attempt++ {
			identity, authErr := authenticateLDAPAt(ctx, provider, address, username, password, connectTimeout, requestTimeout, pools)
			if authErr == nil {
				clearLDAPFailure(ldapAuthFailures.users, userKey)
				return identity, nil
			}
			lastErr = authErr
			var userBind *ldapUserBindError
			if errors.As(authErr, &userBind) {
				if !ldapIsNetworkFailure(authErr) {
					recordLDAPUserFailure(userKey, time.Now())
					return nil, authErr
				}
			}
			var serviceBind *ldapServiceBindError
			if errors.As(authErr, &serviceBind) {
				if ldapIsNetworkFailure(authErr) {
					continue
				}
				recordLDAPServiceFailure(serviceKey, time.Now(), serviceBackoff)
				return nil, authErr
			}
			if !ldapIsNetworkFailure(authErr) || ctx.Err() != nil {
				return nil, authErr
			}
		}
	}
	return nil, lastErr
}

func authenticateLDAPAt(ctx context.Context, provider config.LDAPProviderConfig, address, username, password string, connectTimeout, requestTimeout time.Duration, pools *LDAPServicePoolManager) (identity *externalLDAPIdentity, resultErr error) {
	var connection *ldap.Conn
	var lease *LDAPServicePoolLease
	var err error
	if pools != nil && provider.BindDN != "" {
		lease, err = pools.Acquire(ctx, provider)
		if err != nil {
			return nil, err
		}
		connection = lease.Conn()
	} else {
		connection, err = dialLDAP(ctx, address, provider.TLSMode, provider.TLSVerify, connectTimeout, requestTimeout)
		if err != nil {
			return nil, err
		}
	}
	var broken bool
	stopCancel := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer func() {
		stopCancel()
		if ctx.Err() != nil {
			broken = true
		}
		if lease != nil {
			if releaseErr := lease.Release(broken); resultErr == nil && releaseErr != nil {
				resultErr = releaseErr
			}
		} else if closeErr := connection.Close(); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	connection.SetTimeout(requestTimeout)
	if provider.BindDN != "" && lease == nil {
		if err := connection.Bind(provider.BindDN, provider.BindPassword); err != nil {
			return nil, &ldapServiceBindError{err: err}
		}
		clearLDAPFailure(ldapAuthFailures.services, ldapFailureKey(provider.Name, provider.BindDN, provider.BindPassword))
	}

	filter, err := ldapUserFilter(provider.UserFilter, username)
	if err != nil {
		return nil, fmt.Errorf("LDAP user filter is invalid: %w", err)
	}
	attributes := ldapMappedAttributes(provider.Attributes)
	search := ldap.NewSearchRequest(provider.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(requestTimeout.Seconds()), false, filter, attributes, nil)
	searchResult, err := ldapSearchWithReferrals(ctx, connection, provider, search, requestTimeout, false, 0, 0)
	if err != nil {
		broken = ldapIsNetworkFailure(err)
		return nil, fmt.Errorf("LDAP user search failed: %w", err)
	}
	if len(searchResult.Entries) != 1 {
		return nil, fmt.Errorf("LDAP user search must return exactly one entry")
	}
	entry := searchResult.Entries[0]
	if entry.DN == "" {
		return nil, fmt.Errorf("LDAP user search returned an entry without a DN")
	}
	if err := connection.Bind(entry.DN, password); err != nil {
		broken = ldapIsNetworkFailure(err)
		return nil, &ldapUserBindError{err: err}
	}
	if provider.BindDN != "" {
		if err := connection.Bind(provider.BindDN, provider.BindPassword); err != nil {
			broken = ldapIsNetworkFailure(err)
			return nil, &ldapServiceBindError{err: err}
		}
		clearLDAPFailure(ldapAuthFailures.services, ldapFailureKey(provider.Name, provider.BindDN, provider.BindPassword))
	}
	identity = &externalLDAPIdentity{
		DN: entry.DN, Attributes: make(map[string][]string, len(provider.Attributes)),
	}
	for field, attribute := range provider.Attributes {
		if strings.TrimSpace(attribute) == "" {
			continue
		}
		identity.Attributes[field] = append([]string(nil), entry.GetAttributeValues(attribute)...)
	}
	identity.Username = firstLDAPValue(identity.Attributes["username"])
	identity.Email = firstLDAPValue(identity.Attributes["email"])
	identity.DisplayName = firstLDAPValue(identity.Attributes["name"])
	identity.ExternalID = firstLDAPValue(identity.Attributes["external_id"])
	if identity.ExternalID == "" {
		return nil, fmt.Errorf("LDAP external_id attribute mapping is required and must be non-empty")
	}
	groupAttribute := provider.Attributes["groups"]
	if provider.NestedGroups && !strings.Contains(provider.GroupFilter, "1.2.840.113556.1.4.1941") {
		return nil, fmt.Errorf("LDAP nested_groups requires a group_filter with the Active Directory matching rule")
	}
	if groupAttribute != "" {
		identity.Groups = append(identity.Groups, entry.GetAttributeValues(groupAttribute)...)
	}
	if (len(identity.Groups) == 0 || provider.NestedGroups) && provider.GroupFilter != "" {
		groups, err := ldapLookupGroups(ctx, connection, provider, entry, requestTimeout)
		if err != nil {
			broken = ldapIsNetworkFailure(err)
			return nil, err
		}
		identity.Groups = append(identity.Groups, groups...)
	}
	if groupAttribute == "" && provider.GroupFilter == "" {
		return nil, fmt.Errorf("LDAP groups are unavailable; configure a groups attribute or group lookup filter")
	}
	identity.Groups = uniqueLDAPValues(identity.Groups)
	return identity, nil
}

func ldapUserFilter(configured, username string) (string, error) {
	if !strings.Contains(configured, "{username}") {
		return "", fmt.Errorf("username placeholder is required")
	}
	filter := strings.ReplaceAll(configured, "{username}", ldap.EscapeFilter(username))
	if strings.Contains(filter, "{username}") {
		return "", fmt.Errorf("unresolved username placeholder")
	}
	return filter, nil
}

func ldapDuration(value string, fallback time.Duration) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, fmt.Errorf("duration must be positive")
	}
	return duration, nil
}

func ldapIsNetworkFailure(err error) bool {
	return ldap.IsErrorWithCode(err, ldap.ErrorNetwork)
}

func ldapFailureKey(parts ...string) string {
	digest := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(digest[:])
}

func waitLDAPUserBackoff(ctx context.Context, key string) error {
	return waitLDAPFailureBackoff(ctx, ldapAuthFailures.users, key)
}

func waitLDAPServiceBackoff(ctx context.Context, key string) error {
	return waitLDAPFailureBackoff(ctx, ldapAuthFailures.services, key)
}

func waitLDAPFailureBackoff(ctx context.Context, records map[string]ldapFailureRecord, key string) error {
	ldapAuthFailures.Lock()
	record := records[key]
	until := record.blockedUntil
	record.lastSeen = time.Now()
	if _, exists := records[key]; exists {
		records[key] = record
	}
	ldapAuthFailures.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if until.After(time.Now()) {
		return &ldapBackoffError{Until: until}
	}
	return nil
}

func recordLDAPUserFailure(key string, now time.Time) {
	ldapAuthFailures.Lock()
	defer ldapAuthFailures.Unlock()
	pruneLDAPFailures(ldapAuthFailures.users, now)
	record := ldapAuthFailures.users[key]
	if record.windowStart.IsZero() || now.Sub(record.windowStart) > 10*time.Minute {
		record = ldapFailureRecord{windowStart: now}
	}
	record.failures++
	record.lastSeen = now
	if record.failures >= 5 {
		shift := record.failures - 5
		if shift > 5 {
			shift = 5
		}
		record.blockedUntil = now.Add(15 * time.Second * time.Duration(1<<shift))
	}
	ldapAuthFailures.users[key] = record
}

func recordLDAPServiceFailure(key string, now time.Time, backoff time.Duration) {
	if backoff <= 0 {
		backoff = 30 * time.Second
	}
	ldapAuthFailures.Lock()
	defer ldapAuthFailures.Unlock()
	pruneLDAPFailures(ldapAuthFailures.services, now)
	record := ldapAuthFailures.services[key]
	record.failures++
	record.lastSeen = now
	record.blockedUntil = now.Add(backoff)
	ldapAuthFailures.services[key] = record
}

func clearLDAPFailure(records map[string]ldapFailureRecord, key string) {
	ldapAuthFailures.Lock()
	delete(records, key)
	ldapAuthFailures.Unlock()
}

func pruneLDAPFailures(records map[string]ldapFailureRecord, now time.Time) {
	for key, record := range records {
		if now.Sub(record.lastSeen) > time.Hour {
			delete(records, key)
		}
	}
	for len(records) >= 4096 {
		var oldestKey string
		var oldest time.Time
		for key, record := range records {
			if oldest.IsZero() || record.lastSeen.Before(oldest) {
				oldestKey, oldest = key, record.lastSeen
			}
		}
		delete(records, oldestKey)
	}
}

func dialLDAP(ctx context.Context, address, mode string, verify bool, timeout, requestTimeout time.Duration) (*ldap.Conn, error) {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return nil, fmt.Errorf("invalid LDAP server URL")
	}
	host := parsed.Hostname()
	loopback, err := ldapHostIsLoopback(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve LDAP server: %w", err)
	}
	if !verify && !loopback {
		return nil, fmt.Errorf("LDAP certificate verification may only be disabled for loopback hosts")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = "starttls"
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch mode {
	case "ldaps":
		if scheme != "ldaps" {
			return nil, fmt.Errorf("LDAP tls_mode ldaps requires an ldaps:// URL")
		}
	case "starttls":
		if scheme != "ldap" {
			return nil, fmt.Errorf("LDAP tls_mode starttls requires an ldap:// URL")
		}
	case "none":
		if scheme != "ldap" || !loopback {
			return nil, fmt.Errorf("plaintext LDAP is permitted only for loopback hosts")
		}
	default:
		return nil, fmt.Errorf("unsupported LDAP tls_mode")
	}
	if scheme != "ldap" && scheme != "ldaps" {
		return nil, fmt.Errorf("LDAP URL scheme must be ldap or ldaps")
	}
	if scheme == "ldap" && parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(host, "389")
	}
	if scheme == "ldaps" && parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(host, "636")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: host, InsecureSkipVerify: !verify}
	connection, err := ldap.DialURL(parsed.String(), ldap.DialWithDialer(&net.Dialer{Timeout: timeout}), ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, fmt.Errorf("LDAP connection failed: %w", err)
	}
	connection.SetTimeout(requestTimeout)
	stopCancel := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stopCancel()
	if err := ctx.Err(); err != nil {
		_ = connection.Close()
		return nil, err
	}
	if mode == "starttls" {
		if err := connection.StartTLS(tlsConfig); err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("LDAP StartTLS failed: %w", err)
		}
	}
	return connection, nil
}

func ldapHostIsLoopback(ctx context.Context, host string) (bool, error) {
	if strings.EqualFold(host, "localhost") {
		return true, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback(), nil
	}
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return false, err
	}
	if len(addresses) == 0 {
		return false, fmt.Errorf("host resolved to no addresses")
	}
	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			return false, nil
		}
	}
	return true, nil
}

func ldapMappedAttributes(mapping map[string]string) []string {
	set := make(map[string]struct{}, len(mapping))
	for _, attribute := range mapping {
		attribute = strings.TrimSpace(attribute)
		if attribute != "" {
			set[attribute] = struct{}{}
		}
	}
	attributes := make([]string, 0, len(set))
	for attribute := range set {
		attributes = append(attributes, attribute)
	}
	sort.Strings(attributes)
	return attributes
}

func ldapSearchWithReferrals(ctx context.Context, connection *ldap.Conn, provider config.LDAPProviderConfig, request *ldap.SearchRequest, timeout time.Duration, paged bool, pageSize, depth int) (*ldap.SearchResult, error) {
	if depth > 5 {
		return nil, fmt.Errorf("LDAP referral hop limit exceeded")
	}
	var result *ldap.SearchResult
	var err error
	if paged {
		result, err = connection.SearchWithPaging(request, uint32(pageSize))
	} else {
		result, err = connection.Search(request)
	}
	if err != nil {
		return nil, err
	}
	if !provider.FollowReferrals || len(result.Referrals) == 0 {
		return result, nil
	}
	visited := make(map[string]struct{})
	merged := &ldap.SearchResult{}
	appendLDAPEntries(merged, result.Entries)
	for _, referral := range result.Referrals {
		canonical := strings.TrimSpace(referral)
		if canonical == "" {
			continue
		}
		if _, seen := visited[canonical]; seen {
			continue
		}
		visited[canonical] = struct{}{}
		referralURL, referredRequest, err := parseLDAPReferral(referral, request)
		if err != nil {
			return nil, err
		}
		if !ldapReferralAllowed(referralURL, provider) {
			return nil, fmt.Errorf("LDAP referral target is not listed in the provider server or failover servers")
		}
		referredAddress := (&url.URL{Scheme: referralURL.Scheme, Host: referralURL.Host}).String()
		referred, err := dialLDAP(ctx, referredAddress, provider.TLSMode, provider.TLSVerify, timeout, timeout)
		if err != nil {
			return nil, err
		}
		stopCancel := context.AfterFunc(ctx, func() { _ = referred.Close() })
		if provider.BindDN != "" {
			if err := referred.Bind(provider.BindDN, provider.BindPassword); err != nil {
				stopCancel()
				_ = referred.Close()
				return nil, &ldapServiceBindError{err: err}
			}
			clearLDAPFailure(ldapAuthFailures.services, ldapFailureKey(provider.Name, provider.BindDN, provider.BindPassword))
		}
		nested, err := ldapSearchWithReferrals(ctx, referred, provider, referredRequest, timeout, paged, pageSize, depth+1)
		stopCancel()
		_ = referred.Close()
		if err != nil {
			return nil, err
		}
		appendLDAPEntries(merged, nested.Entries)
	}
	return merged, nil
}

func parseLDAPReferral(value string, original *ldap.SearchRequest) (*url.URL, *ldap.SearchRequest, error) {
	referral, err := url.Parse(value)
	if err != nil || referral.Hostname() == "" || referral.User != nil || referral.Fragment != "" {
		return nil, nil, fmt.Errorf("invalid LDAP referral URL")
	}
	baseDN, err := url.PathUnescape(strings.TrimPrefix(referral.EscapedPath(), "/"))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid LDAP referral base DN")
	}
	if baseDN == "" {
		baseDN = original.BaseDN
	}
	attributes := append([]string(nil), original.Attributes...)
	scope := original.Scope
	filter := original.Filter
	if referral.RawQuery != "" {
		parts := strings.Split(referral.RawQuery, "?")
		if len(parts) > 4 {
			return nil, nil, fmt.Errorf("LDAP referral URL contains unsupported query fields")
		}
		if len(parts) > 0 && parts[0] != "" {
			attributeText, decodeErr := url.QueryUnescape(parts[0])
			if decodeErr != nil {
				return nil, nil, fmt.Errorf("invalid LDAP referral attributes")
			}
			attributes = strings.Split(attributeText, ",")
		}
		if len(parts) > 1 && parts[1] != "" {
			scopeText, decodeErr := url.QueryUnescape(parts[1])
			if decodeErr != nil {
				return nil, nil, fmt.Errorf("invalid LDAP referral scope")
			}
			switch scopeText {
			case "base":
				scope = ldap.ScopeBaseObject
			case "one":
				scope = ldap.ScopeSingleLevel
			case "sub":
				scope = ldap.ScopeWholeSubtree
			default:
				return nil, nil, fmt.Errorf("unsupported LDAP referral scope")
			}
		}
		if len(parts) > 2 && parts[2] != "" {
			filter, err = url.QueryUnescape(parts[2])
			if err != nil {
				return nil, nil, fmt.Errorf("invalid LDAP referral filter")
			}
		}
		if len(parts) > 3 && parts[3] != "" {
			return nil, nil, fmt.Errorf("LDAP referral extensions are not supported")
		}
	}
	request := ldap.NewSearchRequest(baseDN, scope, ldap.NeverDerefAliases, original.SizeLimit, original.TimeLimit, original.TypesOnly, filter, attributes, nil)
	return referral, request, nil
}

func ldapReferralAllowed(referral *url.URL, provider config.LDAPProviderConfig) bool {
	for _, address := range append([]string{provider.Server}, provider.FailoverServers...) {
		allowed, err := url.Parse(address)
		if err == nil && strings.EqualFold(allowed.Scheme, referral.Scheme) && strings.EqualFold(ldapURLAuthority(allowed), ldapURLAuthority(referral)) {
			return true
		}
	}
	return false
}

func ldapURLAuthority(value *url.URL) string {
	host := strings.ToLower(value.Hostname())
	port := value.Port()
	if port == "" {
		if strings.EqualFold(value.Scheme, "ldaps") {
			port = "636"
		} else {
			port = "389"
		}
	}
	return net.JoinHostPort(host, port)
}

func appendLDAPEntries(target *ldap.SearchResult, entries []*ldap.Entry) {
	seen := make(map[string]struct{}, len(target.Entries))
	for _, entry := range target.Entries {
		seen[strings.ToLower(entry.DN)] = struct{}{}
	}
	for _, entry := range entries {
		key := strings.ToLower(entry.DN)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		target.Entries = append(target.Entries, entry)
	}
}

func ldapLookupGroups(ctx context.Context, connection *ldap.Conn, provider config.LDAPProviderConfig, user *ldap.Entry, timeout time.Duration) ([]string, error) {
	if provider.GroupBaseDN == "" || !strings.Contains(provider.GroupFilter, "{dn}") {
		return nil, fmt.Errorf("LDAP group lookup requires group_base_dn and a group_filter containing {dn}")
	}
	filter := strings.ReplaceAll(provider.GroupFilter, "{dn}", ldap.EscapeFilter(user.DN))
	pageSize := provider.PageSize
	if pageSize <= 0 {
		pageSize = 500
	}
	request := ldap.NewSearchRequest(provider.GroupBaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, int(timeout.Seconds()), false, filter, []string{"1.1"}, nil)
	result, err := ldapSearchWithReferrals(ctx, connection, provider, request, timeout, true, pageSize, 0)
	if err != nil {
		return nil, fmt.Errorf("LDAP group search failed: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry.DN != "" {
			groups = append(groups, entry.DN)
		}
	}
	return groups, nil
}

func firstLDAPValue(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return strings.TrimSpace(values[0])
}

func uniqueLDAPValues(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}
