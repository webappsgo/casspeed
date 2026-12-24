package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

type adminIPBlock struct {
	IP           string     `json:"ip"`
	CIDR         string     `json:"cidr,omitempty"`
	Type         string     `json:"type"`
	Reason       string     `json:"reason"`
	BlockedAt    time.Time  `json:"blocked_at"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	OffenseCount int        `json:"offense_count"`
	AutoBlocked  bool       `json:"auto_blocked"`
	BlockedBy    string     `json:"blocked_by,omitempty"`
	ReleasedAt   *time.Time `json:"released_at,omitempty"`
	UnblockedBy  string     `json:"unblocked_by,omitempty"`
}

type adminBlockRelatedEvent struct {
	Timestamp string
	Name      string
	URL       string
}

type adminAllowlistEntry struct {
	ID          string    `json:"id"`
	CIDR        string    `json:"cidr"`
	Description string    `json:"description,omitempty"`
	AddedAt     time.Time `json:"added_at"`
	AddedBy     string    `json:"added_by"`
}

type adminNetworkSecurityState struct {
	Blocks []adminIPBlock `json:"blocks"`
}

var (
	errInvalidAdminIPBlock = errors.New("invalid IP block")
	errAdminIPBlockExists  = errors.New("IP/CIDR is already blocked")
	errAdminIPBlockMissing = errors.New("IP block not found")
	errInvalidAllowlist    = errors.New("invalid allowlist entry")
	errAllowlistExists     = errors.New("IP/CIDR is already allowlisted")
	errAllowlistMissing    = errors.New("allowlist entry not found")
	errInvalidLockoutID    = errors.New("invalid locked account identifier")
	errLockoutUnavailable  = errors.New("locked account operation is unavailable")
)

var adminNetworkStateMu sync.Mutex
var adminBlockExtendPattern = regexp.MustCompile(`^[1-9][0-9]*(m|h|d)$`)

type allowlistedRequestContextKey struct{}

func IsAllowlisted(ctx context.Context) bool {
	allowlisted, _ := ctx.Value(allowlistedRequestContextKey{}).(bool)
	return allowlisted
}

func (s *Server) networkSecurityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := peerIP(r.RemoteAddr)
		if clientIP == "" || isOverlayRequest(r) {
			next.ServeHTTP(w, r)
			return
		}
		allowlisted, block, err := s.adminNetworkIPDecision(clientIP)
		if err != nil {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("network security state unavailable: %v", err)
			}
			writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
			return
		}
		if block != nil {
			s.rejectNetworkRequest(w, r, block.Reason)
			return
		}
		if !allowlisted {
			if source, blocked, matchErr := s.blocklistDomainMatch(r); matchErr != nil {
				writeLocalizedHTTPError(w, r, http.StatusServiceUnavailable)
				return
			} else if blocked {
				s.rejectNetworkRequest(w, r, "Blocked by source "+source)
				return
			}
		}
		ctx := context.WithValue(r.Context(), allowlistedRequestContextKey{}, allowlisted)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) writeRateLimited(w http.ResponseWriter, r *http.Request, retryAfter int) {
	s.recordIPOffense(r, "rate limit exceeded")
	writeRateLimited(w, r, retryAfter)
}

func (s *Server) recordIPOffense(r *http.Request, reason string) {
	if s.Config == nil || IsAllowlisted(r.Context()) || isOverlayRequest(r) {
		return
	}
	address, err := netip.ParseAddr(peerIP(r.RemoteAddr))
	if err != nil {
		return
	}
	address = address.Unmap()
	s.configMu.RLock()
	policy := s.Config.Server.Security.IPBlock
	s.configMu.RUnlock()
	if !policy.Enabled {
		return
	}
	first, err := time.ParseDuration(policy.FirstDuration)
	if err != nil || first <= 0 {
		first = time.Hour
	}
	maximum, err := time.ParseDuration(policy.MaxDuration)
	if err != nil || maximum < first {
		maximum = 7 * 24 * time.Hour
	}
	now := time.Now().UTC()
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("unable to load IP offense state: %v", err)
		}
		return
	}
	canonical := address.String()
	blockIndex := -1
	for index := range state.Blocks {
		block := &state.Blocks[index]
		if block.AutoBlocked && block.ReleasedAt == nil && (block.ExpiresAt == nil || block.ExpiresAt.After(now)) && block.IP == canonical && block.CIDR == "" {
			blockIndex = index
			break
		}
	}
	offenses := 1
	if blockIndex >= 0 {
		previous := state.Blocks[blockIndex]
		age := now.Sub(previous.BlockedAt)
		if age >= 0 && (age <= 24*time.Hour || previous.OffenseCount >= 3 && age <= 7*24*time.Hour) {
			offenses = previous.OffenseCount + 1
		}
	}
	duration := first
	blockType := "temporary"
	if policy.Escalation {
		switch offenses {
		case 2:
			duration, blockType = 4*time.Hour, "extended"
		case 3:
			duration, blockType = 24*time.Hour, "extended"
		default:
			if offenses >= 4 {
				duration, blockType = 7*24*time.Hour, "extended"
			}
		}
	}
	if duration > maximum {
		duration = maximum
	}
	expires := now.Add(duration)
	block := adminIPBlock{IP: canonical, Type: blockType, Reason: reason, BlockedAt: now, ExpiresAt: &expires, OffenseCount: offenses, AutoBlocked: true}
	if blockIndex >= 0 {
		state.Blocks[blockIndex] = block
	} else {
		state.Blocks = append(state.Blocks, block)
	}
	if err := s.saveAdminNetworkSecurityState(state); err != nil {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("unable to save IP offense state: %v", err)
		}
		return
	}
	s.auditNetworkSecurity(r, "security.ip_auto_blocked", map[string]any{"ip": canonical, "offense_count": offenses, "duration": duration.String(), "reason": reason})
	if offenses >= 4 && s.Logger != nil && s.Logger.Security != nil {
		if encoded, err := json.Marshal(map[string]any{"event": "security.ip_repeat_offender_alert", "ip": canonical, "offense_count": offenses, "timestamp": now.Format(time.RFC3339Nano)}); err == nil {
			s.Logger.Security.Printf("%s\n", encoded)
		}
	}
}

func (s *Server) rejectNetworkRequest(w http.ResponseWriter, r *http.Request, reason string) {
	recordBlockedRequest(time.Now())
	message := "Forbidden"
	if s.Config != nil {
		s.configMu.RLock()
		settings := s.Config.Server.Security.Blocklists
		s.configMu.RUnlock()
		if settings.RejectMessage != "" {
			message = settings.RejectMessage
		}
		if settings.Action == "drop" {
			if hijacker, ok := w.(http.Hijacker); ok {
				connection, _, err := hijacker.Hijack()
				if err == nil {
					_ = connection.Close()
				}
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if settings.LogBlocked && s.Logger != nil && s.Logger.Security != nil {
			if encoded, err := json.Marshal(map[string]any{"event": "network.blocked", "ip": peerIP(r.RemoteAddr), "path": r.URL.Path, "reason": reason, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)}); err == nil {
				s.Logger.Security.Printf("%s\n", encoded)
			}
		}
	}
	http.Error(w, message, http.StatusForbidden)
}

func (s *Server) configuredAllowlist() []adminAllowlistEntry {
	if s.Config == nil {
		return nil
	}
	s.configMu.RLock()
	entries := append([]config.SecurityAllowlistEntry(nil), s.Config.Server.Security.Allowlist...)
	s.configMu.RUnlock()
	result := make([]adminAllowlistEntry, 0, len(entries))
	for _, entry := range entries {
		canonical, _, err := canonicalIPOrPrefix(entry.CIDR)
		if err != nil {
			continue
		}
		id := base64.RawURLEncoding.EncodeToString([]byte(canonical))
		addedBy := entry.AddedBy
		if addedBy == "" {
			addedBy = "config"
		}
		result = append(result, adminAllowlistEntry{ID: id, CIDR: canonical, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: addedBy})
	}
	return result
}

func (s *Server) saveConfiguredAllowlist(entries []adminAllowlistEntry) error {
	if s.Config == nil || s.ConfigPath == "" {
		return errors.New("server configuration is unavailable")
	}
	configured := make([]config.SecurityAllowlistEntry, 0, len(entries))
	for _, entry := range entries {
		configured = append(configured, config.SecurityAllowlistEntry{CIDR: entry.CIDR, Description: entry.Description, AddedAt: entry.AddedAt, AddedBy: entry.AddedBy})
	}
	s.configMu.Lock()
	defer s.configMu.Unlock()
	previous := append([]config.SecurityAllowlistEntry(nil), s.Config.Server.Security.Allowlist...)
	s.Config.Server.Security.Allowlist = configured
	if err := s.Config.Validate(); err != nil {
		s.Config.Server.Security.Allowlist = previous
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Security.Allowlist = previous
		return err
	}
	return nil
}

func (s *Server) adminNetworkSecurityFile() string {
	return filepath.Join(s.DataDir, "security", "admin-network-state.json")
}

func (s *Server) loadAdminNetworkSecurityState() (adminNetworkSecurityState, error) {
	var state adminNetworkSecurityState
	data, err := os.ReadFile(s.adminNetworkSecurityFile())
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return adminNetworkSecurityState{}, err
	}
	return state, nil
}

func (s *Server) saveAdminNetworkSecurityState(state adminNetworkSecurityState) error {
	path := s.adminNetworkSecurityFile()
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := os.Chmod(directory, 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(directory, ".admin-network-*")
	if err != nil {
		return err
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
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

func canonicalIPOrPrefix(raw string) (string, netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if prefix, err := netip.ParsePrefix(raw); err == nil {
		address := prefix.Addr().Unmap()
		prefix = netip.PrefixFrom(address, prefix.Bits())
		if prefix.Bits() > address.BitLen() {
			return "", netip.Prefix{}, fmt.Errorf("invalid prefix length")
		}
		return prefix.Masked().String(), prefix.Masked(), nil
	}
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return "", netip.Prefix{}, err
	}
	address = address.Unmap()
	prefix := netip.PrefixFrom(address, address.BitLen())
	return address.String(), prefix, nil
}

func (s *Server) handleAdminBlockedIPsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		adminNetworkStateMu.Lock()
		defer adminNetworkStateMu.Unlock()
		state, err := s.loadAdminNetworkSecurityState()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"blocks": state.Blocks})
	case http.MethodPost:
		var input struct {
			IP           string `json:"ip"`
			CIDR         string `json:"cidr"`
			Type         string `json:"type"`
			Reason       string `json:"reason"`
			ExpiresAt    string `json:"expires_at"`
			OffenseCount int    `json:"offense_count"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		target := input.CIDR
		if target == "" {
			target = input.IP
		}
		block, err := s.addAdminIPBlock(r, target, input.Type, input.Reason, input.ExpiresAt, input.OffenseCount)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errInvalidAdminIPBlock) {
				status = http.StatusBadRequest
			} else if errors.Is(err, errAdminIPBlockExists) {
				status = http.StatusConflict
			}
			writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
			return
		}
		writeUserJSON(w, http.StatusCreated, map[string]any{"block": block})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminBlockedIPBulkAPI(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&input); err != nil || input.Action != "unblock" || len(input.IPs) == 0 || len(input.IPs) > 500 {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	canonical := make([]string, 0, len(input.IPs))
	seen := make(map[string]struct{}, len(input.IPs))
	for _, target := range input.IPs {
		value, _, err := canonicalIPOrPrefix(target)
		if err != nil {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if _, exists := seen[value]; !exists {
			seen[value] = struct{}{}
			canonical = append(canonical, value)
		}
	}
	unblocked, notFound, err := s.releaseAdminIPBlocksPartial(r, canonical)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"unblocked": unblocked, "not_found": notFound})
}

func (s *Server) releaseAdminIPBlocksPartial(r *http.Request, targets []string) (int, []string, error) {
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return 0, nil, err
	}
	wanted := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		wanted[target] = struct{}{}
	}
	released := make(map[string]string, len(targets))
	now := time.Now().UTC()
	actor := s.adminNetworkActor(r)
	for index := range state.Blocks {
		block := &state.Blocks[index]
		target := block.IP
		if block.CIDR != "" {
			target = block.CIDR
		}
		if _, requested := wanted[target]; !requested || block.ReleasedAt != nil {
			continue
		}
		block.ReleasedAt, block.UnblockedBy = &now, actor
		released[target] = block.Reason
	}
	if len(released) > 0 {
		if err := s.saveAdminNetworkSecurityState(state); err != nil {
			return 0, nil, err
		}
	}
	notFound := make([]string, 0, len(wanted)-len(released))
	for target := range wanted {
		if _, ok := released[target]; !ok {
			notFound = append(notFound, target)
		}
	}
	sort.Strings(notFound)
	for target, reason := range released {
		s.auditNetworkSecurity(r, "security.ip_unblocked", map[string]any{"ip": target, "unblocked_by": actor, "reason": reason})
	}
	return len(released), notFound, nil
}

func (s *Server) handleAdminBlockedIPExportAPI(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	adminNetworkStateMu.Lock()
	state, err := s.loadAdminNetworkSecurityState()
	adminNetworkStateMu.Unlock()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	blocks := make([]adminIPBlock, 0, len(state.Blocks))
	now := time.Now().UTC()
	for _, block := range state.Blocks {
		if block.ReleasedAt == nil && (block.ExpiresAt == nil || block.ExpiresAt.After(now)) {
			blocks = append(blocks, block)
		}
	}
	if len(blocks) > 10000 {
		writeUserJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": localizedHTTPMessage(r, http.StatusRequestEntityTooLarge)})
		return
	}
	if format == "csv" {
		if err := writeAdminIPBlockCSV(w, blocks); err != nil {
			return
		}
		return
	}
	type exportBlock struct {
		IP           string     `json:"ip"`
		CIDR         string     `json:"cidr"`
		Type         string     `json:"type"`
		Reason       string     `json:"reason"`
		BlockedAt    time.Time  `json:"blocked_at"`
		ExpiresAt    *time.Time `json:"expires_at"`
		OffenseCount int        `json:"offense_count"`
		AutoBlocked  bool       `json:"auto_blocked"`
		BlockedBy    string     `json:"blocked_by"`
	}
	result := make([]exportBlock, 0, len(blocks))
	for _, block := range blocks {
		result = append(result, exportBlock{block.IP, block.CIDR, block.Type, block.Reason, block.BlockedAt, block.ExpiresAt, block.OffenseCount, block.AutoBlocked, block.BlockedBy})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.json"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *Server) addAdminIPBlock(r *http.Request, rawTarget, blockType, reason, rawExpiry string, offenseCount int) (adminIPBlock, error) {
	canonical, prefix, err := canonicalIPOrPrefix(rawTarget)
	if err != nil || offenseCount < 0 || strings.TrimSpace(reason) == "" || len(strings.TrimSpace(reason)) > 512 || (blockType != "temporary" && blockType != "extended" && blockType != "permanent") {
		return adminIPBlock{}, errInvalidAdminIPBlock
	}
	if prefix.Bits() < 8 && prefix.Addr().Is4() || prefix.Bits() < 16 && prefix.Addr().Is6() {
		return adminIPBlock{}, errInvalidAdminIPBlock
	}
	var expiry *time.Time
	if blockType == "permanent" {
		if rawExpiry != "" {
			return adminIPBlock{}, errInvalidAdminIPBlock
		}
	} else {
		parsed, parseErr := time.Parse(time.RFC3339, rawExpiry)
		if parseErr != nil || !parsed.After(time.Now()) {
			return adminIPBlock{}, errInvalidAdminIPBlock
		}
		if blockType == "extended" {
			parsed = time.Now().UTC().Add(24 * time.Hour)
		}
		expiry = &parsed
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return adminIPBlock{}, err
	}
	now := time.Now().UTC()
	for _, existing := range state.Blocks {
		if existing.ReleasedAt == nil && (existing.ExpiresAt == nil || existing.ExpiresAt.After(now)) && (existing.IP == canonical || existing.CIDR == canonical) {
			return adminIPBlock{}, errAdminIPBlockExists
		}
	}
	block := adminIPBlock{IP: canonical, Type: blockType, Reason: strings.TrimSpace(reason), BlockedAt: now, ExpiresAt: expiry, OffenseCount: offenseCount, BlockedBy: s.adminNetworkActor(r)}
	if strings.Contains(canonical, "/") {
		block.CIDR = canonical
		block.IP = ""
	}
	state.Blocks = append(state.Blocks, block)
	if err := s.saveAdminNetworkSecurityState(state); err != nil {
		return adminIPBlock{}, err
	}
	s.auditNetworkSecurity(r, "security.ip_blocked", map[string]any{"ip": canonical, "reason": block.Reason, "type": block.Type, "auto_blocked": false})
	return block, nil
}

func (s *Server) handleAdminBlockedIPAPI(w http.ResponseWriter, r *http.Request) {
	raw := chi.URLParam(r, "ip")
	raw = strings.ReplaceAll(raw, "_", "/")
	canonical, _, err := canonicalIPOrPrefix(raw)
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		adminNetworkStateMu.Lock()
		defer adminNetworkStateMu.Unlock()
		state, err := s.loadAdminNetworkSecurityState()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		for _, block := range state.Blocks {
			value := block.IP
			if block.CIDR != "" {
				value = block.CIDR
			}
			if value == canonical {
				writeUserJSON(w, http.StatusOK, map[string]any{"block": block})
				return
			}
		}
		writeUserJSON(w, http.StatusNotFound, map[string]any{"error": localizedHTTPMessage(r, http.StatusNotFound)})
	case http.MethodPatch:
		var input struct {
			Extend    string `json:"extend"`
			Permanent *bool  `json:"permanent"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil || (input.Extend == "") == (input.Permanent == nil) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		var extension time.Duration
		if input.Extend != "" {
			if !adminBlockExtendPattern.MatchString(input.Extend) {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
			var parseErr error
			extension, parseErr = time.ParseDuration(input.Extend)
			if parseErr != nil || extension < time.Minute || extension > 365*24*time.Hour {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
		}
		if input.Permanent != nil && !*input.Permanent {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		updated, err := s.updateAdminIPBlockAPI(r, canonical, extension, input.Permanent != nil && *input.Permanent)
		if errors.Is(err, errAdminIPBlockMissing) {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"error": localizedHTTPMessage(r, http.StatusNotFound)})
			return
		}
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"block": updated})
	case http.MethodDelete:
		if err := s.releaseAdminIPBlock(r, canonical); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errAdminIPBlockMissing) {
				status = http.StatusNotFound
			}
			writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) updateAdminIPBlockAPI(r *http.Request, canonical string, extension time.Duration, permanent bool) (adminIPBlock, error) {
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return adminIPBlock{}, err
	}
	now := time.Now().UTC()
	for index := range state.Blocks {
		block := &state.Blocks[index]
		value := block.IP
		if block.CIDR != "" {
			value = block.CIDR
		}
		if value != canonical || block.ReleasedAt != nil || block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			continue
		}
		if permanent {
			block.Type, block.ExpiresAt = "permanent", nil
		} else {
			base := now
			if block.ExpiresAt != nil && block.ExpiresAt.After(base) {
				base = *block.ExpiresAt
			}
			expires := base.Add(extension)
			block.Type, block.ExpiresAt = "extended", &expires
		}
		if err := s.saveAdminNetworkSecurityState(state); err != nil {
			return adminIPBlock{}, err
		}
		expires := "never"
		if block.ExpiresAt != nil {
			expires = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		s.auditNetworkSecurity(r, "security.ip_block_extended", map[string]any{"ip": canonical, "new_expiry": expires})
		return *block, nil
	}
	return adminIPBlock{}, errAdminIPBlockMissing
}

func (s *Server) releaseAdminIPBlock(r *http.Request, canonical string) error {
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return err
	}
	for index := range state.Blocks {
		value := state.Blocks[index].IP
		if state.Blocks[index].CIDR != "" {
			value = state.Blocks[index].CIDR
		}
		if value != canonical || state.Blocks[index].ReleasedAt != nil {
			continue
		}
		released := time.Now().UTC()
		actor := s.adminNetworkActor(r)
		state.Blocks[index].ReleasedAt = &released
		state.Blocks[index].UnblockedBy = actor
		if err := s.saveAdminNetworkSecurityState(state); err != nil {
			return err
		}
		s.auditNetworkSecurity(r, "security.ip_unblocked", map[string]any{"ip": canonical, "unblocked_by": actor, "reason": state.Blocks[index].Reason})
		return nil
	}
	return errAdminIPBlockMissing
}

func (s *Server) releaseAdminIPBlocks(r *http.Request, targets []string) error {
	if len(targets) == 0 || len(targets) > 100 {
		return errInvalidAdminIPBlock
	}
	canonicalTargets := make(map[string]struct{}, len(targets))
	for _, target := range targets {
		canonical, _, err := canonicalIPOrPrefix(target)
		if err != nil {
			return errInvalidAdminIPBlock
		}
		canonicalTargets[canonical] = struct{}{}
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return err
	}
	releasedAt := time.Now().UTC()
	actor := s.adminNetworkActor(r)
	updated := make(map[string]struct{}, len(canonicalTargets))
	reasons := make(map[string]string, len(canonicalTargets))
	for index := range state.Blocks {
		block := &state.Blocks[index]
		target := block.IP
		if block.CIDR != "" {
			target = block.CIDR
		}
		if _, requested := canonicalTargets[target]; !requested || block.ReleasedAt != nil {
			continue
		}
		block.ReleasedAt = &releasedAt
		block.UnblockedBy = actor
		updated[target] = struct{}{}
		reasons[target] = block.Reason
	}
	if len(updated) != len(canonicalTargets) {
		return errAdminIPBlockMissing
	}
	if err := s.saveAdminNetworkSecurityState(state); err != nil {
		return err
	}
	for target := range updated {
		s.auditNetworkSecurity(r, "security.ip_unblocked", map[string]any{"ip": target, "unblocked_by": actor, "reason": reasons[target]})
	}
	return nil
}

func (s *Server) updateAdminIPBlock(r *http.Request, canonical, action string, extension time.Duration) error {
	if action != "extend" && action != "permanent" {
		return errInvalidAdminIPBlock
	}
	firstDuration, maxDuration := time.Hour, 7*24*time.Hour
	if s.Config != nil {
		s.configMu.RLock()
		policy := s.Config.Server.Security.IPBlock
		s.configMu.RUnlock()
		if parsed, parseErr := time.ParseDuration(policy.FirstDuration); parseErr == nil && parsed > 0 {
			firstDuration = parsed
		}
		if parsed, parseErr := time.ParseDuration(policy.MaxDuration); parseErr == nil && parsed >= firstDuration {
			maxDuration = parsed
		}
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return err
	}
	for index := range state.Blocks {
		block := &state.Blocks[index]
		value := block.IP
		if block.CIDR != "" {
			value = block.CIDR
		}
		if value != canonical || block.ReleasedAt != nil {
			continue
		}
		now := time.Now().UTC()
		if action == "permanent" {
			block.Type = "permanent"
			block.ExpiresAt = nil
		} else {
			if block.Type == "permanent" {
				return errInvalidAdminIPBlock
			}
			if extension <= 0 || extension > 365*24*time.Hour {
				return errInvalidAdminIPBlock
			}
			if extension < firstDuration {
				extension = firstDuration
			}
			if extension > maxDuration {
				extension = maxDuration
			}
			base := now
			if block.ExpiresAt != nil && block.ExpiresAt.After(base) {
				base = *block.ExpiresAt
			}
			expires := base.Add(extension)
			block.Type = "extended"
			block.ExpiresAt = &expires
		}
		if err := s.saveAdminNetworkSecurityState(state); err != nil {
			return err
		}
		event := "security.ip_block_extended"
		fields := map[string]any{"ip": canonical, "type": block.Type}
		if block.ExpiresAt != nil {
			fields["new_expiry"] = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if action == "permanent" {
			event = "security.ip_block_permanent"
		}
		s.auditNetworkSecurity(r, event, fields)
		return nil
	}
	return errAdminIPBlockMissing
}

func (s *Server) handleAdminExpiredBlocksAPI(w http.ResponseWriter, r *http.Request) {
	removed, err := s.removeExpiredIPBlocks(time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"removed": removed})
}

func (s *Server) removeExpiredIPBlocks(now time.Time) (int, error) {
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return 0, fmt.Errorf("read IP block state: %w", err)
	}
	kept := state.Blocks[:0]
	removed := 0
	for _, block := range state.Blocks {
		if block.ReleasedAt == nil && block.Type != "permanent" && block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			removed++
			continue
		}
		kept = append(kept, block)
	}
	state.Blocks = kept
	if err := s.saveAdminNetworkSecurityState(state); err != nil {
		return 0, fmt.Errorf("save IP block state: %w", err)
	}
	return removed, nil
}

func (s *Server) handleAdminAllowlistAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeUserJSON(w, http.StatusOK, map[string]any{"entries": s.configuredAllowlist()})
	case http.MethodPost:
		var input struct {
			CIDR        string `json:"cidr"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&input); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		entry, err := s.addAdminAllowlist(r, input.CIDR, input.Description)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, errInvalidAllowlist) {
				status = http.StatusBadRequest
			} else if errors.Is(err, errAllowlistExists) {
				status = http.StatusConflict
			}
			writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
			return
		}
		writeUserJSON(w, http.StatusCreated, map[string]any{"entry": entry})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) addAdminAllowlist(r *http.Request, rawCIDR, description string) (adminAllowlistEntry, error) {
	canonical, _, err := canonicalIPOrPrefix(rawCIDR)
	if err != nil || len(strings.TrimSpace(description)) > 200 {
		return adminAllowlistEntry{}, errInvalidAllowlist
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	entries := s.configuredAllowlist()
	previousEntries := append([]adminAllowlistEntry(nil), entries...)
	for _, entry := range entries {
		if entry.CIDR == canonical {
			return adminAllowlistEntry{}, errAllowlistExists
		}
	}
	entry := adminAllowlistEntry{ID: base64.RawURLEncoding.EncodeToString([]byte(canonical)), CIDR: canonical, Description: strings.TrimSpace(description), AddedAt: time.Now().UTC(), AddedBy: s.adminNetworkActor(r)}
	if entry.Description == "" {
		entry.Description = "(no description)"
	}
	entries = append(entries, entry)
	if err := s.saveConfiguredAllowlist(entries); err != nil {
		return adminAllowlistEntry{}, err
	}
	if err := s.releaseAllowlistedBlocksLocked(r, canonical); err != nil {
		if rollbackErr := s.saveConfiguredAllowlist(previousEntries); rollbackErr != nil {
			return adminAllowlistEntry{}, errors.Join(err, rollbackErr)
		}
		return adminAllowlistEntry{}, err
	}
	s.auditNetworkSecurity(r, "security.ip_allowlisted", map[string]any{"cidr": canonical, "description": entry.Description, "added_by": entry.AddedBy})
	return entry, nil
}

func (s *Server) adminNetworkIPDecision(rawIP string) (bool, *adminIPBlock, error) {
	address, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return false, nil, err
	}
	address = address.Unmap()
	if s.Config != nil {
		s.configMu.RLock()
		security := s.Config.Server.Security
		s.configMu.RUnlock()
		for _, entry := range security.Allowlist {
			_, prefix, parseErr := canonicalIPOrPrefix(entry.CIDR)
			if parseErr == nil && prefix.Contains(address) {
				return true, nil, nil
			}
		}
		if security.IPBlock.Enabled {
			for _, raw := range security.Blocklist {
				canonical, prefix, parseErr := canonicalIPOrPrefix(raw)
				if parseErr == nil && prefix.Contains(address) {
					return false, &adminIPBlock{IP: canonical, Type: "permanent", Reason: "Configured blocklist", BlockedAt: time.Now().UTC(), AutoBlocked: true}, nil
				}
			}
		}
	}
	if source, blocked, blockErr := s.blocklistIPMatch(address); blockErr != nil {
		return false, nil, blockErr
	} else if blocked {
		return false, &adminIPBlock{IP: address.String(), Type: "permanent", Reason: "Blocked by source " + source, BlockedAt: time.Now().UTC(), AutoBlocked: true}, nil
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return false, nil, err
	}
	now := time.Now()
	if s.Config != nil {
		s.configMu.RLock()
		ipBlockingEnabled := s.Config.Server.Security.IPBlock.Enabled
		s.configMu.RUnlock()
		if !ipBlockingEnabled {
			return false, nil, nil
		}
	}
	for index := range state.Blocks {
		block := &state.Blocks[index]
		if block.ReleasedAt != nil {
			continue
		}
		if block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			continue
		}
		target := block.IP
		if block.CIDR != "" {
			target = block.CIDR
		}
		_, prefix, parseErr := canonicalIPOrPrefix(target)
		if parseErr == nil && prefix.Contains(address) {
			copy := *block
			return false, &copy, nil
		}
	}
	return false, nil, nil
}

func (s *Server) handleAdminAllowlistEntryAPI(w http.ResponseWriter, r *http.Request) {
	canonicalIDCIDR, err := canonicalAdminAllowlistID(chi.URLParam(r, "id"))
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if err := s.removeAdminAllowlist(r, canonicalIDCIDR); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errAllowlistMissing) {
			status = http.StatusNotFound
		}
		writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func canonicalAdminAllowlistID(id string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != id {
		return "", errInvalidAllowlist
	}
	canonical, _, err := canonicalIPOrPrefix(string(decoded))
	if err != nil || canonical != string(decoded) {
		return "", errInvalidAllowlist
	}
	return canonical, nil
}

func (s *Server) removeAdminAllowlist(r *http.Request, canonicalCIDR string) error {
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	entries := s.configuredAllowlist()
	for index, entry := range entries {
		if entry.CIDR != canonicalCIDR {
			continue
		}
		entries = append(entries[:index], entries[index+1:]...)
		if err := s.saveConfiguredAllowlist(entries); err != nil {
			return err
		}
		s.auditNetworkSecurity(r, "security.ip_allowlist_removed", map[string]any{"cidr": entry.CIDR, "removed_by": s.adminNetworkActor(r)})
		return nil
	}
	return errAllowlistMissing
}

func (s *Server) releaseAllowlistedBlocksLocked(r *http.Request, cidr string) error {
	_, allowPrefix, err := canonicalIPOrPrefix(cidr)
	if err != nil {
		return err
	}
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	changed := false
	var releasedTargets []string
	for index := range state.Blocks {
		block := &state.Blocks[index]
		if block.ReleasedAt != nil {
			continue
		}
		target := block.IP
		if block.CIDR != "" {
			target = block.CIDR
		}
		_, blockedPrefix, parseErr := canonicalIPOrPrefix(target)
		if parseErr != nil || !allowPrefix.Contains(blockedPrefix.Addr()) && !blockedPrefix.Contains(allowPrefix.Addr()) {
			continue
		}
		block.ReleasedAt = &now
		block.UnblockedBy = "system"
		releasedTargets = append(releasedTargets, target)
		changed = true
	}
	if !changed {
		return nil
	}
	if err := s.saveAdminNetworkSecurityState(state); err != nil {
		return err
	}
	for _, target := range releasedTargets {
		s.auditNetworkSecurity(r, "security.ip_unblocked", map[string]any{"ip": target, "unblocked_by": "system", "reason": "address added to allowlist"})
	}
	return nil
}

func (s *Server) handleAdminAllowlistCheckAPI(w http.ResponseWriter, r *http.Request) {
	address, err := netip.ParseAddr(strings.TrimSpace(chi.URLParam(r, "ip")))
	if err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	address = address.Unmap()
	matched := adminAllowlistMatch(s.configuredAllowlist(), address)
	writeUserJSON(w, http.StatusOK, map[string]any{"ip": address.String(), "allowlisted": matched != nil, "entry": matched})
}

func adminAllowlistMatch(entries []adminAllowlistEntry, address netip.Addr) *adminAllowlistEntry {
	for index := range entries {
		_, prefix, err := canonicalIPOrPrefix(entries[index].CIDR)
		if err == nil && prefix.Contains(address) {
			matched := entries[index]
			return &matched
		}
	}
	return nil
}

func (s *Server) handleAdminLockedAccountsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	accounts, err := s.listAdminLockedAccounts(r.Context())
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errLockoutUnavailable) {
			status = http.StatusServiceUnavailable
		}
		writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

func (s *Server) listAdminLockedAccounts(ctx context.Context) ([]map[string]any, error) {
	lockouts, ok := s.Store.(store.UserAccountLockoutStore)
	if !ok {
		return nil, errLockoutUnavailable
	}
	now := time.Now().UTC()
	users, err := lockouts.ListLockedUserAccounts(ctx, now)
	if err != nil {
		return nil, err
	}
	accounts := make([]map[string]any, 0, len(users))
	for _, account := range users {
		accounts = append(accounts, map[string]any{"kind": "user", "id": account.UserID, "username": account.Username, "locked_until": account.LockedUntil, "lock_type": account.LockType, "failed_attempts": account.FailedAttempts})
	}
	if adminLockouts, ok := s.Store.(store.AdminAccountLockoutStore); ok {
		admins, err := adminLockouts.ListLockedAdminAccounts(ctx, now)
		if err != nil {
			return nil, err
		}
		for _, account := range admins {
			accounts = append(accounts, map[string]any{"kind": "admin", "id": strconv.Itoa(account.ID), "username": account.Username, "locked_until": account.LockedUntil, "lock_type": "locked", "failed_attempts": account.FailedAttempts})
		}
	}
	return accounts, nil
}

func (s *Server) handleAdminLockedAccountAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		w.Header().Set("Allow", "DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	kind := chi.URLParam(r, "kind")
	id := chi.URLParam(r, "id")
	if kind == "" {
		kind = "user"
	}
	if err := s.unlockAdminAccount(r, kind, id); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, errInvalidLockoutID) {
			status = http.StatusBadRequest
		} else if errors.Is(err, errLockoutUnavailable) {
			status = http.StatusServiceUnavailable
		}
		writeUserJSON(w, status, map[string]any{"error": localizedHTTPMessage(r, status)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "kind": kind, "id": id})
}

func (s *Server) unlockAdminAccount(r *http.Request, kind, id string) error {
	if kind == "admin" {
		adminID, err := strconv.Atoi(id)
		if err != nil || adminID < 1 || strconv.Itoa(adminID) != id {
			return errInvalidLockoutID
		}
		adminLockouts, ok := s.Store.(store.AdminAccountLockoutStore)
		if !ok {
			return errLockoutUnavailable
		}
		if err := adminLockouts.UnlockAdminAccount(r.Context(), adminID); err != nil {
			return err
		}
		s.auditNetworkSecurity(r, "security.account_unlocked", map[string]any{"kind": kind, "id": id, "unlocked_by": s.adminNetworkActor(r)})
		return nil
	}
	if kind != "user" {
		return errInvalidLockoutID
	}
	numericID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || numericID < 1 || model.UserIDString(numericID) != id {
		return errInvalidLockoutID
	}
	lockouts, ok := s.Store.(store.UserAccountLockoutStore)
	if !ok {
		return errLockoutUnavailable
	}
	if err := lockouts.UnlockUserAccount(r.Context(), id); err != nil {
		return err
	}
	s.auditNetworkSecurity(r, "security.account_unlocked", map[string]any{"user_id": id, "unlocked_by": s.adminNetworkActor(r)})
	return nil
}

func (s *Server) handleAdminSecuritySettingsAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.configMu.RLock()
		settings := s.Config.Server.Security
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"settings": settings})
	case http.MethodPatch:
		var patch map[string]json.RawMessage
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&patch); err != nil || patch == nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		s.configMu.Lock()
		previousEncoded, _ := json.Marshal(s.Config.Server.Security)
		var previous config.ServerSecurityConfig
		if err := json.Unmarshal(previousEncoded, &previous); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		encoded, _ := json.Marshal(previous)
		var merged map[string]json.RawMessage
		_ = json.Unmarshal(encoded, &merged)
		for key, value := range patch {
			merged[key] = value
		}
		encoded, _ = json.Marshal(merged)
		if err := json.Unmarshal(encoded, &s.Config.Server.Security); err != nil {
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := s.Config.Validate(); err != nil {
			s.Config.Server.Security = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Security = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		s.auditNetworkSecurity(r, "security.settings_updated", map[string]any{"updated_by": s.adminNetworkActor(r)})
		s.configMu.RLock()
		settings := s.Config.Server.Security
		s.configMu.RUnlock()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": settings})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) auditNetworkSecurity(r *http.Request, event string, fields map[string]any) {
	if s.Logger == nil || s.Logger.Audit == nil {
		return
	}
	fields["event"] = event
	fields["timestamp"] = time.Now().UTC().Format(time.RFC3339Nano)
	fields["remote_addr"] = peerIP(r.RemoteAddr)
	if encoded, err := json.Marshal(fields); err == nil {
		s.Logger.Audit.Printf("%s\n", encoded)
	}
}

func (s *Server) adminNetworkActor(r *http.Request) string {
	identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || !identity.Admin || identity.ID == "operator" {
		if cookie, err := r.Cookie("admin_session"); err == nil && s.Store != nil {
			if session, sessionErr := s.Store.GetAdminSession(r.Context(), cookie.Value); sessionErr == nil && session != nil {
				if usernames, exists := s.Store.(interface {
					GetAdminUsername(context.Context, int) (string, error)
				}); exists {
					if username, usernameErr := usernames.GetAdminUsername(r.Context(), session.AdminID); usernameErr == nil && username != "" {
						return username
					}
				}
			}
		}
		return "operator"
	}
	if strings.HasPrefix(identity.ID, "admin-") {
		id, err := strconv.Atoi(strings.TrimPrefix(identity.ID, "admin-"))
		if err == nil {
			if usernames, ok := s.Store.(interface {
				GetAdminUsername(context.Context, int) (string, error)
			}); ok {
				if username, err := usernames.GetAdminUsername(r.Context(), id); err == nil && username != "" {
					return username
				}
			}
		}
	}
	return "operator"
}

func (s *Server) relatedAdminIPBlockEvents(r *http.Request, blocks []adminIPBlock) map[string][]adminBlockRelatedEvent {
	result := make(map[string][]adminBlockRelatedEvent)
	if strings.TrimSpace(s.LogDir) == "" || len(blocks) == 0 {
		return result
	}
	file, err := os.Open(filepath.Join(s.LogDir, "audit.log"))
	if err != nil {
		return result
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return result
	}
	const maxAuditBytes = 8 << 20
	start := int64(0)
	if info.Size() > maxAuditBytes {
		start = info.Size() - maxAuditBytes
	}
	reader := bufio.NewReader(io.NewSectionReader(file, start, info.Size()-start))
	for {
		line, readErr := reader.ReadString('\n')
		var entry struct {
			Event     string `json:"event"`
			IP        string `json:"ip"`
			CIDR      string `json:"cidr"`
			Timestamp string `json:"timestamp"`
		}
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Event != "" {
			target := entry.IP
			if target == "" {
				target = entry.CIDR
			}
			if target != "" {
				_, eventPrefix, eventPrefixErr := canonicalIPOrPrefix(target)
				for _, block := range blocks {
					key := block.IP
					if block.CIDR != "" {
						key = block.CIDR
					}
					_, blockPrefix, blockPrefixErr := canonicalIPOrPrefix(key)
					if eventPrefixErr != nil || blockPrefixErr != nil || !blockPrefix.Contains(eventPrefix.Addr()) && !eventPrefix.Contains(blockPrefix.Addr()) {
						continue
					}
					result[key] = append(result[key], adminBlockRelatedEvent{
						Timestamp: entry.Timestamp,
						Name:      entry.Event,
						URL:       prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/logs") + "?type=audit&q=" + url.QueryEscape(target),
					})
				}
			}
		}
		if readErr != nil {
			break
		}
	}
	return result
}

func writeAdminIPBlockCSV(w http.ResponseWriter, blocks []adminIPBlock) error {
	const maxExportedIPBlocks = 10000
	if len(blocks) > maxExportedIPBlocks {
		return fmt.Errorf("IP block export exceeds %d rows", maxExportedIPBlocks)
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="blocked-ips.csv"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writer := csv.NewWriter(w)
	if err := writer.Write([]string{"ip", "cidr", "type", "reason", "blocked_at", "expires_at", "offense_count", "auto_blocked", "blocked_by"}); err != nil {
		return err
	}
	for _, block := range blocks {
		expires := ""
		if block.ExpiresAt != nil {
			expires = block.ExpiresAt.UTC().Format(time.RFC3339)
		}
		if err := writer.Write([]string{block.IP, block.CIDR, block.Type, block.Reason, block.BlockedAt.UTC().Format(time.RFC3339), expires, strconv.Itoa(block.OffenseCount), strconv.FormatBool(block.AutoBlocked), block.BlockedBy}); err != nil {
			return err
		}
	}
	writer.Flush()
	return writer.Error()
}
