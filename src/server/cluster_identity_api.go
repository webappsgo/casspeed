package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

func (s *Server) handleClusterIdentityAPI(w http.ResponseWriter, r *http.Request) {
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok || s.Store == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if !s.validClusterIdentityCredential(r.Context(), state, r.Header.Get("Authorization")) {
		s.recordFailedAuthentication(r)
		s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
		return
	}

	nodeID, clusterID, role, primaryURL := s.clusterIdentity(r.Context(), state)
	adminPath := "administration"
	apiBase := "/api/v1"
	if s.Config != nil {
		if value := strings.Trim(strings.TrimSpace(s.Config.Server.AdminPath), "/"); value != "" {
			adminPath = value
		}
		apiBase = s.Config.APIBasePath()
	}
	joinURL := ""
	if primaryURL != "" {
		joinURL = strings.TrimRight(primaryURL, "/") + apiBase + "/server/" + adminPath + "/nodes/join"
	}
	s.instanceIDMu.Lock()
	if s.instanceID == "" {
		s.instanceID = randomClusterInstanceID()
	}
	instanceID := s.instanceID
	s.instanceIDMu.Unlock()
	var cluster any
	if clusterID != "" {
		cluster = clusterID
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"instance_id": instanceID,
		"node_id":     nodeID,
		"cluster_id":  cluster,
		"role":        role,
		"primary_url": primaryURL,
		"join_url":    joinURL,
	}})
}

func (s *Server) validClusterIdentityCredential(ctx context.Context, state store.ClusterStateStore, authorization string) bool {
	if s.validClusterAPIKey(ctx, state, authorization) {
		return true
	}
	if !strings.HasPrefix(authorization, "Bearer ") {
		return false
	}
	key := strings.TrimPrefix(authorization, "Bearer ")
	seed := os.Getenv("CLUSTER_API_KEY")
	if !validClusterAPIKeyFormat(key) || !validClusterAPIKeyFormat(seed) {
		return false
	}
	stored, err := state.GetClusterState(ctx, "cluster.api_key_hash")
	if err != nil || stored != "" {
		return false
	}
	clusterID, err := state.GetClusterState(ctx, "cluster.id")
	if err != nil || clusterID != "" {
		return false
	}
	got, want := sha256.Sum256([]byte(key)), sha256.Sum256([]byte(seed))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

func (s *Server) validClusterAPIKey(ctx context.Context, state store.ClusterStateStore, authorization string) bool {
	if !strings.HasPrefix(authorization, "Bearer ") {
		return false
	}
	key := strings.TrimPrefix(authorization, "Bearer ")
	if !validClusterAPIKeyFormat(key) {
		return false
	}
	stored, err := state.GetClusterState(ctx, "cluster.api_key_hash")
	if err != nil || len(stored) != sha256.Size*2 {
		return false
	}
	want, err := hex.DecodeString(stored)
	if err != nil || len(want) != sha256.Size {
		return false
	}
	got := sha256.Sum256([]byte(key))
	return subtle.ConstantTimeCompare(got[:], want) == 1
}

func (s *Server) clusterAPIKeyIdentity(ctx context.Context, key string) bool {
	state, ok := s.Store.(store.ClusterStateStore)
	return ok && validClusterAPIKeyFormat(key) && s.validClusterAPIKey(ctx, state, "Bearer "+key)
}

func (s *Server) handleClusterAPIKey(w http.ResponseWriter, r *http.Request) {
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok || state == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	switch r.Method {
	case http.MethodPut:
		var input struct {
			Key string `json:"key"`
		}
		if err := decodeComplianceJSON(w, r, &input); err != nil || !validClusterAPIKeyFormat(input.Key) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		hash := sha256.Sum256([]byte(input.Key))
		encoded := hex.EncodeToString(hash[:])
		if err := state.SetClusterState(r.Context(), "cluster.api_key_hash", encoded, nil); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		_ = state.SetClusterState(r.Context(), "cluster.api_key_initialized", "1", nil)
		if s.Logger != nil {
			s.Logger.AuditLog("cluster.api_key_set", map[string]interface{}{"actor": clusterAuditActor(r)})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		if err := state.SetClusterState(r.Context(), "cluster.api_key_hash", "", nil); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		_ = state.SetClusterState(r.Context(), "cluster.api_key_initialized", "1", nil)
		if s.Logger != nil {
			s.Logger.AuditLog("cluster.api_key_removed", map[string]interface{}{"actor": clusterAuditActor(r)})
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		w.Header().Set("Allow", "PUT, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func clusterAuditActor(r *http.Request) string {
	if identity, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); ok && identity.Owner == "cluster_api_key" {
		return "cluster_api_key"
	}
	return "operator"
}

func clusterAPIKeyHash(key string) string {
	digest := sha256.Sum256([]byte(key))
	return hex.EncodeToString(digest[:])
}

func (s *Server) seedClusterAPIKey(ctx context.Context) {
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok || state == nil {
		return
	}
	key := os.Getenv("CLUSTER_API_KEY")
	if key != "" && !validClusterAPIKeyFormat(key) {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("CLUSTER_API_KEY is invalid: must contain 64 to 512 printable ASCII characters")
		}
		key = ""
	}
	stored, err := state.GetClusterState(ctx, "cluster.api_key_hash")
	if err != nil {
		return
	}
	initialized, markerErr := state.GetClusterState(ctx, "cluster.api_key_initialized")
	if stored == "" && markerErr == nil && initialized == "" {
		clusterID, clusterErr := state.GetClusterState(ctx, "cluster.id")
		if clusterErr == nil && clusterID != "" {
			_, _, role, _ := s.clusterIdentity(ctx, state)
			if role != "primary" {
				return
			}
			if key != "" {
				if seeded, seedErr := state.CompareAndSwapClusterState(ctx, "cluster.api_key_hash", "", clusterAPIKeyHash(key), nil); seedErr == nil && seeded {
					stored = clusterAPIKeyHash(key)
					if s.Logger != nil {
						s.Logger.AuditLog("cluster.api_key_set", map[string]interface{}{"actor": "cluster_initialization"})
					}
				}
			}
			_, _ = state.CompareAndSwapClusterState(ctx, "cluster.api_key_initialized", "", "1", nil)
		}
	}
	if stored != "" && s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("WARN: CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it.")
	}
}

func clusterAPIURLAllowed(raw string) (string, error) {
	return clusterAPIURLAllowedWithLookup(raw, net.DefaultResolver.LookupIPAddr)
}

func clusterAPIURLAllowedWithLookup(raw string, lookup func(context.Context, string) ([]net.IPAddr, error)) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", fmt.Errorf("CLUSTER_API_SERVER must be an HTTP(S) origin without a path")
	}
	if parsed.Scheme == "http" {
		host := strings.Trim(strings.TrimSuffix(parsed.Hostname(), "."), "[]")
		ip := net.ParseIP(host)
		if ip != nil && !ip.IsLoopback() && !ip.IsPrivate() {
			return "", fmt.Errorf("plain HTTP is allowed only for loopback, private, or single-label hosts")
		}
		if ip == nil && strings.Contains(host, ".") {
			if lookup == nil {
				return "", fmt.Errorf("plain HTTP cluster API host must resolve to private addresses")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			addresses, lookupErr := lookup(ctx, host)
			cancel()
			if lookupErr != nil || len(addresses) == 0 {
				return "", fmt.Errorf("plain HTTP cluster API host must resolve to private addresses")
			}
			for _, address := range addresses {
				resolved, ok := netip.AddrFromSlice(address.IP)
				if !ok || !clusterAPIAddressAllowed(resolved, true) {
					return "", fmt.Errorf("plain HTTP cluster API host must resolve only to private addresses")
				}
			}
		}
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

func validClusterAPIKeyFormat(value string) bool {
	if len(value) < 64 || len(value) > 512 {
		return false
	}
	for _, character := range value {
		if character < '!' || character > '~' {
			return false
		}
	}
	return true
}

func (s *Server) clusterIdentity(ctx context.Context, state store.ClusterStateStore) (string, string, string, string) {
	nodeID, publicURL := "", ""
	if s.Config != nil {
		nodeID = strings.TrimSpace(s.Config.Server.Cluster.NodeID)
		publicURL = strings.TrimSpace(s.Config.Server.Cluster.PublicURL)
		if publicURL == "" && s.Config.Server.FQDN != "" {
			publicURL = "https://" + strings.TrimSpace(s.Config.Server.FQDN)
		}
	}
	encodedID, err := state.GetClusterState(ctx, "cluster.id")
	if err != nil || encodedID == "" {
		return nodeID, "", "standalone", publicURL
	}
	var clusterID string
	if err := json.Unmarshal([]byte(encodedID), &clusterID); err != nil || clusterID == "" {
		return nodeID, "", "standalone", publicURL
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nodeID, "", "standalone", publicURL
	}
	role := "member"
	_, primaryRecord, _ := readClusterPrimary(ctx, state)
	primaryID := primaryRecord.NodeID
	if primaryID == "" {
		if nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC()); err == nil && len(nodes) > 0 {
			primaryID = nodes[0].ID
		}
	}
	if nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC()); err == nil {
		for _, node := range nodes {
			if node.ID == primaryID {
				if node.ID == nodeID {
					role = "primary"
				}
				if node.PublicURL != "" {
					publicURL = node.PublicURL
				}
				break
			}
		}
	}
	return nodeID, clusterID, role, publicURL
}

func randomClusterInstanceID() string {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(value[:])
}
