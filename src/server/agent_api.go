package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

const (
	agentMaxRequestBytes       = 1 << 20
	agentMaxSamples            = 100
	agentMaxCustomMetricsBytes = 1024
)

type agentResponse struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Scope           string    `json:"scope"`
	Hostname        string    `json:"hostname,omitempty"`
	OS              string    `json:"os,omitempty"`
	Arch            string    `json:"arch,omitempty"`
	Version         string    `json:"version,omitempty"`
	Tags            []string  `json:"tags"`
	Status          string    `json:"status"`
	UptimeSeconds   int64     `json:"uptime_seconds"`
	IntervalSeconds int       `json:"interval_seconds"`
	IPAddress       string    `json:"ip_address,omitempty"`
	ConnectedAt     time.Time `json:"connected_at,omitempty"`
	LastSeenAt      time.Time `json:"last_seen_at,omitempty"`
	CreatedAt       time.Time `json:"created_at"`
}

type agentRequestIdentity struct {
	scope, ownerID string
	token          apiTokenIdentity
}

func agentRouteName(r *http.Request) string {
	if name := chi.URLParam(r, "name"); name != "" {
		return name
	}
	return chi.URLParam(r, "agentID")
}

func (s *Server) agentAccountIdentity(r *http.Request) (agentRequestIdentity, bool) {
	id, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || id.Scope == "agent" {
		return agentRequestIdentity{}, false
	}
	if id.Admin {
		adminID, authenticated := adminIDFromRequest(r)
		if !authenticated {
			return agentRequestIdentity{}, false
		}
		return agentRequestIdentity{scope: "admin", ownerID: strconv.Itoa(adminID), token: id}, true
	}
	if id.UserID != "" && (id.Scope == "" || id.Scope == "global" || id.Scope == "read" || id.Scope == "read-write") {
		return agentRequestIdentity{scope: "user", ownerID: id.UserID, token: id}, true
	}
	return agentRequestIdentity{}, false
}

func (s *Server) agentStore(w http.ResponseWriter) (store.AgentStore, bool) {
	v, ok := s.Store.(store.AgentStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SERVICE_UNAVAILABLE", "message": "Agent storage is unavailable"})
	}
	return v, ok
}

func (s *Server) handleAgentCollectionAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.agentAccountIdentity(r)
	if !ok {
		s.writeBearerError(w, http.StatusForbidden, "insufficient_scope")
		return
	}
	st, ok := s.agentStore(w)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		items, err := st.ListManagedAgents(r.Context(), identity.scope, identity.ownerID, time.Now().UTC())
		if err != nil {
			writeAgentError(w, 500, "SERVER_ERROR", "Unable to list agents")
			return
		}
		views := make([]agentResponse, 0, len(items))
		for _, item := range items {
			views = append(views, agentAPIResponse(item))
		}
		writeAgentJSON(w, 200, map[string]any{"items": views, "count": len(views)})
	case http.MethodPost:
		var input struct {
			Name               string   `json:"name"`
			Tags               []string `json:"tags"`
			RegistrationWindow string   `json:"registration_window"`
		}
		if err := decodeAgentJSON(w, r, &input, 16<<10); err != nil {
			writeAgentError(w, 400, "INVALID_REQUEST", "Invalid agent request")
			return
		}
		name := strings.TrimSpace(input.Name)
		if len(name) > 128 || strings.ContainsAny(name, "/\\\x00") {
			writeAgentError(w, 422, "VALIDATION_ERROR", "Agent name is invalid")
			return
		}
		tags, err := normalizeAgentTags(input.Tags)
		if err != nil {
			writeAgentError(w, 422, "VALIDATION_ERROR", "Agent tags are invalid")
			return
		}
		window := map[string]time.Duration{"1h": time.Hour, "1 hour": time.Hour, "24h": 24 * time.Hour, "24 hours": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "7 days": 7 * 24 * time.Hour, "never": 0, "no limit": 0, "": 24 * time.Hour}[strings.ToLower(strings.TrimSpace(input.RegistrationWindow))]
		if input.RegistrationWindow != "" {
			if _, valid := map[string]bool{"1h": true, "1 hour": true, "24h": true, "24 hours": true, "7d": true, "7 days": true, "never": true, "no limit": true}[strings.ToLower(strings.TrimSpace(input.RegistrationWindow))]; !valid {
				writeAgentError(w, 422, "VALIDATION_ERROR", "Registration window is invalid")
				return
			}
		}
		agentID, err := newAgentID()
		if err != nil {
			writeAgentError(w, 500, "SERVER_ERROR", "Unable to create agent")
			return
		}
		if name == "" {
			name = "pending-" + agentID[:8]
		}
		if existing, loadErr := st.ListManagedAgents(r.Context(), identity.scope, identity.ownerID, time.Now().UTC()); loadErr != nil {
			writeAgentError(w, 503, "SERVICE_UNAVAILABLE", "Agent list is unavailable")
			return
		} else {
			for _, item := range existing {
				if strings.EqualFold(item.Name, name) {
					writeAgentError(w, 409, "CONFLICT", "An agent with that name already exists")
					return
				}
			}
		}
		tokenValue, err := generateAgentToken(identity.scope)
		if err != nil {
			writeAgentError(w, 500, "SERVER_ERROR", "Unable to create agent token")
			return
		}
		hash := sha256.Sum256([]byte(tokenValue))
		now := time.Now().UTC()
		expires := (*time.Time)(nil)
		if window > 0 {
			v := now.Add(window)
			expires = &v
		}
		token := &model.APIToken{ID: "pending", OwnerType: identity.scope, OwnerID: identity.ownerID, Name: "agent-" + agentID, Token: hex.EncodeToString(hash[:]), TokenPrefix: tokenValue[:8], TokenLast4: tokenValue[len(tokenValue)-4:], Scope: "agent", AgentID: agentID, ExpiresAt: expires, CreatedAt: now}
		tokens, ok := s.Store.(store.UnifiedAPITokenStore)
		if !ok {
			writeAgentError(w, 503, "SERVICE_UNAVAILABLE", "Token storage is unavailable")
			return
		}
		if err := tokens.CreateOwnedAPIToken(r.Context(), token); err != nil {
			writeAgentError(w, 409, "CONFLICT", "Unable to create an agent with these details")
			return
		}
		a := store.ManagedAgent{ID: agentID, Name: name, Scope: identity.scope, OwnerID: identity.ownerID, TokenID: token.ID, Tags: encodeAgentTags(tags), Status: "pending", IntervalSeconds: 30, CreatedAt: now, UpdatedAt: now, RegistrationExpiresAt: expires}
		if err := st.CreateManagedAgent(r.Context(), a); err != nil {
			_, _ = tokens.DeleteOwnedAPIToken(r.Context(), identity.scope, identity.ownerID, token.ID)
			writeAgentError(w, 409, "CONFLICT", "An agent with that name already exists")
			return
		}
		s.auditNetworkSecurity(r, "agent.created", map[string]any{"agent_id": agentID, "scope": identity.scope, "owner_id": identity.ownerID, "actor": s.agentAuditActor(identity)})
		writeAgentJSON(w, http.StatusCreated, map[string]any{"id": agentID, "name": name, "scope": identity.scope, "tags": tags, "registration_expires_at": expires, "token": tokenValue, "status": "pending"})
	default:
		writeAgentError(w, 405, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (s *Server) handleAgentItemAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.agentAccountIdentity(r)
	if !ok {
		s.writeBearerError(w, 403, "insufficient_scope")
		return
	}
	st, ok := s.agentStore(w)
	if !ok {
		return
	}
	id := agentRouteName(r)
	if id == "" {
		id = chi.URLParam(r, "name")
	}
	a, err := st.GetManagedAgent(r.Context(), identity.scope, identity.ownerID, id, time.Now().UTC())
	if err != nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to load agent")
		return
	}
	if a == nil {
		writeAgentError(w, 404, "NOT_FOUND", "Agent not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		writeAgentJSON(w, 200, agentAPIResponse(*a))
	case http.MethodPatch:
		var input struct {
			Name *string   `json:"name"`
			Tags *[]string `json:"tags"`
		}
		if err := decodeAgentJSON(w, r, &input, 16<<10); err != nil {
			writeAgentError(w, 400, "INVALID_REQUEST", "Invalid agent update")
			return
		}
		if input.Name == nil && input.Tags == nil {
			writeAgentError(w, 422, "VALIDATION_ERROR", "No agent fields were provided")
			return
		}
		if input.Name != nil {
			name := strings.TrimSpace(*input.Name)
			if name == "" || len(name) > 128 || strings.ContainsAny(name, "/\\\x00") {
				writeAgentError(w, 422, "VALIDATION_ERROR", "Agent name is invalid")
				return
			}
			a.Name = name
		}
		if input.Tags != nil {
			tags, err := normalizeAgentTags(*input.Tags)
			if err != nil {
				writeAgentError(w, 422, "VALIDATION_ERROR", "Agent tags are invalid")
				return
			}
			a.Tags = encodeAgentTags(tags)
		}
		if err := st.UpdateManagedAgent(r.Context(), *a); err != nil {
			writeAgentError(w, 409, "CONFLICT", "Unable to update agent")
			return
		}
		s.auditNetworkSecurity(r, "agent.updated", map[string]any{"agent_id": a.ID, "scope": identity.scope, "owner_id": identity.ownerID, "actor": s.agentAuditActor(identity)})
		writeAgentJSON(w, 200, a)
	case http.MethodDelete:
		if identity.scope == "admin" && !s.consumeAdminTokenStrictLimit(w, r) {
			return
		}
		deleted, err := st.DeleteManagedAgent(r.Context(), identity.scope, identity.ownerID, a.ID)
		if err != nil {
			writeAgentError(w, 500, "SERVER_ERROR", "Unable to remove agent and revoke its token")
			return
		}
		if !deleted {
			writeAgentError(w, 404, "NOT_FOUND", "Agent not found")
			return
		}
		s.auditNetworkSecurity(r, "agent.removed", map[string]any{"agent_id": a.ID, "scope": identity.scope, "owner_id": identity.ownerID, "actor": s.agentAuditActor(identity)})
		w.WriteHeader(http.StatusNoContent)
	default:
		writeAgentError(w, 405, "METHOD_NOT_ALLOWED", "Method not allowed")
	}
}

func (s *Server) handleAgentTokenAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.agentAccountIdentity(r)
	if !ok {
		s.writeBearerError(w, 403, "insufficient_scope")
		return
	}
	st, ok := s.agentStore(w)
	if !ok {
		return
	}
	id := agentRouteName(r)
	if id == "" {
		id = chi.URLParam(r, "name")
	}
	a, err := st.GetManagedAgent(r.Context(), identity.scope, identity.ownerID, id, time.Now().UTC())
	if err != nil || a == nil {
		writeAgentError(w, 404, "NOT_FOUND", "Agent not found")
		return
	}
	tokenValue, err := generateAgentToken(identity.scope)
	if err != nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to regenerate agent token")
		return
	}
	hash := sha256.Sum256([]byte(tokenValue))
	now := time.Now().UTC()
	tokenStore, ok := s.Store.(store.UnifiedAPITokenStore)
	if !ok {
		writeAgentError(w, 503, "SERVICE_UNAVAILABLE", "Token storage is unavailable")
		return
	}
	token, err := tokenStore.GetOwnedAPIToken(r.Context(), a.TokenID)
	if err != nil || token == nil {
		writeAgentError(w, 503, "SERVICE_UNAVAILABLE", "Agent token is unavailable")
		return
	}
	updated, err := tokenStore.RotateOwnedAPIToken(r.Context(), identity.scope, identity.ownerID, token.ID, hex.EncodeToString(hash[:]), tokenValue[:8], tokenValue[len(tokenValue)-4:], now)
	if err != nil || !updated {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to regenerate agent token")
		return
	}
	s.auditNetworkSecurity(r, "agent.token_regenerated", map[string]any{"agent_id": a.ID, "scope": identity.scope, "owner_id": identity.ownerID, "actor": s.agentAuditActor(identity)})
	writeAgentJSON(w, 200, map[string]any{"id": a.ID, "token": tokenValue, "token_prefix": tokenValue[:8], "token_last4": tokenValue[len(tokenValue)-4:], "created_at": now})
}

func (s *Server) handleAgentMetricsAPI(w http.ResponseWriter, r *http.Request) {
	identity, ok := s.agentAccountIdentity(r)
	if !ok {
		s.writeBearerError(w, 403, "insufficient_scope")
		return
	}
	st, ok := s.agentStore(w)
	if !ok {
		return
	}
	id := agentRouteName(r)
	if id == "" {
		id = chi.URLParam(r, "name")
	}
	a, err := st.GetManagedAgent(r.Context(), identity.scope, identity.ownerID, id, time.Now().UTC())
	if err != nil || a == nil {
		writeAgentError(w, 404, "NOT_FOUND", "Agent not found")
		return
	}
	limit, offset := 100, 0
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, _ = strconv.Atoi(value)
	}
	if value := r.URL.Query().Get("offset"); value != "" {
		offset, _ = strconv.Atoi(value)
	}
	if limit < 1 || limit > 1000 || offset < 0 {
		writeAgentError(w, 422, "VALIDATION_ERROR", "History pagination is invalid")
		return
	}
	from, err := parseAgentTime(r.URL.Query().Get("from"))
	if err != nil {
		writeAgentError(w, 422, "VALIDATION_ERROR", "History date range is invalid")
		return
	}
	to, err := parseAgentTime(r.URL.Query().Get("to"))
	if err != nil || !from.IsZero() && !to.IsZero() && to.Before(from) {
		writeAgentError(w, 422, "VALIDATION_ERROR", "History date range is invalid")
		return
	}
	rows, total, err := st.ListAgentMetrics(r.Context(), identity.scope, identity.ownerID, a.ID, from, to, limit, offset)
	if err != nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to load agent history")
		return
	}
	writeAgentJSON(w, 200, map[string]any{"items": rows, "count": total, "limit": limit, "offset": offset})
}

func (s *Server) agentProtocolIdentity(w http.ResponseWriter, r *http.Request) (apiTokenIdentity, store.AgentStore, bool) {
	id, ok := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	if !ok || id.Scope != "agent" || id.AgentID == "" {
		s.writeBearerError(w, 401, "invalid_token")
		return apiTokenIdentity{}, nil, false
	}
	st, ok := s.agentStore(w)
	return id, st, ok
}

func (s *Server) handleAgentRegisterAPI(w http.ResponseWriter, r *http.Request) {
	id, st, ok := s.agentProtocolIdentity(w, r)
	if !ok {
		return
	}
	scope, ownerID, valid := agentTokenOwner(id)
	if !valid {
		writeAgentError(w, 403, "FORBIDDEN", "Agent token owner is invalid")
		return
	}
	var input struct {
		Hostname        string   `json:"hostname"`
		OS              string   `json:"os"`
		Arch            string   `json:"arch"`
		Version         string   `json:"version"`
		Tags            []string `json:"tags"`
		IntervalSeconds int      `json:"interval_seconds"`
		DisplayName     string   `json:"display_name"`
	}
	if err := decodeAgentJSON(w, r, &input, 32<<10); err != nil {
		writeAgentError(w, 400, "INVALID_REQUEST", "Invalid registration request")
		return
	}
	tags, err := normalizeAgentTags(input.Tags)
	if err != nil || !validAgentLabel(input.Hostname, 255) || !validAgentLabel(input.OS, 32) || !validAgentLabel(input.Arch, 32) || !validAgentLabel(input.Version, 64) || input.IntervalSeconds < 1 || input.IntervalSeconds > 3600 {
		writeAgentError(w, 422, "VALIDATION_ERROR", "Agent registration fields are invalid")
		return
	}
	name := strings.TrimSpace(input.DisplayName)
	if name == "" {
		name = shortAgentHostname(input.Hostname)
	}
	if len(name) > 128 || name == "" {
		writeAgentError(w, 422, "VALIDATION_ERROR", "Agent name is invalid")
		return
	}
	a, err := st.GetManagedAgent(r.Context(), scope, ownerID, id.AgentID, time.Now().UTC())
	if err != nil || a == nil {
		writeAgentError(w, 404, "NOT_FOUND", "Agent enrollment not found")
		return
	}
	if a.Name != "pending-"+a.ID[:8] {
		name = a.Name
	}
	a.Name = name
	a.Hostname = input.Hostname
	a.OS = input.OS
	a.Arch = input.Arch
	a.Version = input.Version
	a.Tags = encodeAgentTags(tags)
	a.IntervalSeconds = input.IntervalSeconds
	a.IPAddress = peerIP(r.RemoteAddr)
	claimed, err := st.RegisterManagedAgent(r.Context(), *a, id.TokenID, time.Now().UTC())
	if err != nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to register agent")
		return
	}
	if !claimed {
		writeAgentError(w, 409, "CONFLICT", "Agent registration token has already been used or expired")
		return
	}
	if err := st.ActivateAgentCredential(r.Context(), id.TokenID, id.AgentID); err != nil {
		if rollbackErr := st.RollbackManagedAgentRegistration(r.Context(), id.AgentID); rollbackErr != nil && s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("agent registration rollback failed for %s after credential activation error: %v", id.AgentID, rollbackErr)
		}
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to activate the agent credential")
		return
	}
	registeredAgent, err := st.GetManagedAgent(r.Context(), scope, ownerID, id.AgentID, time.Now().UTC())
	if err != nil || registeredAgent == nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Agent registered but its details could not be loaded")
		return
	}
	s.notifyAgentConnection(r, *registeredAgent, true)
	s.auditNetworkSecurity(r, "agent.registered", map[string]any{"agent_id": id.AgentID, "scope": scope, "owner_id": ownerID})
	writeAgentJSON(w, 200, map[string]any{"id": id.AgentID, "name": registeredAgent.Name, "status": "online"})
}

func (s *Server) handleAgentHeartbeatAPI(w http.ResponseWriter, r *http.Request) {
	id, st, ok := s.agentProtocolIdentity(w, r)
	if !ok {
		return
	}
	var input struct {
		UptimeSeconds   int64  `json:"uptime_seconds"`
		IntervalSeconds int    `json:"interval_seconds"`
		Version         string `json:"version"`
		UpdateAvailable string `json:"update_available"`
	}
	if err := decodeAgentJSON(w, r, &input, 16<<10); err != nil || input.UptimeSeconds < 0 || input.IntervalSeconds < 1 || input.IntervalSeconds > 3600 || len(input.Version) > 64 || len(input.UpdateAvailable) > 64 {
		writeAgentError(w, 400, "INVALID_REQUEST", "Invalid heartbeat")
		return
	}
	scope, _, _ := agentTokenOwner(id)
	previous, _ := st.GetManagedAgent(r.Context(), scope, agentOwnerID(id), id.AgentID, time.Now().UTC())
	updated, err := st.HeartbeatManagedAgent(r.Context(), scope, id.AgentID, time.Now().UTC(), peerIP(r.RemoteAddr), input.UptimeSeconds, input.IntervalSeconds, input.Version)
	if err != nil {
		writeAgentError(w, 500, "SERVER_ERROR", "Unable to store heartbeat")
		return
	}
	if !updated {
		writeAgentError(w, 404, "NOT_FOUND", "Agent enrollment not found")
		return
	}
	if previous != nil && previous.Status == "offline" {
		previous.Status = "online"
		s.notifyAgentConnection(r, *previous, true)
	}
	writeAgentJSON(w, 200, map[string]any{"status": "online", "received_at": time.Now().UTC()})
}

func agentOwnerID(identity apiTokenIdentity) string {
	_, ownerID, _ := agentTokenOwner(identity)
	return ownerID
}

func (s *Server) notifyAgentConnection(r *http.Request, agent store.ManagedAgent, online bool) {
	language, _ := requestLanguage(r)
	s.notifyAgentConnectionContext(r.Context(), language, agent, online)
}

func (s *Server) notifyAgentConnectionContext(ctx context.Context, language string, agent store.ManagedAgent, online bool) {
	catalog, err := i18n.Resolve(language)
	if err != nil {
		return
	}
	event := "agent_connected"
	state, titleKey, messageKey := "connected", "notifications.agent_connected", "notifications.agent_connected_message"
	if !online {
		event, state = "agent_disconnected", "disconnected"
		titleKey, messageKey = "notifications.agent_disconnected", "notifications.agent_disconnected_message"
	}
	link := "/users/agents/" + url.PathEscape(agent.ID)
	if agent.Scope == "admin" {
		link = "/server/" + configuredAdminPath(s.Config) + "/agents/" + url.PathEscape(agent.ID)
		adminTitleKey := "notifications.admin_event_agent_connected"
		if !online {
			adminTitleKey = "notifications.admin_event_agent_disconnected"
		}
		message := fmt.Sprintf("%s has %s. Agent is now %s for admin scope.", agent.Name, state, map[bool]string{true: "sending data", false: "offline"}[online])
		if err := s.NotifyAdminEvent(ctx, event, map[bool]string{true: "success", false: "warning"}[online], catalog.T(adminTitleKey, nil), message, link); err != nil && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: agent connection notification failed event=%s", event)
		}
		return
	}
	if owner, err := s.Store.GetUser(ctx, agent.OwnerID); err == nil && owner != nil {
		message := catalog.T(messageKey, map[string]string{"name": agent.Name})
		if err := s.createUserNotification(ctx, agent.OwnerID, map[bool]string{true: "success", false: "warning"}[online], titleKey, message, link); err != nil && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: agent connection notification failed event=%s", event)
		}
		adminMessage := fmt.Sprintf("%s has %s for user %s.", agent.Name, state, owner.Username)
		adminTitleKey := "notifications.admin_event_agent_connected"
		if !online {
			adminTitleKey = "notifications.admin_event_agent_disconnected"
		}
		if err := s.NotifyAdminEvent(ctx, event, map[bool]string{true: "success", false: "warning"}[online], catalog.T(adminTitleKey, nil), adminMessage, link); err != nil && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: agent connection notification failed event=%s", event)
		}
	}
}

func (s *Server) handleAgentPolicyAPI(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.agentProtocolIdentity(w, r); !ok {
		return
	}
	afterSeq := r.URL.Query().Get("after_seq")
	if afterSeq != "" {
		sequence, err := strconv.ParseInt(afterSeq, 10, 64)
		if err != nil || sequence < 0 {
			writeAgentError(w, http.StatusUnprocessableEntity, "VALIDATION_ERROR", "Policy sequence is invalid")
			return
		}
	}
	writeAgentJSON(w, http.StatusOK, []any{})
}

func (s *Server) handleAgentReportAPI(w http.ResponseWriter, r *http.Request) {
	id, st, ok := s.agentProtocolIdentity(w, r)
	if !ok {
		return
	}
	var input struct {
		Samples []json.RawMessage `json:"samples"`
	}
	if err := decodeAgentJSON(w, r, &input, agentMaxRequestBytes); err != nil || len(input.Samples) == 0 || len(input.Samples) > agentMaxSamples {
		writeAgentError(w, 413, "PAYLOAD_TOO_LARGE", "Agent report is invalid or exceeds the sample limit")
		return
	}
	samples := make([]store.AgentMetricSample, 0, len(input.Samples))
	for _, raw := range input.Samples {
		sample, err := decodeAgentSample(raw)
		if err != nil || len(samples) > 0 && sample.RecordedAt.Before(samples[len(samples)-1].RecordedAt) {
			writeAgentError(w, 422, "VALIDATION_ERROR", "Agent samples must be valid and oldest first")
			return
		}
		samples = append(samples, sample)
	}
	scope, _, _ := agentTokenOwner(id)
	previous, _ := st.GetManagedAgent(r.Context(), scope, agentOwnerID(id), id.AgentID, time.Now().UTC())
	if err := st.InsertAgentMetrics(r.Context(), scope, id.AgentID, samples); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeAgentError(w, 404, "NOT_FOUND", "Agent enrollment not found")
		} else {
			writeAgentError(w, 500, "SERVER_ERROR", "Unable to store agent report")
		}
		return
	}
	if previous != nil && previous.Status == "offline" {
		previous.Status = "online"
		s.notifyAgentConnection(r, *previous, true)
	}
	writeAgentJSON(w, 202, map[string]any{"accepted": len(samples)})
}

func agentTokenOwner(id apiTokenIdentity) (string, string, bool) {
	if id.Admin && strings.HasPrefix(id.Owner, "admin:") {
		return "admin", strings.TrimPrefix(id.Owner, "admin:"), true
	}
	if id.UserID != "" {
		return "user", id.UserID, true
	}
	return "", "", false
}
func (s *Server) agentAuditActor(identity agentRequestIdentity) string {
	if identity.scope == "admin" {
		return s.adminNetworkActorFromOwner(identity.ownerID)
	}
	return "user:" + identity.ownerID
}
func (s *Server) adminNetworkActorFromOwner(owner string) string { return "admin:" + owner }
func newAgentID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}
func generateAgentToken(scope string) (string, error) {
	prefix := map[string]string{"admin": "adm_", "user": "usr_", "org": "org_"}[scope]
	if prefix == "" {
		return "", errors.New("invalid agent owner")
	}
	suffix, err := handler.GenerateTokenSuffix(32)
	return prefix + suffix, err
}
func normalizeAgentTags(tags []string) ([]string, error) {
	if len(tags) > 32 {
		return nil, errors.New("too many agent tags")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		if len(tag) > 64 || strings.ContainsAny(tag, "\x00,\n\r") {
			return nil, errors.New("invalid tag")
		}
		key := strings.ToLower(tag)
		if !seen[key] {
			seen[key] = true
			out = append(out, tag)
		}
	}
	return out, nil
}
func encodeAgentTags(tags []string) string { b, _ := json.Marshal(tags); return string(b) }
func shortAgentHostname(host string) string {
	host = strings.TrimSpace(host)
	if i := strings.IndexByte(host, '.'); i >= 0 {
		host = host[:i]
	}
	return host
}
func validAgentLabel(value string, max int) bool {
	return strings.TrimSpace(value) != "" && len(value) <= max && !strings.ContainsAny(value, "\x00\r\n")
}
func decodeAgentJSON(w http.ResponseWriter, r *http.Request, dst any, max int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, max)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("multiple JSON values")
	}
	return nil
}
func writeAgentJSON(w http.ResponseWriter, status int, data any) {
	writeUserJSON(w, status, map[string]any{"ok": true, "data": data})
}
func writeAgentError(w http.ResponseWriter, status int, code, message string) {
	writeUserJSON(w, status, map[string]any{"ok": false, "error": code, "message": message, "details": map[string]any{}})
}
func parseAgentTime(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
func decodeAgentSample(raw json.RawMessage) (store.AgentMetricSample, error) {
	var input struct {
		RecordedAt       string          `json:"recorded_at"`
		CPUPercent       *float64        `json:"cpu_percent"`
		MemoryPercent    *float64        `json:"memory_percent"`
		MemoryUsedBytes  *int64          `json:"memory_used_bytes"`
		MemoryTotalBytes *int64          `json:"memory_total_bytes"`
		DiskPercent      *float64        `json:"disk_percent"`
		DiskUsedBytes    *int64          `json:"disk_used_bytes"`
		DiskTotalBytes   *int64          `json:"disk_total_bytes"`
		NetworkRXBytes   *int64          `json:"network_rx_bytes"`
		NetworkTXBytes   *int64          `json:"network_tx_bytes"`
		Load1            *float64        `json:"load_1"`
		Load5            *float64        `json:"load_5"`
		Load15           *float64        `json:"load_15"`
		CustomMetrics    json.RawMessage `json:"custom_metrics"`
	}
	if len(raw) > 8192 {
		return store.AgentMetricSample{}, errors.New("sample too large")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil {
		return store.AgentMetricSample{}, err
	}
	recorded, err := time.Parse(time.RFC3339, input.RecordedAt)
	_, offset := recorded.Zone()
	if err != nil || offset != 0 {
		return store.AgentMetricSample{}, errors.New("recorded_at must be UTC RFC3339")
	}
	for _, v := range []*float64{input.CPUPercent, input.MemoryPercent, input.DiskPercent, input.Load1, input.Load5, input.Load15} {
		if v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0)) {
			return store.AgentMetricSample{}, errors.New("non-finite metric")
		}
	}
	for _, v := range []*float64{input.CPUPercent, input.MemoryPercent, input.DiskPercent} {
		if v != nil && (*v < 0 || *v > 100) {
			return store.AgentMetricSample{}, errors.New("percentage outside bounds")
		}
	}
	for _, v := range []*int64{input.MemoryUsedBytes, input.MemoryTotalBytes, input.DiskUsedBytes, input.DiskTotalBytes, input.NetworkRXBytes, input.NetworkTXBytes} {
		if v != nil && *v < 0 {
			return store.AgentMetricSample{}, errors.New("byte metric outside bounds")
		}
	}
	custom, err := validateAgentCustomMetrics(input.CustomMetrics)
	if err != nil {
		return store.AgentMetricSample{}, err
	}
	return store.AgentMetricSample{RecordedAt: recorded.UTC(), CPUPercent: input.CPUPercent, MemoryPercent: input.MemoryPercent, MemoryUsedBytes: input.MemoryUsedBytes, MemoryTotalBytes: input.MemoryTotalBytes, DiskPercent: input.DiskPercent, DiskUsedBytes: input.DiskUsedBytes, DiskTotalBytes: input.DiskTotalBytes, NetworkRXBytes: input.NetworkRXBytes, NetworkTXBytes: input.NetworkTXBytes, Load1: input.Load1, Load5: input.Load5, Load15: input.Load15, CustomMetrics: custom}, nil
}
func validateAgentCustomMetrics(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage(`{}`), nil
	}
	if len(raw) > agentMaxCustomMetricsBytes {
		return nil, errors.New("custom metrics too large")
	}
	var values map[string]json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil || len(values) > 5 {
		return nil, errors.New("invalid custom metrics")
	}
	allowed := map[string]bool{"download_mbps": true, "upload_mbps": true, "ping_ms": true, "jitter_ms": true, "packet_loss": true}
	for key, value := range values {
		if !allowed[key] {
			return nil, errors.New("unknown custom metric")
		}
		var number any
		if err := json.Unmarshal(value, &number); err != nil {
			return nil, errors.New("invalid custom metric")
		}
		n, ok := number.(float64)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1e9 {
			return nil, errors.New("custom metric outside bounds")
		}
		if key == "packet_loss" && n > 100 {
			return nil, errors.New("packet_loss outside bounds")
		}
	}
	encoded, err := json.Marshal(values)
	return encoded, err
}

func agentAPIResponse(a store.ManagedAgent) agentResponse {
	var tags []string
	_ = json.Unmarshal([]byte(a.Tags), &tags)
	if tags == nil {
		tags = []string{}
	}
	return agentResponse{ID: a.ID, Name: a.Name, Scope: a.Scope, Hostname: a.Hostname, OS: a.OS, Arch: a.Arch, Version: a.Version, Tags: tags, Status: a.Status, UptimeSeconds: a.UptimeSeconds, IntervalSeconds: a.IntervalSeconds, IPAddress: a.IPAddress, ConnectedAt: a.ConnectedAt, LastSeenAt: a.LastSeenAt, CreatedAt: a.CreatedAt}
}

var _ = (*store.SQLiteStore)(nil)
