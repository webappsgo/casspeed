package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/handler"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
	"golang.org/x/net/publicsuffix"
)

var complianceFileMu sync.Mutex

type adminBreachEvent struct {
	At        time.Time `json:"at"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Details   string    `json:"details,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
}

type adminBreachAuditEvent struct {
	Event string                 `json:"event"`
	Data  map[string]interface{} `json:"data"`
}

type adminBreach struct {
	ID                          string                  `json:"id"`
	Status                      string                  `json:"status"`
	Severity                    string                  `json:"severity"`
	Type                        string                  `json:"type"`
	Summary                     string                  `json:"summary"`
	Description                 string                  `json:"description"`
	OccurredAt                  time.Time               `json:"occurred_at,omitempty"`
	DiscoveredAt                time.Time               `json:"discovered_at,omitempty"`
	DetectedAt                  time.Time               `json:"-"`
	DetectedBy                  string                  `json:"detected_by"`
	DetectionMethod             string                  `json:"detection_method"`
	AffectedData                []string                `json:"affected_data"`
	AffectedUsers               int                     `json:"affected_count"`
	ContainedAt                 *time.Time              `json:"contained_at,omitempty"`
	NotifiedAt                  *time.Time              `json:"notified_at,omitempty"`
	NotificationCounts          string                  `json:"-"`
	NotificationCountsAudited   bool                    `json:"-"`
	NotificationSnapshotAudited bool                    `json:"-"`
	PendingAuditEvents          []adminBreachAuditEvent `json:"-"`
	ResolvedAt                  *time.Time              `json:"resolved_at,omitempty"`
	RootCause                   string                  `json:"root_cause,omitempty"`
	Remediation                 string                  `json:"remediation,omitempty"`
	Containment                 string                  `json:"containment,omitempty"`
	Timeline                    []adminBreachEvent      `json:"timeline"`
	Compliance                  []string                `json:"compliance"`
	NotifyDeadline              time.Time               `json:"notify_deadline"`
	databaseExpectedStatus      *string
	databaseExpectedUpdated     int64
	databaseExpectedEvents      int
	databaseCreatedAt           int64
}

func (breach *adminBreach) UnmarshalJSON(raw []byte) error {
	type breachWithoutMethods adminBreach
	var decoded breachWithoutMethods
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return err
	}
	*breach = adminBreach(decoded)
	var legacy map[string]json.RawMessage
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return err
	}
	if value, ok := legacy["notification_counts"]; ok {
		if err := json.Unmarshal(value, &breach.NotificationCounts); err != nil {
			return err
		}
	}
	if value, ok := legacy["notification_counts_audited"]; ok {
		if err := json.Unmarshal(value, &breach.NotificationCountsAudited); err != nil {
			return err
		}
	}
	if value, ok := legacy["notification_snapshot_audited"]; ok {
		if err := json.Unmarshal(value, &breach.NotificationSnapshotAudited); err != nil {
			return err
		}
	}
	if value, ok := legacy["pending_audit_events"]; ok {
		if err := json.Unmarshal(value, &breach.PendingAuditEvents); err != nil {
			return err
		}
	}
	if _, current := legacy["affected_count"]; !current {
		if encoded, exists := legacy["affected_users"]; exists {
			if err := json.Unmarshal(encoded, &breach.AffectedUsers); err != nil {
				return err
			}
		}
	}
	if encoded, exists := legacy["detected_at"]; exists {
		if err := json.Unmarshal(encoded, &breach.DetectedAt); err != nil {
			return err
		}
		if breach.DiscoveredAt.IsZero() {
			breach.DiscoveredAt = breach.DetectedAt
		}
	}
	return nil
}

type adminBreachStore struct {
	Breaches []adminBreach           `json:"breaches"`
	Reports  []adminComplianceReport `json:"reports,omitempty"`
	revision *int64
}

type adminComplianceReport struct {
	ID                      string         `json:"id"`
	GeneratedAt             time.Time      `json:"generated_at"`
	Status                  string         `json:"status"`
	Snapshot                map[string]any `json:"snapshot"`
	Standard                string         `json:"-"`
	RequestedBy             string         `json:"-"`
	CreatedAt               time.Time      `json:"-"`
	StartedAt               *time.Time     `json:"-"`
	ReadyAt                 *time.Time     `json:"-"`
	ExpiresAt               *time.Time     `json:"-"`
	SHA256                  string         `json:"-"`
	Error                   string         `json:"-"`
	databaseExpectedState   *string
	databaseExpectedUpdated int64
	databaseUpdatedAt       int64
}

type complianceStandard struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Region      string `json:"region"`
	Enabled     bool   `json:"enabled"`
}

var casspeedComplianceStandards = []complianceStandard{
	{ID: "gdpr", Name: "General Data Protection Regulation", Region: "EU/EEA"},
	{ID: "ccpa", Name: "California Consumer Privacy Act", Region: "California, USA"},
	{ID: "hipaa", Name: "Health Insurance Portability and Accountability Act", Region: "USA Healthcare"},
	{ID: "soc2", Name: "Service Organization Control 2", Region: "USA (Trust Services)"},
	{ID: "pci_dss", Name: "Payment Card Industry Data Security Standard", Region: "Global (Payments)"},
	{ID: "iso27001", Name: "Information Security Management", Region: "Global"},
	{ID: "fedramp", Name: "Federal Risk and Authorization Management", Region: "USA Government"},
	{ID: "lgpd", Name: "Lei Geral de Proteção de Dados", Region: "Brazil"},
	{ID: "pipeda", Name: "Personal Information Protection and Electronic Documents Act", Region: "Canada"},
	{ID: "appi", Name: "Act on Protection of Personal Information", Region: "Japan"},
	{ID: "pdpa", Name: "Personal Data Protection Act", Region: "Singapore"},
}

func (s *Server) adminBreachPath() string {
	return filepath.Join(filepath.Dir(s.ConfigPath), "compliance-breaches.json")
}

func (s *Server) loadLegacyAdminBreaches() (adminBreachStore, error) {
	var data adminBreachStore
	raw, err := os.ReadFile(s.adminBreachPath())
	if errors.Is(err, os.ErrNotExist) {
		return adminBreachStore{Breaches: []adminBreach{}}, nil
	}
	if err != nil {
		return data, err
	}
	key := s.currentEncryptionKey()
	if len(key) != 32 {
		return data, errors.New("compliance encryption key is unavailable")
	}
	var envelope struct {
		Version    int    `json:"version"`
		Nonce      []byte `json:"nonce"`
		Ciphertext []byte `json:"ciphertext"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || envelope.Version != 1 {
		return data, errors.New("compliance breach data has an invalid format")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return data, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return data, err
	}
	plaintext, err := aead.Open(nil, envelope.Nonce, envelope.Ciphertext, []byte("casspeed-compliance-breaches-v1"))
	if err != nil {
		previous := s.previousEncryptionKeyForRead()
		if len(previous) != 32 {
			return data, errors.New("compliance breach data failed authentication")
		}
		plaintext, err = decryptAEADEnvelope(previous, append(append([]byte(nil), envelope.Nonce...), envelope.Ciphertext...), []byte("casspeed-compliance-breaches-v1"))
		if err != nil {
			return data, errors.New("compliance breach data failed authentication")
		}
	}
	if err := json.Unmarshal(plaintext, &data); err != nil {
		return data, err
	}
	if data.Breaches == nil {
		data.Breaches = []adminBreach{}
	}
	return data, nil
}

func marshalAdminBreaches(data adminBreachStore) ([]byte, error) {
	type persistedBreach struct {
		adminBreach
		NotificationCounts          string                  `json:"notification_counts,omitempty"`
		NotificationCountsAudited   bool                    `json:"notification_counts_audited,omitempty"`
		NotificationSnapshotAudited bool                    `json:"notification_snapshot_audited,omitempty"`
		PendingAuditEvents          []adminBreachAuditEvent `json:"pending_audit_events,omitempty"`
	}
	persisted := struct {
		Breaches []persistedBreach       `json:"breaches"`
		Reports  []adminComplianceReport `json:"reports,omitempty"`
	}{Breaches: make([]persistedBreach, 0, len(data.Breaches)), Reports: data.Reports}
	for _, breach := range data.Breaches {
		persisted.Breaches = append(persisted.Breaches, persistedBreach{adminBreach: breach, NotificationCounts: breach.NotificationCounts, NotificationCountsAudited: breach.NotificationCountsAudited, NotificationSnapshotAudited: breach.NotificationSnapshotAudited, PendingAuditEvents: breach.PendingAuditEvents})
	}
	return json.Marshal(persisted)
}

func (s *Server) saveLegacyAdminBreaches(data adminBreachStore) error {
	path := s.adminBreachPath()
	key := s.currentEncryptionKey()
	if len(key) != 32 {
		return errors.New("compliance encryption key is unavailable")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	plaintext, err := marshalAdminBreaches(data)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	envelope := struct {
		Version    int    `json:"version"`
		Nonce      []byte `json:"nonce"`
		Ciphertext []byte `json:"ciphertext"`
	}{Version: 1, Nonce: nonce, Ciphertext: aead.Seal(nil, nonce, plaintext, []byte("casspeed-compliance-breaches-v1"))}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".compliance-breaches-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err = tmp.Chmod(0600); err == nil {
		_, err = tmp.Write(append(encoded, '\n'))
	}
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmpName, path)
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func (s *Server) loadAdminBreaches() (adminBreachStore, error) {
	database, ok := s.Store.(store.ComplianceDatabaseStore)
	if !ok {
		return s.loadLegacyAdminBreaches()
	}
	state, err := database.LoadComplianceDatabaseState(context.Background())
	if err != nil {
		return adminBreachStore{}, err
	}
	if !state.LegacyMigrated {
		legacy, legacyErr := s.loadLegacyAdminBreaches()
		if legacyErr != nil {
			return adminBreachStore{}, fmt.Errorf("read legacy compliance data: %w", legacyErr)
		}
		knownBreaches := make(map[string]struct{}, len(state.Breaches))
		for _, breach := range state.Breaches {
			knownBreaches[breach.ID] = struct{}{}
		}
		for _, breach := range legacy.Breaches {
			if _, exists := knownBreaches[breach.ID]; !exists {
				state.Breaches = append(state.Breaches, breachToDatabase(breach))
			}
		}
		knownReports := make(map[string]struct{}, len(state.Reports))
		for _, report := range state.Reports {
			knownReports[report.ID] = struct{}{}
		}
		for _, report := range legacy.Reports {
			if _, exists := knownReports[report.ID]; !exists {
				state.Reports = append(state.Reports, reportToDatabase(report))
			}
		}
		if state.Revision, err = database.SaveComplianceDatabaseState(context.Background(), state); err != nil {
			return adminBreachStore{}, fmt.Errorf("import legacy compliance data: %w", err)
		}
		if err := os.Remove(s.adminBreachPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return adminBreachStore{}, fmt.Errorf("remove imported compliance file: %w", err)
		}
		state, err = database.LoadComplianceDatabaseState(context.Background())
		if err != nil {
			return adminBreachStore{}, err
		}
	}
	data, err := breachStoreFromDatabase(state)
	if err != nil {
		return adminBreachStore{}, err
	}
	now := time.Now().UTC()
	recovered := false
	for index := range data.Reports {
		report := &data.Reports[index]
		if report.Status == "running" && report.StartedAt != nil && now.Sub(*report.StartedAt) > 10*time.Minute {
			report.Status = "queued"
			report.StartedAt = nil
			recovered = true
		}
	}
	if recovered {
		if err := s.saveAdminBreaches(data); err != nil {
			return adminBreachStore{}, err
		}
	}
	return data, nil
}

func (s *Server) saveAdminBreaches(data adminBreachStore) error {
	database, ok := s.Store.(store.ComplianceDatabaseStore)
	if !ok {
		return s.saveLegacyAdminBreaches(data)
	}
	state := store.ComplianceDatabaseState{Breaches: make([]store.ComplianceDatabaseBreach, 0, len(data.Breaches)), Reports: make([]store.ComplianceDatabaseReport, 0, len(data.Reports))}
	if data.revision != nil {
		state.Revision = *data.revision
	}
	for _, breach := range data.Breaches {
		state.Breaches = append(state.Breaches, breachToDatabase(breach))
	}
	for _, report := range data.Reports {
		state.Reports = append(state.Reports, reportToDatabase(report))
	}
	revision, err := database.SaveComplianceDatabaseState(context.Background(), state)
	if err != nil {
		return err
	}
	if data.revision != nil {
		*data.revision = revision
	} else {
		data.revision = &revision
	}
	for index := range data.Breaches {
		data.Breaches[index].databaseExpectedStatus = state.Breaches[index].ExpectedStatus
		data.Breaches[index].databaseExpectedUpdated = state.Breaches[index].ExpectedUpdated
		data.Breaches[index].databaseExpectedEvents = len(data.Breaches[index].Timeline)
		data.Breaches[index].databaseCreatedAt = state.Breaches[index].CreatedAt
	}
	for index := range data.Reports {
		data.Reports[index].databaseExpectedState = state.Reports[index].ExpectedState
		data.Reports[index].databaseExpectedUpdated = state.Reports[index].ExpectedUpdated
		data.Reports[index].databaseUpdatedAt = state.Reports[index].UpdatedAt
		data.Reports[index].CreatedAt = state.Reports[index].CreatedAt
	}
	return nil
}

func writeComplianceStoreError(w http.ResponseWriter, r *http.Request, err error) {
	status := http.StatusInternalServerError
	if errors.Is(err, store.ErrComplianceStateConflict) {
		status = http.StatusConflict
	}
	writeUserJSON(w, status, map[string]any{"ok": false, "error": localizedHTTPMessage(r, status)})
}

func breachToDatabase(breach adminBreach) store.ComplianceDatabaseBreach {
	affectedData, _ := json.Marshal(breach.AffectedData)
	compliance, _ := json.Marshal(breach.Compliance)
	metadata, _ := json.Marshal(struct {
		NotificationCounts          string                  `json:"notification_counts,omitempty"`
		NotificationCountsAudited   bool                    `json:"notification_counts_audited,omitempty"`
		NotificationSnapshotAudited bool                    `json:"notification_snapshot_audited,omitempty"`
		PendingAuditEvents          []adminBreachAuditEvent `json:"pending_audit_events,omitempty"`
		Timeline                    []adminBreachEvent      `json:"timeline_metadata,omitempty"`
	}{breach.NotificationCounts, breach.NotificationCountsAudited, breach.NotificationSnapshotAudited, breach.PendingAuditEvents, breach.Timeline})
	createdAt := breach.databaseCreatedAt
	if createdAt == 0 {
		createdAt = breach.DiscoveredAt.UTC().Unix()
		if breach.DiscoveredAt.IsZero() {
			createdAt = time.Now().UTC().Unix()
		}
	}
	result := store.ComplianceDatabaseBreach{ID: breach.ID, Status: breach.Status, Severity: breach.Severity, Type: breach.Type, Summary: breach.Summary, Description: breach.Description, OccurredAt: breach.OccurredAt, DiscoveredAt: breach.DiscoveredAt, DetectedBy: breach.DetectedBy, DetectionMethod: breach.DetectionMethod, AffectedDataJSON: string(affectedData), AffectedCount: breach.AffectedUsers, Containment: breach.Containment, RootCause: breach.RootCause, Remediation: breach.Remediation, ContainedAt: breach.ContainedAt, NotifiedAt: breach.NotifiedAt, ResolvedAt: breach.ResolvedAt, ComplianceJSON: string(compliance), NotifyDeadline: breach.NotifyDeadline, MetadataJSON: metadata, ExpectedStatus: breach.databaseExpectedStatus, ExpectedUpdated: breach.databaseExpectedUpdated, ExpectedEvents: breach.databaseExpectedEvents, CreatedAt: createdAt, UpdatedAt: breach.databaseExpectedUpdated}
	for _, event := range breach.Timeline {
		result.Events = append(result.Events, store.ComplianceDatabaseEvent{At: event.At, Actor: event.Actor, Action: event.Action, Details: event.Details})
	}
	return result
}

func reportToDatabase(report adminComplianceReport) store.ComplianceDatabaseReport {
	snapshot, _ := json.Marshal(report.Snapshot)
	createdAt := report.CreatedAt
	if createdAt.IsZero() {
		createdAt = report.GeneratedAt
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	return store.ComplianceDatabaseReport{ID: report.ID, Standard: report.Standard, State: report.Status, RequestedBy: report.RequestedBy, CreatedAt: createdAt, StartedAt: report.StartedAt, ReadyAt: report.ReadyAt, ExpiresAt: report.ExpiresAt, Snapshot: snapshot, SHA256: report.SHA256, Error: report.Error, ExpectedState: report.databaseExpectedState, ExpectedUpdated: report.databaseExpectedUpdated, UpdatedAt: report.databaseUpdatedAt}
}

func breachStoreFromDatabase(state store.ComplianceDatabaseState) (adminBreachStore, error) {
	data := adminBreachStore{Breaches: make([]adminBreach, 0, len(state.Breaches)), Reports: make([]adminComplianceReport, 0, len(state.Reports)), revision: &state.Revision}
	for _, record := range state.Breaches {
		var affected []string
		var compliance []string
		var metadata struct {
			NotificationCounts          string                  `json:"notification_counts"`
			NotificationCountsAudited   bool                    `json:"notification_counts_audited"`
			NotificationSnapshotAudited bool                    `json:"notification_snapshot_audited"`
			PendingAuditEvents          []adminBreachAuditEvent `json:"pending_audit_events"`
			Timeline                    []adminBreachEvent      `json:"timeline_metadata"`
		}
		if err := json.Unmarshal([]byte(record.AffectedDataJSON), &affected); err != nil {
			return data, err
		}
		if err := json.Unmarshal([]byte(record.ComplianceJSON), &compliance); err != nil {
			return data, err
		}
		if err := json.Unmarshal(record.MetadataJSON, &metadata); err != nil {
			return data, err
		}
		breach := adminBreach{ID: record.ID, Status: record.Status, Severity: record.Severity, Type: record.Type, Summary: record.Summary, Description: record.Description, OccurredAt: record.OccurredAt, DiscoveredAt: record.DiscoveredAt, DetectedAt: record.DiscoveredAt, DetectedBy: record.DetectedBy, DetectionMethod: record.DetectionMethod, AffectedData: affected, AffectedUsers: record.AffectedCount, Containment: record.Containment, RootCause: record.RootCause, Remediation: record.Remediation, ContainedAt: record.ContainedAt, NotifiedAt: record.NotifiedAt, ResolvedAt: record.ResolvedAt, Compliance: compliance, NotifyDeadline: record.NotifyDeadline, NotificationCounts: metadata.NotificationCounts, NotificationCountsAudited: metadata.NotificationCountsAudited, NotificationSnapshotAudited: metadata.NotificationSnapshotAudited, PendingAuditEvents: metadata.PendingAuditEvents, databaseExpectedStatus: record.ExpectedStatus, databaseExpectedUpdated: record.ExpectedUpdated, databaseExpectedEvents: record.ExpectedEvents, databaseCreatedAt: record.CreatedAt}
		for index, event := range record.Events {
			if index < len(metadata.Timeline) && metadata.Timeline[index].At.Equal(event.At) && metadata.Timeline[index].Action == event.Action {
				breach.Timeline = append(breach.Timeline, metadata.Timeline[index])
			} else {
				breach.Timeline = append(breach.Timeline, adminBreachEvent{At: event.At, Actor: event.Actor, Action: event.Action, Details: event.Details})
			}
		}
		data.Breaches = append(data.Breaches, breach)
	}
	for _, record := range state.Reports {
		var snapshot map[string]any
		if len(record.Snapshot) > 0 && string(record.Snapshot) != "null" {
			if err := json.Unmarshal(record.Snapshot, &snapshot); err != nil {
				return data, err
			}
		}
		data.Reports = append(data.Reports, adminComplianceReport{ID: record.ID, GeneratedAt: record.CreatedAt, Status: record.State, Snapshot: snapshot, Standard: record.Standard, RequestedBy: record.RequestedBy, CreatedAt: record.CreatedAt, StartedAt: record.StartedAt, ReadyAt: record.ReadyAt, ExpiresAt: record.ExpiresAt, SHA256: record.SHA256, Error: record.Error, databaseExpectedState: record.ExpectedState, databaseExpectedUpdated: record.ExpectedUpdated, databaseUpdatedAt: record.UpdatedAt})
	}
	return data, nil
}

func (s *Server) handleAdminComplianceAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	if strings.Contains(path, "/compliance/breaches") {
		s.handleAdminBreachesAPI(w, r)
		return
	}
	switch {
	case strings.HasSuffix(path, "/compliance/standards") && r.Method == http.MethodGet:
		standards := s.complianceStandards()
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "standards": standards})
	case strings.HasSuffix(path, "/compliance/standards") && r.Method == http.MethodPatch:
		var input struct {
			Standard string `json:"standard"`
			Enabled  *bool  `json:"enabled"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || input.Enabled == nil || !knownComplianceStandard(input.Standard) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		if s.Config == nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Lock()
		if s.Config.Server.Compliance == nil {
			s.Config.Server.Compliance = make(map[string]bool)
		}
		previous := s.Config.Server.Compliance[input.Standard]
		s.Config.Server.Compliance[input.Standard] = *input.Enabled
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Compliance[input.Standard] = previous
			s.configMu.Unlock()
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		s.configMu.Unlock()
		if previous != *input.Enabled && s.Logger != nil && s.Logger.Audit != nil {
			action := "compliance.standard_disabled"
			if *input.Enabled {
				action = "compliance.standard_enabled"
			}
			actor, _ := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
			event, _ := json.Marshal(map[string]any{"event": action, "standard": input.Standard, "previous": previous, "enabled": *input.Enabled, "actor": actor.Owner, "timestamp": time.Now().UTC().Format(time.RFC3339Nano)})
			s.Logger.Audit.Printf("%s\n", event)
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "standard": input.Standard, "enabled": *input.Enabled})
	case strings.HasSuffix(path, "/compliance/audit") && r.Method == http.MethodGet:
		complianceFileMu.Lock()
		defer complianceFileMu.Unlock()
		data, err := s.loadAdminBreaches()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		events := make([]map[string]any, 0)
		appendEvent := func(breachID string, event adminBreachEvent, index int) {
			name := "compliance.breach." + event.Action
			cursorValue := event.At.UTC().Format(time.RFC3339Nano) + "|" + breachID + "|" + strconv.Itoa(index)
			events = append(events, map[string]any{"breach_id": breachID, "timestamp": event.At, "actor": event.Actor, "event": name, "source_ip": event.SourceIP, "user_agent": complianceSafeUserAgent(event.UserAgent), "cursor": base64.RawURLEncoding.EncodeToString([]byte(cursorValue))})
		}
		for _, breach := range data.Breaches {
			for index, event := range breach.Timeline {
				appendEvent(breach.ID, event, index)
			}
		}
		sort.Slice(events, func(i, j int) bool {
			return events[i]["timestamp"].(time.Time).After(events[j]["timestamp"].(time.Time))
		})
		filtered, nextCursor, err := filterComplianceAuditEvents(events, r.URL.Query())
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "events": filtered, "next_cursor": nextCursor})
	case strings.HasSuffix(path, "/compliance/report") && r.Method == http.MethodPost:
		s.handleAdminComplianceReportCreate(w, r)
	case strings.Contains(path, "/compliance/report/") && r.Method == http.MethodGet:
		s.handleAdminComplianceReportRead(w, r)
	case path == strings.TrimSuffix(configuredAdminAPIPath(s.Config), "/")+"/compliance" && r.Method == http.MethodGet:
		complianceFileMu.Lock()
		data, err := s.loadAdminBreaches()
		complianceFileMu.Unlock()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		active := 0
		for _, breach := range data.Breaches {
			if breach.Status != "resolved" {
				active++
			}
		}
		enabled := make([]string, 0)
		standards := s.complianceStandards()
		for _, standard := range standards {
			if standard.Enabled {
				enabled = append(enabled, standard.ID)
			}
		}
		scores, findings := s.complianceAssessment(standards)
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled_standards": enabled, "breaches": len(data.Breaches), "active_breaches": active, "standards": standards, "scores": scores, "findings": findings})
	default:
		w.Header().Set("Allow", "GET, PATCH, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleAdminComplianceReportCreate(w http.ResponseWriter, r *http.Request) {
	adminID, authenticated := adminIDFromRequest(r)
	if !authenticated {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	var input struct {
		Standard string `json:"standard"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeComplianceJSON(w, r, &input); err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
	}
	input.Standard = strings.ToLower(strings.TrimSpace(input.Standard))
	if input.Standard != "" && !knownComplianceStandard(input.Standard) {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	id, err := s.createAdminComplianceReportFor(input.Standard, strconv.Itoa(adminID))
	if err != nil {
		writeComplianceStoreError(w, r, err)
		return
	}
	s.auditComplianceEvent(r, "compliance.report_queued", id, "", "queued")
	go s.generateAdminComplianceReport(id, input.Standard)
	writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "report_id": id, "status": "queued"})
}

func (s *Server) createAdminComplianceReport() (string, error) {
	return s.createAdminComplianceReportFor("", "")
}

func (s *Server) createAdminComplianceReportFor(standard, requestedBy string) (string, error) {
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return "", err
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	id := "cr_" + hex.EncodeToString(random[:])
	now := time.Now().UTC()
	data.Reports = append(data.Reports, adminComplianceReport{ID: id, GeneratedAt: now, CreatedAt: now, Standard: standard, RequestedBy: requestedBy, Status: "queued"})
	if err := s.saveAdminBreaches(data); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Server) generateAdminComplianceReport(id, standardID string) {
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		complianceFileMu.Unlock()
		return
	}
	claimed := false
	for index := range data.Reports {
		if data.Reports[index].ID == id && data.Reports[index].Status == "queued" {
			now := time.Now().UTC()
			data.Reports[index].Status = "running"
			data.Reports[index].StartedAt = &now
			claimed = s.saveAdminBreaches(data) == nil
			break
		}
	}
	complianceFileMu.Unlock()
	if !claimed {
		return
	}
	standards := s.complianceStandards()
	selectedStandards := make([]complianceStandard, 0, len(standards))
	if standardID != "" {
		for _, standard := range standards {
			if standard.ID == standardID {
				selectedStandards = append(selectedStandards, standard)
				break
			}
		}
	} else {
		for _, standard := range standards {
			if standard.Enabled {
				selectedStandards = append(selectedStandards, standard)
			}
		}
	}
	standardCodes := make([]string, 0, len(selectedStandards))
	for _, standard := range selectedStandards {
		standardCodes = append(standardCodes, standard.ID)
	}
	scores, findings := s.complianceAssessment(selectedStandards)
	now := time.Now().UTC()
	snapshot := map[string]any{"id": id, "generated_at": now, "standards": standardCodes, "scores": scores, "findings": findings}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		s.markAdminComplianceReportFailed(id, "REPORT_GENERATION_FAILED")
		return
	}
	digest := sha256.Sum256(encoded)
	complianceFileMu.Lock()
	data, err = s.loadAdminBreaches()
	if err != nil {
		complianceFileMu.Unlock()
		return
	}
	for index := range data.Reports {
		if data.Reports[index].ID != id || data.Reports[index].Status != "running" {
			continue
		}
		data.Reports[index].GeneratedAt = now
		data.Reports[index].Status = "ready"
		data.Reports[index].Snapshot = snapshot
		data.Reports[index].ReadyAt = &now
		expires := now.Add(7 * 24 * time.Hour)
		data.Reports[index].ExpiresAt = &expires
		data.Reports[index].SHA256 = hex.EncodeToString(digest[:])
		saveErr := s.saveAdminBreaches(data)
		complianceFileMu.Unlock()
		if saveErr == nil && s.Logger != nil && s.Logger.Audit != nil {
			s.Logger.Audit.Printf("compliance.report_ready id=%q\n", id)
		} else if saveErr != nil {
			s.markAdminComplianceReportFailed(id, "REPORT_PERSISTENCE_FAILED")
		}
		return
	}
	complianceFileMu.Unlock()
}

func (s *Server) markAdminComplianceReportFailed(id, errorCode string) {
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		return
	}
	for index := range data.Reports {
		if data.Reports[index].ID != id || data.Reports[index].Status != "running" {
			continue
		}
		data.Reports[index].Status = "failed"
		data.Reports[index].Error = errorCode
		if err := s.saveAdminBreaches(data); err != nil {
			return
		}
		if s.Logger != nil && s.Logger.Audit != nil {
			s.Logger.Audit.Printf("compliance.report_failed id=%q code=%q\n", id, errorCode)
		}
		return
	}
}

func (s *Server) processComplianceReportQueue(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	complianceFileMu.Unlock()
	if err != nil {
		return err
	}
	for _, report := range data.Reports {
		if err := ctx.Err(); err != nil {
			return err
		}
		if report.Status == "queued" {
			s.generateAdminComplianceReport(report.ID, report.Standard)
		}
	}
	return nil
}

func (s *Server) handleAdminComplianceReportRead(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "reportID")
	if id == "" {
		id = strings.TrimPrefix(strings.TrimSuffix(r.URL.Path, "/"), strings.TrimSuffix(configuredAdminAPIPath(s.Config), "/")+"/compliance/report/")
	}
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	for _, report := range data.Reports {
		if report.ID == id {
			if report.ExpiresAt != nil && !report.ExpiresAt.After(time.Now().UTC()) {
				writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
				return
			}
			if report.Status == "queued" || report.Status == "running" {
				writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "report_id": id, "status": report.Status})
				return
			}
			if report.Status == "failed" {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "report_id": id, "code": "REPORT_FAILED", "error": report.Error})
				return
			}
			if report.Status != "ready" {
				writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "report_id": id, "status": report.Status})
				return
			}
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": report.Snapshot})
			return
		}
	}
	writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
}

func parseComplianceUTC(value string) (time.Time, bool) {
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(value))
	if err != nil {
		return time.Time{}, false
	}
	_, offset := parsed.Zone()
	return parsed.UTC(), offset == 0
}

func complianceSourceIP(remote string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remote))
	if err == nil {
		return host
	}
	if net.ParseIP(remote) != nil {
		return remote
	}
	return ""
}

func complianceSafeUserAgent(value string) string {
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}

func (s *Server) auditComplianceEvent(r *http.Request, event, id, oldStatus, newStatus string) {
	if s.Logger == nil {
		return
	}
	actor, _ := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity)
	entry := map[string]any{"event": event, "id": id, "actor": actor.Owner, "timestamp": time.Now().UTC().Format(time.RFC3339Nano), "source_ip": complianceSourceIP(r.RemoteAddr), "user_agent": complianceSafeUserAgent(r.UserAgent()), "old_status": oldStatus, "new_status": newStatus}
	encoded, err := json.Marshal(entry)
	if err == nil {
		s.Logger.Audit.Printf("%s\n", encoded)
	}
}

func filterComplianceAuditEvents(events []map[string]any, query url.Values) ([]map[string]any, string, error) {
	limit := 50
	if raw := query.Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			return nil, "", errors.New("limit must be between 1 and 100")
		}
		limit = parsed
	}
	var after, before time.Time
	for key, target := range map[string]*time.Time{"from": &after, "to": &before} {
		if raw := strings.TrimSpace(query.Get(key)); raw != "" {
			parsed, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return nil, "", fmt.Errorf("%s must be RFC3339", key)
			}
			*target = parsed.UTC()
		}
	}
	if !after.IsZero() && !before.IsZero() && before.Before(after) {
		return nil, "", errors.New("to must not precede from")
	}
	eventType := strings.TrimSpace(query.Get("event_type"))
	filtered := make([]map[string]any, 0, len(events))
	for _, event := range events {
		at := event["timestamp"].(time.Time)
		if eventType != "" && event["event"] != eventType || !after.IsZero() && at.Before(after) || !before.IsZero() && at.After(before) {
			continue
		}
		filtered = append(filtered, event)
	}
	start := 0
	if cursor := strings.TrimSpace(query.Get("cursor")); cursor != "" {
		found := false
		for index, event := range filtered {
			if event["cursor"] == cursor {
				start, found = index+1, true
				break
			}
		}
		if !found {
			return nil, "", errors.New("cursor is invalid or expired")
		}
	}
	if start >= len(filtered) {
		return []map[string]any{}, "", nil
	}
	end := min(start+limit, len(filtered))
	page := make([]map[string]any, 0, end-start)
	nextCursor := ""
	if end < len(filtered) {
		nextCursor = filtered[end-1]["cursor"].(string)
	}
	for _, event := range filtered[start:end] {
		copy := make(map[string]any, len(event)-1)
		for key, value := range event {
			if key != "cursor" {
				copy[key] = value
			}
		}
		page = append(page, copy)
	}
	return page, nextCursor, nil
}

func (s *Server) complianceStandards() []complianceStandard {
	standards := append([]complianceStandard(nil), casspeedComplianceStandards...)
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	for i := range standards {
		standards[i].Enabled = s.Config != nil && s.Config.Server.Compliance[standards[i].ID]
	}
	return standards
}

func knownComplianceStandard(id string) bool {
	for _, standard := range casspeedComplianceStandards {
		if standard.ID == id {
			return true
		}
	}
	return false
}

func configuredAdminAPIPath(cfg *config.Config) string {
	adminPath := "administration"
	if cfg != nil && strings.Trim(cfg.Server.AdminPath, "/") != "" {
		adminPath = strings.Trim(cfg.Server.AdminPath, "/")
	}
	return "/api/v1/server/" + adminPath
}

func (s *Server) handleAdminBreachCreate(w http.ResponseWriter, r *http.Request) {
	adminID, authenticated := adminIDFromRequest(r)
	if !authenticated {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	var input struct {
		OccurredAt      string   `json:"occurred_at"`
		DiscoveredAt    string   `json:"discovered_at"`
		Severity        string   `json:"severity"`
		Type            string   `json:"type"`
		Summary         string   `json:"summary"`
		Description     string   `json:"description"`
		DetectionMethod string   `json:"detection_method"`
		AffectedData    []string `json:"affected_data"`
		AffectedCount   int      `json:"affected_count"`
		Containment     string   `json:"containment"`
	}
	if err := decodeComplianceJSON(w, r, &input); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	occurredAt, occurredOK := parseComplianceUTC(input.OccurredAt)
	discoveredAt, discoveredOK := parseComplianceUTC(input.DiscoveredAt)
	if !occurredOK || !discoveredOK || discoveredAt.Before(occurredAt) || !validBreachInput(input.Severity, input.Type, input.Summary, input.Description, input.DetectionMethod, input.AffectedData, input.AffectedCount) || utf8.RuneCountInString(input.Containment) > 4000 {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	now := time.Now().UTC()
	severity := strings.ToLower(input.Severity)
	method := strings.ToLower(input.DetectionMethod)
	deadline := breachDeadline(severity, now)
	actor := strconv.Itoa(adminID)
	enabledStandards := make([]string, 0)
	for _, standard := range s.complianceStandards() {
		if standard.Enabled {
			enabledStandards = append(enabledStandards, standard.ID)
		}
	}
	breach := adminBreach{ID: "br_" + hex.EncodeToString(random[:]), Status: "detected", Severity: severity, Type: strings.TrimSpace(input.Type), Summary: strings.TrimSpace(input.Summary), Description: strings.TrimSpace(input.Description), OccurredAt: occurredAt, DiscoveredAt: discoveredAt, DetectedAt: discoveredAt, DetectedBy: actor, DetectionMethod: method, AffectedData: normalizedUnique(input.AffectedData), AffectedUsers: input.AffectedCount, Containment: strings.TrimSpace(input.Containment), Timeline: []adminBreachEvent{{At: now, Actor: actor, Action: "detected", SourceIP: complianceSourceIP(r.RemoteAddr), UserAgent: complianceSafeUserAgent(r.UserAgent())}}, Compliance: enabledStandards, NotifyDeadline: deadline}
	breach.PendingAuditEvents = []adminBreachAuditEvent{{Event: "compliance.breach.created", Data: map[string]interface{}{"breach_id": breach.ID, "actor_id": actor, "source": "api", "ip": r.RemoteAddr}}}
	data.Breaches = append(data.Breaches, breach)
	breach = data.Breaches[len(data.Breaches)-1]
	if err := s.saveAdminBreaches(data); err != nil {
		writeComplianceStoreError(w, r, err)
		return
	}
	if err := s.flushBreachAuditEvents(&data, &data.Breaches[len(data.Breaches)-1]); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "breach": breach})
}

func (s *Server) handleAdminBreachesAPI(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if id == "" {
		id = chi.URLParam(r, "breach_id")
	}
	if id == "" && r.Method == http.MethodGet {
		complianceFileMu.Lock()
		data, err := s.loadAdminBreaches()
		complianceFileMu.Unlock()
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "breaches": data.Breaches})
		return
	}
	if id == "" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		s.handleAdminBreachCreate(w, r)
		return
	}
	if r.Method == http.MethodGet {
		s.adminBreachRead(w, r, id)
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, PATCH, POST")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	s.adminBreachMutate(w, r, id)
}

func (s *Server) adminBreachRead(w http.ResponseWriter, r *http.Request, id string) {
	complianceFileMu.Lock()
	data, err := s.loadAdminBreaches()
	complianceFileMu.Unlock()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	breach := findAdminBreach(data.Breaches, id)
	if breach == nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	switch {
	case strings.HasSuffix(r.URL.Path, "/affected"):
		notifications, ok := s.Store.(store.BreachNotificationStore)
		if !ok {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		counts, err := notifications.CountBreachNotifications(r.Context(), breach.ID)
		if err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "affected_count": breach.AffectedUsers, "affected_data": breach.AffectedData, "notifications": counts})
	case strings.HasSuffix(r.URL.Path, "/timeline"):
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "timeline": breach.Timeline})
	case strings.HasSuffix(r.URL.Path, "/report"):
		s.writeBreachAuthorityReport(w, r, *breach)
	default:
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "breach": breach})
	}
}

func (s *Server) writeBreachAuthorityReport(w http.ResponseWriter, r *http.Request, breach adminBreach) {
	authority := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("authority")))
	enabled := false
	for _, standard := range s.complianceStandards() {
		if standard.Enabled && standard.ID == authority {
			enabled = true
			break
		}
	}
	if !enabled {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "AUTHORITY_NOT_ENABLED", "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "md" {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	notifications, ok := s.Store.(store.BreachNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	counts, err := notifications.CountBreachNotifications(r.Context(), breach.ID)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	generated := time.Now().UTC()
	report := map[string]any{
		"breach_id": breach.ID, "standard": authority, "generated_at": generated,
		"severity": breach.Severity, "type": breach.Type, "summary": breach.Summary,
		"description": breach.Description, "occurred_at": breach.OccurredAt,
		"discovered_at": breach.DiscoveredAt, "notify_deadline": breach.NotifyDeadline,
		"affected_count": breach.AffectedUsers, "affected_data": breach.AffectedData,
		"containment": breach.Containment, "root_cause": breach.RootCause,
		"remediation": breach.Remediation, "notifications": counts, "timeline": breach.Timeline,
	}
	actor := s.adminNetworkActor(r)
	if s.Logger == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if err := s.Logger.AuditLogError("compliance.breach_report_generated", map[string]interface{}{"breach_id": breach.ID, "standard": authority, "format": format, "actor": actor}); err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	filename := "breach-" + breach.ID + "-" + authority + "." + format
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if format == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		var timeline strings.Builder
		for _, event := range breach.Timeline {
			fmt.Fprintf(&timeline, "- %s — %s (%s)\n", event.At.UTC().Format(time.RFC3339), event.Action, event.Actor)
		}
		_, _ = fmt.Fprintf(w, "# Breach report draft\n\n- Breach: %s\n- Authority: %s\n- Generated: %s\n- Severity: %s\n- Type: %s\n- Occurred: %s\n- Discovered: %s\n- Notification deadline: %s\n- Estimated affected count: %d\n- Affected data: %s\n- Notifications: queued %d, sent %d, failed %d\n\n## Summary\n\n%s\n\n## Description\n\n%s\n\n## Containment\n\n%s\n\n## Root cause\n\n%s\n\n## Remediation\n\n%s\n\n## Timeline\n\n%s", breach.ID, authority, generated.Format(time.RFC3339), breach.Severity, breach.Type, breach.OccurredAt.Format(time.RFC3339), breach.DiscoveredAt.Format(time.RFC3339), breach.NotifyDeadline.Format(time.RFC3339), breach.AffectedUsers, strings.Join(breach.AffectedData, ", "), counts["queued"], counts["sent"], counts["failed"], breach.Summary, breach.Description, breach.Containment, breach.RootCause, breach.Remediation, timeline.String())
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(report)
}

func (s *Server) adminBreachMutate(w http.ResponseWriter, r *http.Request, id string) {
	adminID, authenticated := adminIDFromRequest(r)
	if !authenticated {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	complianceFileMu.Lock()
	defer complianceFileMu.Unlock()
	data, err := s.loadAdminBreaches()
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	index := -1
	for i := range data.Breaches {
		if data.Breaches[i].ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	breach := &data.Breaches[index]
	actor := strconv.Itoa(adminID)
	var action, details string
	path := strings.TrimSuffix(r.URL.Path, "/")
	switch {
	case path == strings.TrimSuffix(configuredAdminAPIPath(s.Config), "/")+"/compliance/breaches/"+id:
		var input struct {
			Status      *string `json:"status"`
			Containment *string `json:"containment"`
			RootCause   *string `json:"root_cause"`
			Remediation *string `json:"remediation"`
		}
		if decodeComplianceJSON(w, r, &input) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if input.Status != nil && *input.Status != breach.Status && !allowedBreachTransition(breach.Status, *input.Status) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "code": "INVALID_TRANSITION", "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		for _, note := range []*string{input.Containment, input.RootCause, input.Remediation} {
			if note != nil && utf8.RuneCountInString(*note) > 4000 {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
		}
		if breach.Status == "resolved" && (input.Containment != nil || input.RootCause != nil || input.Remediation != nil) {
			writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
			return
		}
		previousStatus := breach.Status
		if input.Status != nil {
			breach.Status, action = *input.Status, *input.Status
			details = "status=" + previousStatus + "->" + *input.Status
			now := time.Now().UTC()
			if *input.Status == "contained" && breach.ContainedAt == nil {
				breach.ContainedAt = &now
			}
			if *input.Status == "resolved" && breach.ResolvedAt == nil {
				breach.ResolvedAt = &now
			}
		}
		if input.Containment != nil {
			breach.Containment = strings.TrimSpace(*input.Containment)
		}
		if input.RootCause != nil {
			breach.RootCause = strings.TrimSpace(*input.RootCause)
		}
		if input.Remediation != nil {
			breach.Remediation = strings.TrimSpace(*input.Remediation)
		}
	case strings.HasSuffix(path, "/investigate"):
		if !allowedBreachTransition(breach.Status, "investigating") {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		breach.Status, action = "investigating", "investigating"
	case strings.HasSuffix(path, "/contain"):
		if !allowedBreachTransition(breach.Status, "contained") {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		now := time.Now().UTC()
		breach.ContainedAt, breach.Status, action = &now, "contained", "contained"
	case strings.HasSuffix(path, "/resolve"):
		var input struct {
			RootCause   *string `json:"root_cause"`
			Remediation *string `json:"remediation"`
		}
		if decodeComplianceJSON(w, r, &input) != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		for _, note := range []*string{input.RootCause, input.Remediation} {
			if note != nil && utf8.RuneCountInString(*note) > 4000 {
				writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
				return
			}
		}
		if !allowedBreachTransition(breach.Status, "resolved") {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		now := time.Now().UTC()
		breach.ResolvedAt, breach.Status, action = &now, "resolved", "resolved"
		if input.RootCause != nil {
			breach.RootCause = strings.TrimSpace(*input.RootCause)
		}
		if input.Remediation != nil {
			breach.Remediation = strings.TrimSpace(*input.Remediation)
		}
	case strings.HasSuffix(path, "/notify"):
		if !allowedBreachTransition(breach.Status, "notifying") {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		if breach.NotifiedAt != nil {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		attemptAt := time.Now().UTC()
		snapshotSize, queued, queueErr := s.snapshotBreachNotificationRecipients(r.Context(), breach.ID, attemptAt)
		if queueErr != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		breach.Status, action = "notifying", "notification_queued"
		details = fmt.Sprintf("snapshot_size=%d queued=%d sent=0 failed=0", snapshotSize, queued)
		breach.Timeline = append(breach.Timeline, adminBreachEvent{At: attemptAt, Actor: actor, Action: action, Details: details, SourceIP: complianceSourceIP(r.RemoteAddr), UserAgent: complianceSafeUserAgent(r.UserAgent())})
		if err := s.saveAdminBreaches(data); err != nil {
			writeComplianceStoreError(w, r, err)
			return
		}
		if err := s.auditBreachNotificationSnapshot(breach); err != nil {
			writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
			return
		}
		if err := s.saveAdminBreaches(data); err != nil {
			writeComplianceStoreError(w, r, err)
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "breach": breach})
		return
	default:
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if action == "" {
		action = "updated"
	}
	breach.Timeline = append(breach.Timeline, adminBreachEvent{At: time.Now().UTC(), Actor: actor, Action: action, Details: details, SourceIP: complianceSourceIP(r.RemoteAddr), UserAgent: complianceSafeUserAgent(r.UserAgent())})
	breach.PendingAuditEvents = append(breach.PendingAuditEvents, adminBreachAuditEvent{Event: "compliance.breach." + action, Data: map[string]interface{}{"breach_id": breach.ID, "actor_id": actor, "source": "api", "ip": r.RemoteAddr}})
	if err := s.saveAdminBreaches(data); err != nil {
		writeComplianceStoreError(w, r, err)
		return
	}
	if err := s.flushBreachAuditEvents(&data, breach); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "breach": breach})
}

func (s *Server) flushBreachAuditEvents(data *adminBreachStore, breach *adminBreach) error {
	if len(breach.PendingAuditEvents) == 0 {
		return nil
	}
	if s.Logger == nil {
		return errors.New("audit logging is unavailable")
	}
	for _, event := range breach.PendingAuditEvents {
		if err := s.Logger.AuditLogError(event.Event, event.Data); err != nil {
			return err
		}
	}
	breach.PendingAuditEvents = nil
	return s.saveAdminBreaches(*data)
}

func (s *Server) handleAdminNodesAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimSuffix(r.URL.Path, "/")
	base := strings.TrimSuffix(configuredAdminAPIPath(s.Config), "/") + "/nodes"
	nodeStore, ok := s.Store.(store.ClusterNodeStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	switch {
	case path == base && r.Method == http.MethodGet:
		now := time.Now().UTC()
		if _, err := s.ensureLocalClusterNode(r, nodeStore, now); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		nodes, err := nodeStore.ListClusterNodes(r.Context(), now)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		items := make([]map[string]any, 0, len(nodes))
		for _, node := range nodes {
			items = append(items, clusterNodeResponse(node))
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "nodes": items})
	case path == base+"/settings" && r.Method == http.MethodGet:
		node, err := s.ensureLocalClusterNode(r, nodeStore, time.Now().UTC())
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": map[string]string{"node_id": node.ID, "display_name": node.DisplayName, "public_url": node.PublicURL}})
	case path == base+"/settings" && r.Method == http.MethodPatch:
		s.handleClusterNodeSettings(w, r, nodeStore)
	case path == base+"/tokens" && r.Method == http.MethodPost:
		s.handleClusterNodeToken(w, r, nodeStore)
	case path == base+"/join" && r.Method == http.MethodPost:
		s.handleClusterNodeJoin(w, r, nodeStore)
	case path == base+"/leave" && r.Method == http.MethodPost:
		s.handleClusterNodeLeave(w, r, nodeStore)
	case strings.HasPrefix(path, base+"/") && r.Method == http.MethodGet:
		nodeID := chi.URLParam(r, "node")
		node, err := nodeStore.GetClusterNode(r.Context(), nodeID, time.Now().UTC())
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		if node == nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "node": clusterNodeDetailResponse(*node)})
	default:
		w.Header().Set("Allow", "GET, POST, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) ensureLocalClusterNode(r *http.Request, nodes store.ClusterNodeStore, now time.Time) (store.ClusterNode, error) {
	hostname, err := os.Hostname()
	if err != nil || strings.TrimSpace(hostname) == "" {
		hostname = "localhost"
	}
	hostname = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(hostname), "."))
	if existing, err := nodes.GetClusterNode(r.Context(), hostname, now); err != nil {
		return store.ClusterNode{}, err
	} else if existing != nil {
		if s.Config != nil {
			identity := config.ClusterIdentityConfig{NodeID: existing.ID, DisplayName: existing.DisplayName, PublicURL: existing.PublicURL, PruneAfter: s.Config.Server.Cluster.PruneAfter}
			if s.Config.Server.Cluster != identity {
				previousIdentity := s.Config.Server.Cluster
				s.Config.Server.Cluster = identity
				if err := config.Save(s.Config, s.ConfigPath); err != nil {
					s.Config.Server.Cluster = previousIdentity
					return store.ClusterNode{}, err
				}
			}
		}
		return *existing, nil
	}
	publicURL := ""
	if s.Config != nil && validClusterPublicURL("https://"+strings.TrimSpace(s.Config.Server.FQDN)) {
		publicURL = "https://" + strings.TrimSpace(s.Config.Server.FQDN)
	}
	defaultID, err := defaultClusterNodeID(hostname)
	if err != nil {
		return store.ClusterNode{}, err
	}
	identity := config.ClusterIdentityConfig{NodeID: defaultID, DisplayName: hostname, PublicURL: publicURL, PruneAfter: s.Config.Server.Cluster.PruneAfter}
	previousIdentity := config.ClusterIdentityConfig{}
	if s.Config != nil {
		previousIdentity = s.Config.Server.Cluster
		if validClusterNodeID(s.Config.Server.Cluster.NodeID) {
			identity.NodeID = s.Config.Server.Cluster.NodeID
		}
		if displayName := strings.TrimSpace(s.Config.Server.Cluster.DisplayName); displayName != "" {
			identity.DisplayName = displayName
		}
		if candidate := strings.TrimSpace(s.Config.Server.Cluster.PublicURL); validClusterPublicURL(candidate) {
			identity.PublicURL = candidate
		}
		s.Config.Server.Cluster = identity
		if err := config.Save(s.Config, s.ConfigPath); err != nil {
			s.Config.Server.Cluster = previousIdentity
			return store.ClusterNode{}, err
		}
	}
	version, commit := s.version, s.commitID
	node := store.ClusterNode{ID: identity.NodeID, Hostname: hostname, PublicURL: identity.PublicURL, DisplayName: identity.DisplayName, Version: version, CommitHash: commit, Status: "healthy", LastHeartbeat: now.UTC(), JoinedAt: now.UTC(), SystemInfo: "{}"}
	if err := nodes.UpsertClusterNode(r.Context(), node); err != nil {
		if s.Config != nil {
			s.Config.Server.Cluster = previousIdentity
			_ = config.Save(s.Config, s.ConfigPath)
		}
		return store.ClusterNode{}, err
	}
	return node, nil
}

func validClusterNodeID(value string) bool {
	return regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`).MatchString(value)
}

func defaultClusterNodeID(hostname string) (string, error) {
	label := strings.ToLower(strings.SplitN(hostname, ".", 2)[0])
	if validClusterNodeID(label) {
		return label, nil
	}
	var randomID [4]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return "", fmt.Errorf("generate node identity: %w", err)
	}
	return "node-" + hex.EncodeToString(randomID[:]), nil
}

func clusterNodeResponse(node store.ClusterNode) map[string]any {
	status := node.Status
	var healthReason string
	var info map[string]any
	if json.Unmarshal([]byte(node.SystemInfo), &info) == nil {
		healthReason, _ = info["health_reason"].(string)
	}
	if healthReason == "secret_version_drift" && status == "healthy" {
		status = "degraded"
	}
	response := map[string]any{
		"id": node.ID, "hostname": node.Hostname, "public_url": node.PublicURL,
		"display_name": node.DisplayName, "version": node.Version,
		"commit_hash": node.CommitHash, "status": status,
		"last_heartbeat": node.LastHeartbeat, "joined_at": node.JoinedAt,
		"installation_secret_version":            node.InstallationSecretVersion,
		"server_security_encryption_key_version": node.EncryptionKeyVersion,
		"cookie_signing_key_version":             node.CookieSigningKeyVersion,
		"csrf_token_secret_version":              node.CSRFTokenSecretVersion,
		"learned_origins_version":                node.LearnedOriginsVersion,
	}
	if healthReason != "" {
		response["health_reason"] = healthReason
	}
	return response
}

func (s *Server) handleClusterNodeSettings(w http.ResponseWriter, r *http.Request, nodes store.ClusterNodeStore) {
	if s.Config == nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	var input struct {
		NodeID      string `json:"node_id"`
		DisplayName string `json:"display_name"`
		PublicURL   string `json:"public_url"`
	}
	if err := decodeComplianceJSON(w, r, &input); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	input.NodeID = strings.TrimSpace(input.NodeID)
	input.DisplayName = strings.TrimSpace(input.DisplayName)
	input.PublicURL = strings.TrimSpace(input.PublicURL)
	if input.DisplayName == "" || utf8.RuneCountInString(input.DisplayName) > 80 || !validClusterPublicURL(input.PublicURL) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	verifyURL := verifyClusterPublicURL
	if s.clusterBootstrapURLVerifier != nil {
		verifyURL = s.clusterBootstrapURLVerifier
	}
	if err := verifyURL(r.Context(), input.PublicURL); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	now := time.Now().UTC()
	node, err := s.ensureLocalClusterNode(r, nodes, now)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if input.NodeID == "" {
		input.NodeID = node.ID
	}
	if !validClusterNodeID(input.NodeID) {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if input.NodeID != node.ID {
		if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
	}
	previousIdentity := s.Config.Server.Cluster
	node.ID, node.DisplayName, node.PublicURL = input.NodeID, input.DisplayName, input.PublicURL
	s.Config.Server.Cluster = config.ClusterIdentityConfig{NodeID: node.ID, DisplayName: node.DisplayName, PublicURL: node.PublicURL, PruneAfter: s.Config.Server.Cluster.PruneAfter}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		s.Config.Server.Cluster = previousIdentity
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if err := nodes.UpsertClusterNode(r.Context(), node); err != nil {
		s.Config.Server.Cluster = previousIdentity
		_ = config.Save(s.Config, s.ConfigPath)
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": map[string]string{"node_id": node.ID, "display_name": node.DisplayName, "public_url": node.PublicURL}})
}

func (s *Server) handleClusterNodeToken(w http.ResponseWriter, r *http.Request, nodes store.ClusterNodeStore) {
	var input struct {
		Hostname string  `json:"hostname"`
		Label    *string `json:"label"`
	}
	if err := decodeComplianceJSON(w, r, &input); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	hostname, ok := normalizeClusterJoinHostname(input.Hostname)
	label := ""
	if input.Label != nil {
		label = strings.TrimSpace(*input.Label)
	}
	if !ok || input.Label != nil && (utf8.RuneCountInString(label) < 1 || utf8.RuneCountInString(label) > 80) {
		writeUserJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnprocessableEntity)})
		return
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() || s.Config == nil || (s.Config.Server.Cache.Type != "valkey" && s.Config.Server.Cache.Type != "redis") {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "cluster_not_ready", "message": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	node, err := s.ensureLocalClusterNode(r, nodes, time.Now().UTC())
	if err != nil || node.PublicURL == "" {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	if state, ok := s.Store.(store.ClusterStateStore); ok {
		if encoded, record, readErr := readClusterPrimary(r.Context(), state); readErr == nil && record.NodeID == "" {
			primary, encodeErr := encodeClusterPrimary(clusterPrimaryRecord{NodeID: node.ID, Epoch: 1})
			if encodeErr == nil {
				_, _ = state.CompareAndSwapClusterState(r.Context(), "cluster.primary", primary, encoded, nil)
			}
		}
	}
	suffix, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	token := "node_" + suffix
	hash := sha256.Sum256([]byte(token))
	id, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	now := time.Now().UTC()
	createdBy := node.ID
	if identity, found := r.Context().Value(apiTokenContextKey{}).(apiTokenIdentity); found && identity.Admin && identity.Owner != "" {
		createdBy = identity.Owner
	}
	if err := nodes.CreateClusterJoinToken(r.Context(), store.ClusterJoinToken{ID: id, TokenHash: hex.EncodeToString(hash[:]), CreatedBy: createdBy, Hostname: hostname, Label: label, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}); err != nil {
		if errors.Is(err, store.ErrClusterJoinTokenPending) {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "join_token_pending", "message": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusCreated, map[string]any{"ok": true, "token": token, "hostname": hostname, "label": label, "expires_at": now.Add(15 * time.Minute)})
}

func normalizeClusterJoinHostname(value string) (string, bool) {
	hostname := strings.ToLower(strings.TrimSpace(value))
	if len(hostname) == 0 || len(hostname) > 253 || net.ParseIP(hostname) != nil {
		return "", false
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, char := range label {
			if char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-' {
				continue
			}
			return "", false
		}
	}
	return hostname, true
}

func (s *Server) handleClusterNodeJoin(w http.ResponseWriter, r *http.Request, nodes store.ClusterNodeStore) {
	var input struct {
		Token    string `json:"token"`
		Version  string `json:"version"`
		Hostname string `json:"hostname"`
	}
	if err := decodeComplianceJSON(w, r, &input); err != nil {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	if input.Token == "" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		input.Token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}
	hostname, validHostname := normalizeClusterJoinHostname(input.Hostname)
	isAPIKey := s.clusterAPIKeyIdentity(r.Context(), input.Token)
	if (!isAPIKey && (len(input.Token) != 37 || !strings.HasPrefix(input.Token, "node_"))) || !validHostname {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	input.Hostname = hostname
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if isAPIKey {
		s.handleClusterNodeAPIKeyJoin(w, r, nodes, input.Version, hostname, input.Token)
		return
	}
	hash := sha256.Sum256([]byte(input.Token))
	tokenHash := hex.EncodeToString(hash[:])
	localVersion := s.version
	status, err := nodes.ValidateClusterJoinToken(r.Context(), tokenHash, hostname, input.Version, localVersion, time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if status != "ok" {
		writeClusterJoinStatus(w, status)
		return
	}
	bootstrap, err := s.buildClusterBootstrapPayload(r.Context(), input.Token, hostname)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	status, err = nodes.ConsumeClusterJoinToken(r.Context(), tokenHash, "", hostname, input.Version, localVersion, time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if status != "ok" {
		writeClusterJoinStatus(w, status)
		return
	}
	tokenID, err := nodes.GetConsumedClusterJoinTokenID(r.Context(), tokenHash)
	if err != nil || tokenID == "" {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	bootstrap["join_token_id"] = tokenID
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": bootstrap})
}

func (s *Server) handleClusterNodeAPIKeyJoin(w http.ResponseWriter, r *http.Request, nodes store.ClusterNodeStore, version, hostname, key string) {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if version != s.version {
		writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
		return
	}
	suffix, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	joinToken := "node_" + suffix
	tokenHash := sha256.Sum256([]byte(joinToken))
	tokenID, err := handler.GenerateTokenSuffix(32)
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	now := time.Now().UTC()
	if err := nodes.CreateClusterJoinToken(r.Context(), store.ClusterJoinToken{ID: tokenID, TokenHash: hex.EncodeToString(tokenHash[:]), CreatedBy: "cluster_api_key", Hostname: hostname, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}); err != nil {
		if errors.Is(err, store.ErrClusterJoinTokenPending) {
			writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "join_token_pending", "message": localizedHTTPMessage(r, http.StatusConflict)})
			return
		}
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	bootstrap, err := s.buildClusterBootstrapPayload(r.Context(), key, hostname)
	if err != nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	status, err := nodes.ConsumeClusterJoinToken(r.Context(), hex.EncodeToString(tokenHash[:]), "", hostname, version, s.version, now)
	if err != nil || status != "ok" {
		writeClusterJoinStatus(w, status)
		return
	}
	consumedID, err := nodes.GetConsumedClusterJoinTokenID(r.Context(), hex.EncodeToString(tokenHash[:]))
	if err != nil || consumedID == "" {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	bootstrap["join_token_id"] = consumedID
	if s.Logger != nil {
		s.Logger.AuditLog("cluster.node_joined", map[string]interface{}{"hostname": hostname, "actor": "cluster_api_key"})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": bootstrap})
}

func writeClusterJoinStatus(w http.ResponseWriter, status string) {
	code := http.StatusUnauthorized
	message := "Invalid join token"
	switch status {
	case "version_mismatch":
		code, message = http.StatusConflict, "Version mismatch"
	case "expired":
		code, message = http.StatusUnauthorized, "Join token expired"
	case "locked", "used":
		code, message = http.StatusConflict, "Join token is unavailable"
	case "hostname_exists":
		code, message = http.StatusConflict, "Hostname is already registered"
	}
	writeUserJSON(w, code, map[string]any{"ok": false, "error": message})
}

func (s *Server) handleClusterNodeLeave(w http.ResponseWriter, r *http.Request, nodes store.ClusterNodeStore) {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	node, err := s.ensureLocalClusterNode(r, nodes, time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	remover, ok := nodes.(store.ClusterNodeRevocationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	removed, err := remover.DeleteClusterNodeWithRevocations(r.Context(), node.ID, time.Now().UTC())
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if !removed {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	if s.Logger != nil {
		s.Logger.AuditLog("cluster.node_removed", map[string]interface{}{"node_id": node.ID})
	}
	s.clusterRemoved.Store(true)
	if s.Scheduler != nil {
		s.Scheduler.Stop()
	}
	if s.Store != nil {
		_ = s.Store.Close()
	}
	if s.SchedulerStore != nil {
		_ = s.SchedulerStore.Close()
	}
	if s.Cache != nil {
		_ = s.Cache.Close()
	}
	if s.SecurityReports != nil {
		s.SecurityReports.ClearClusterSecrets()
	}
	if s.SecurityKeypair != nil {
		s.SecurityKeypair.ClearClusterSecrets()
	}
	s.encryptionKeyMu.Lock()
	for index := range s.encryptionKey {
		s.encryptionKey[index] = 0
	}
	for index := range s.previousEncryptionKey {
		s.previousEncryptionKey[index] = 0
	}
	s.encryptionKey = nil
	s.previousEncryptionKey = nil
	s.previousEncryptionKeyUntil = time.Time{}
	s.encryptionKeyMu.Unlock()
	if err := config.RemoveClusterConnectionSecrets(s.SecretsPath, s.ConfigPath); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	privateKey := filepath.Join(filepath.Dir(s.ConfigPath), "security", "pgp.priv.asc.enc")
	if err := os.Remove(privateKey); err != nil && !os.IsNotExist(err) {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if s.Config != nil {
		s.Config.Server.Database.URL = ""
		s.Config.Server.Database.Password = ""
		s.Config.Server.Cache.URL = ""
		s.Config.Server.Cache.Password = ""
	}
	if s.Logger != nil {
		s.Logger.AuditLog("cluster.removed_self_cleanup", map[string]interface{}{"node_id": node.ID})
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": removed})
}

func validClusterPublicURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" || net.ParseIP(host) != nil || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".lan") || strings.HasSuffix(host, ".home") || strings.HasSuffix(host, ".arpa") {
		return false
	}
	_, err = publicsuffix.EffectiveTLDPlusOne(host)
	return err == nil
}

func findAdminBreach(breaches []adminBreach, id string) *adminBreach {
	for i := range breaches {
		if breaches[i].ID == id {
			return &breaches[i]
		}
	}
	return nil
}

func validBreachInput(severity, breachType, summary, description, method string, affectedData []string, affectedUsers int) bool {
	validSeverity := map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
	validMethod := map[string]bool{"automated": true, "manual": true, "external": true}
	validCategories := len(affectedData) > 0 && len(affectedData) <= 32
	for _, category := range affectedData {
		if len(strings.TrimSpace(category)) == 0 || len(category) > 100 {
			validCategories = false
		}
	}
	return validSeverity[strings.ToLower(severity)] && validMethod[strings.ToLower(method)] && strings.TrimSpace(breachType) != "" && len(breachType) <= 100 && strings.TrimSpace(summary) != "" && len(summary) <= 500 && !strings.ContainsAny(summary, "\r\n") && strings.TrimSpace(description) != "" && len(description) <= 10000 && validCategories && affectedUsers >= 0 && affectedUsers <= 100000000
}

func normalizedUnique(input []string) []string {
	seen := make(map[string]struct{}, len(input))
	result := make([]string, 0, len(input))
	for _, value := range input {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := strings.ToLower(value)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, value)
	}
	return result
}

func breachDeadline(severity string, now time.Time) time.Time {
	durations := map[string]time.Duration{"critical": 0, "high": 24 * time.Hour, "medium": 72 * time.Hour, "low": 7 * 24 * time.Hour}
	return now.Add(durations[severity])
}

func allowedBreachTransition(from, to string) bool {
	order := []string{"detected", "investigating", "contained", "notifying", "remediated", "resolved"}
	fromIndex, toIndex := -1, -1
	for index, status := range order {
		if status == from {
			fromIndex = index
		}
		if status == to {
			toIndex = index
		}
	}
	return fromIndex >= 0 && toIndex > fromIndex
}

func decodeComplianceJSON(w http.ResponseWriter, r *http.Request, target any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("request must contain a single JSON object")
	}
	return nil
}
