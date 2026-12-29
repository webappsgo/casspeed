package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/logging"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

func TestBreachInputValidationAndDeadlines(t *testing.T) {
	valid := validBreachInput("High", "Data exposure", "Customer records exposed", "Investigation details", "Manual", []string{"email", "profile"}, 12)
	if !valid {
		t.Fatal("valid breach input was rejected")
	}
	if validBreachInput("unknown", "Data exposure", "Summary", "Details", "Manual", []string{"email"}, 1) {
		t.Fatal("unknown severity was accepted")
	}
	if validBreachInput("high", "Data exposure", "bad\nsubject", "Details", "manual", []string{"email"}, 1) {
		t.Fatal("newline in email subject summary was accepted")
	}

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		severity string
		want     time.Duration
	}{{"critical", 0}, {"high", 24 * time.Hour}, {"medium", 72 * time.Hour}, {"low", 7 * 24 * time.Hour}} {
		if got := breachDeadline(tc.severity, now); !got.Equal(now.Add(tc.want)) {
			t.Errorf("%s deadline = %s, want %s", tc.severity, got, now.Add(tc.want))
		}
	}
}

func TestBreachLifecycleTransitions(t *testing.T) {
	for _, tc := range []struct {
		from, to string
		allowed  bool
	}{{"detected", "investigating", true}, {"investigating", "contained", true}, {"contained", "notifying", true}, {"notifying", "remediated", true}, {"remediated", "resolved", true}, {"detected", "resolved", true}, {"resolved", "investigating", false}} {
		if got := allowedBreachTransition(tc.from, tc.to); got != tc.allowed {
			t.Errorf("transition %s -> %s = %t, want %t", tc.from, tc.to, got, tc.allowed)
		}
	}
}

func TestBreachAuthorityReportRequiresEnabledStandardAndSupportsMarkdown(t *testing.T) {
	dir := t.TempDir()
	database, err := store.NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = database.Close() }()
	server := minimalServer()
	server.ConfigPath = filepath.Join(dir, "server.yml")
	server.encryptionKey = []byte("0123456789abcdef0123456789abcdef")
	server.Store = database
	logger, err := logging.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close(context.Background()) }()
	server.Logger = logger
	server.Config.Server.Compliance = map[string]bool{"gdpr": true}
	breach := adminBreach{ID: "br_report", Status: "detected", Severity: "high", Type: "data_exposure", Summary: "Records exposed", Description: "Internal details", OccurredAt: time.Now().UTC().Add(-time.Hour), DiscoveredAt: time.Now().UTC(), NotifyDeadline: time.Now().UTC().Add(24 * time.Hour), AffectedUsers: 4, AffectedData: []string{"email"}, Timeline: []adminBreachEvent{{At: time.Now().UTC(), Actor: "admin", Action: "detected"}}}
	if err := server.saveAdminBreaches(adminBreachStore{Breaches: []adminBreach{breach}}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/breaches/br_report/report?authority=gdpr&format=md", nil)
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"}))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, func() *chi.Context {
		route := chi.NewRouteContext()
		route.URLParams.Add("breach_id", breach.ID)
		return route
	}()))
	response := httptest.NewRecorder()
	server.handleAdminBreachesAPI(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/markdown; charset=utf-8" || !strings.Contains(response.Body.String(), "# Breach report draft") || !strings.Contains(response.Body.String(), "Estimated affected count: 4") {
		t.Fatalf("authority report response = %d %q: %s", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/compliance/breaches/br_report/report?authority=hipaa", nil)
	request = request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"}))
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, func() *chi.Context {
		route := chi.NewRouteContext()
		route.URLParams.Add("breach_id", breach.ID)
		return route
	}()))
	response = httptest.NewRecorder()
	server.handleAdminBreachesAPI(response, request)
	if response.Code != http.StatusUnprocessableEntity || !strings.Contains(response.Body.String(), "AUTHORITY_NOT_ENABLED") {
		t.Fatalf("disabled authority response = %d: %s", response.Code, response.Body.String())
	}
}

func TestClusterPublicURLValidation(t *testing.T) {
	for _, raw := range []string{
		"https://nodes.example.com",
		"https://example.co.uk:8443",
	} {
		if !validClusterPublicURL(raw) {
			t.Errorf("valid public node URL %q was rejected", raw)
		}
	}
	for _, raw := range []string{
		"http://nodes.example.com",
		"https://127.0.0.1",
		"https://localhost",
		"https://node.internal",
		"https://node.example.com/path",
		"https://user@example.com",
		"https://example.com?debug=1",
	} {
		if validClusterPublicURL(raw) {
			t.Errorf("invalid public node URL %q was accepted", raw)
		}
	}
}

func TestAdminBreachStoreEncryptsAtRest(t *testing.T) {
	dir := t.TempDir()
	server := &Server{ConfigPath: filepath.Join(dir, "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	want := adminBreachStore{Breaches: []adminBreach{{ID: "br_test", Summary: "private breach summary", Status: "detected"}}}
	if err := server.saveAdminBreaches(want); err != nil {
		t.Fatalf("save breaches: %v", err)
	}
	path := server.adminBreachPath()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat breach store: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("breach store permissions = %04o, want 0600", info.Mode().Perm())
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read encrypted breach store: %v", err)
	}
	if strings.Contains(string(encoded), "private breach summary") {
		t.Fatal("breach summary was stored as plaintext")
	}
	got, err := server.loadAdminBreaches()
	if err != nil {
		t.Fatalf("load breaches: %v", err)
	}
	if len(got.Breaches) != 1 || got.Breaches[0].Summary != want.Breaches[0].Summary {
		t.Fatalf("loaded breaches = %#v, want %#v", got, want)
	}
}

func TestComplianceReportReadReturnsAcceptedWhileQueued(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(dir, "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	id, err := s.createAdminComplianceReport()
	if err != nil {
		t.Fatalf("queue compliance report: %v", err)
	}
	request := httptest.NewRequest(http.MethodGet, configuredAdminAPIPath(s.Config)+"/compliance/report/"+id, nil)
	recorder := httptest.NewRecorder()
	ctx := chi.NewRouteContext()
	ctx.URLParams.Add("reportID", id)
	request = request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, ctx))
	s.handleAdminComplianceReportRead(recorder, request)
	if recorder.Code != http.StatusAccepted || !strings.Contains(recorder.Body.String(), `"status":"queued"`) {
		t.Fatalf("queued report response = %d %s", recorder.Code, recorder.Body)
	}
	s.generateAdminComplianceReport(id, "")
	ready := httptest.NewRecorder()
	s.handleAdminComplianceReportRead(ready, request)
	if ready.Code != http.StatusOK || !strings.Contains(ready.Body.String(), `"scores"`) {
		t.Fatalf("ready report response = %d %s", ready.Code, ready.Body)
	}
}

func TestAdminBreachUnmarshalMigratesLegacyAffectedFields(t *testing.T) {
	var breach adminBreach
	if err := json.Unmarshal([]byte(`{"id":"br_legacy","status":"detected","affected_users":17,"detected_at":"2026-11-30T10:00:00Z"}`), &breach); err != nil {
		t.Fatalf("unmarshal legacy breach: %v", err)
	}
	if breach.AffectedUsers != 17 || breach.DetectedAt.IsZero() || !breach.DiscoveredAt.Equal(breach.DetectedAt) {
		t.Fatalf("legacy breach fields were not migrated: %#v", breach)
	}
	encoded, err := json.Marshal(breach)
	if err != nil {
		t.Fatalf("marshal migrated breach: %v", err)
	}
	if !strings.Contains(string(encoded), `"affected_count":17`) || strings.Contains(string(encoded), `"affected_users"`) || strings.Contains(string(encoded), `"detected_at"`) {
		t.Fatalf("migrated breach used noncanonical fields: %s", encoded)
	}
}

func TestAdminBreachAPICompleteLocalLifecycle(t *testing.T) {
	dir := t.TempDir()
	database, err := store.NewSQLiteStore(filepath.Join(dir, "users.db"))
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := database.CreateUser(context.Background(), &model.User{Username: "breach-recipient", Email: "recipient@example.test", EmailVerified: true, Approved: true, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("create breach recipient: %v", err)
	}
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(dir, "server.yml"), Store: database, encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	logger, err := logging.New(filepath.Join(dir, "logs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = logger.Close(context.Background()) }()
	s.Logger = logger
	base := configuredAdminAPIPath(s.Config)
	call := func(handler http.HandlerFunc, method, path, body string, id string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if id != "" {
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("breach_id", id)
			r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
		}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"}))
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}
	createBody := `{"occurred_at":"2026-12-01T12:00:00Z","discovered_at":"2026-12-01T12:30:00Z","severity":"high","type":"data exposure","summary":"Customer records exposed","description":"Investigation started","detection_method":"manual","affected_data":["email","email","profile"],"affected_count":12,"containment":"initial containment"}`
	breachBase := base + "/compliance/breaches"
	created := call(s.handleAdminBreachesAPI, http.MethodPost, breachBase, createBody, "")
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body=%s", created.Code, created.Body)
	}
	var createResponse struct {
		Breach adminBreach `json:"breach"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createResponse); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	breachID := createResponse.Breach.ID
	if breachID == "" || createResponse.Breach.Status != "detected" || createResponse.Breach.DetectedBy != "42" || len(createResponse.Breach.AffectedData) != 2 {
		t.Fatalf("created breach = %#v", createResponse.Breach)
	}
	if len(createResponse.Breach.Timeline) == 0 || createResponse.Breach.Timeline[0].Actor != "42" {
		t.Fatalf("created breach timeline actor = %#v", createResponse.Breach.Timeline)
	}
	if createResponse.Breach.Remediation != "" {
		t.Fatalf("creation copied containment into remediation: %#v", createResponse.Breach)
	}
	updateBody := `{"status":"detected","containment":"contained safely","root_cause":"weak credential","remediation":"rotated credentials"}`
	updated := call(s.handleAdminBreachesAPI, http.MethodPatch, breachBase+"/"+breachID, updateBody, breachID)
	if updated.Code != http.StatusOK || !strings.Contains(updated.Body.String(), `"root_cause":"weak credential"`) || !strings.Contains(updated.Body.String(), `"remediation":"rotated credentials"`) {
		t.Fatalf("update breach notes status = %d, body=%s", updated.Code, updated.Body)
	}
	storedNotes, err := s.loadAdminBreaches()
	if err != nil || len(storedNotes.Breaches) != 1 || storedNotes.Breaches[0].Containment != "contained safely" || storedNotes.Breaches[0].RootCause != "weak credential" || storedNotes.Breaches[0].Remediation != "rotated credentials" {
		t.Fatalf("stored breach notes = %#v, err=%v", storedNotes.Breaches, err)
	}
	tooLong := strings.Repeat("界", 4001)
	invalidNotes := call(s.handleAdminBreachesAPI, http.MethodPatch, breachBase+"/"+breachID, `{"root_cause":"`+tooLong+`"}`, breachID)
	if invalidNotes.Code != http.StatusUnprocessableEntity {
		t.Fatalf("overlong breach note status = %d, want 422", invalidNotes.Code)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodGet, breachBase+"/"+breachID, "", breachID); got.Code != http.StatusOK {
		t.Fatalf("read status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodGet, breachBase+"/missing", "", "missing"); got.Code != http.StatusNotFound {
		t.Fatalf("missing breach status = %d", got.Code)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodPost, breachBase+"/"+breachID+"/investigate", "{}", breachID); got.Code != http.StatusOK {
		t.Fatalf("investigate status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodPost, breachBase+"/"+breachID+"/contain", "{}", breachID); got.Code != http.StatusOK {
		t.Fatalf("contain status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodPost, breachBase+"/"+breachID+"/notify", "{}", breachID); got.Code != http.StatusOK {
		t.Fatalf("queue notifications status = %d, body=%s", got.Code, got.Body)
	}
	if err := s.processBreachNotifications(context.Background()); err != nil {
		t.Fatalf("process queued notifications: %v", err)
	}
	storedAfterNotify, err := s.loadAdminBreaches()
	if err != nil {
		t.Fatalf("load breach after notification failure: %v", err)
	}
	failedBreach := findAdminBreach(storedAfterNotify.Breaches, breachID)
	if failedBreach == nil || !hasBreachTimelineAction(failedBreach.Timeline, "notification_queued") || !hasBreachTimelineAction(failedBreach.Timeline, "notification_counts_updated") {
		t.Fatalf("notification queue and aggregate result were not durably recorded: %#v", failedBreach)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodPatch, breachBase+"/"+breachID, `{"status":"investigating","containment":"rotated"}`, breachID); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid transition status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodGet, breachBase+"/"+breachID+"/timeline", "", breachID); got.Code != http.StatusOK {
		t.Fatalf("timeline status = %d", got.Code)
	}
	if got := call(s.handleAdminBreachesAPI, http.MethodGet, breachBase+"/"+breachID+"/affected", "", breachID); got.Code != http.StatusOK {
		t.Fatalf("affected status = %d", got.Code)
	} else if strings.Contains(got.Body.String(), `"user_id"`) || !strings.Contains(got.Body.String(), `"affected_count":12`) || !strings.Contains(got.Body.String(), `"affected_data":["email","profile"]`) || !strings.Contains(got.Body.String(), `"notifications":{"failed":1,"queued":0,"sent":0}`) {
		t.Fatalf("affected endpoint did not return privacy-safe aggregate counts: %s", got.Body)
	}
	report := call(s.handleAdminComplianceAPI, http.MethodPost, base+"/compliance/report", `{"standard":"gdpr"}`, "")
	if report.Code != http.StatusAccepted {
		t.Fatalf("report status = %d, body=%s", report.Code, report.Body)
	}
	var reportResponse struct {
		ReportID string `json:"report_id"`
		Status   string `json:"status"`
	}
	if err := json.Unmarshal(report.Body.Bytes(), &reportResponse); err != nil || reportResponse.ReportID == "" || reportResponse.Status != "queued" {
		t.Fatalf("report response = %s, err=%v", report.Body, err)
	}
	readReport := call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance/report/"+reportResponse.ReportID, "", "")
	for attempt := 0; readReport.Code == http.StatusAccepted && attempt < 200; attempt++ {
		time.Sleep(5 * time.Millisecond)
		readReport = call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance/report/"+reportResponse.ReportID, "", "")
	}
	if readReport.Code != http.StatusOK || !strings.Contains(readReport.Body.String(), `"id":"`+reportResponse.ReportID+`"`) || !strings.Contains(readReport.Body.String(), `"scores"`) || !strings.Contains(readReport.Body.String(), `"findings"`) {
		t.Fatalf("read report status = %d, body=%s", readReport.Code, readReport.Body)
	}
	var reportSnapshot struct {
		Data struct {
			Standards []string                   `json:"standards"`
			Scores    map[string]json.RawMessage `json:"scores"`
			Findings  []complianceFinding        `json:"findings"`
		} `json:"data"`
	}
	if err := json.Unmarshal(readReport.Body.Bytes(), &reportSnapshot); err != nil {
		t.Fatalf("decode report snapshot: %v", err)
	}
	if len(reportSnapshot.Data.Standards) != 1 || reportSnapshot.Data.Standards[0] != "gdpr" || len(reportSnapshot.Data.Scores) != 1 || len(reportSnapshot.Data.Findings) != 0 {
		t.Fatalf("report standards/scores/findings = %#v/%d/%d", reportSnapshot.Data.Standards, len(reportSnapshot.Data.Scores), len(reportSnapshot.Data.Findings))
	}
	var disabledScore complianceScore
	if err := json.Unmarshal(reportSnapshot.Data.Scores["gdpr"], &disabledScore); err != nil || disabledScore.Score != nil || disabledScore.Pass != 0 || disabledScore.Partial != 0 || disabledScore.Fail != 0 || disabledScore.NotAssessed != 0 || len(disabledScore.Controls) != 0 {
		t.Fatalf("disabled standard score = %#v, err=%v", disabledScore, err)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance/report/missing", "", ""); got.Code != http.StatusNotFound {
		t.Fatalf("missing report status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodPost, base+"/compliance/report", `{"standard":"unknown"}`, ""); got.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid standard report status = %d, body=%s", got.Code, got.Body)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodPatch, base+"/compliance/breaches/missing", `{"status":"resolved"}`, "missing"); got.Code != http.StatusNotFound {
		t.Fatalf("missing breach update status = %d, body=%s", got.Code, got.Body)
	}
	apiBreach := call(s.handleAdminComplianceAPI, http.MethodPost, base+"/compliance/breaches", `{"occurred_at":"2026-11-29T10:00:00Z","discovered_at":"2026-11-30T10:00:00Z","severity":"high","type":"data exposure","summary":"Unauthorized profile access","description":"Unauthorized profile access","affected_data":["profile","email"],"affected_count":12,"detection_method":"manual","containment":"Access revoked"}`, "")
	if apiBreach.Code != http.StatusCreated {
		t.Fatalf("compliance breach create status = %d, body=%s", apiBreach.Code, apiBreach.Body)
	}
	var apiBreachResponse struct {
		Breach adminBreach `json:"breach"`
	}
	if err := json.Unmarshal(apiBreach.Body.Bytes(), &apiBreachResponse); err != nil || apiBreachResponse.Breach.ID == "" || apiBreachResponse.Breach.Status != "detected" || apiBreachResponse.Breach.OccurredAt.IsZero() || apiBreachResponse.Breach.AffectedUsers != 12 {
		t.Fatalf("compliance breach response = %s, err=%v", apiBreach.Body, err)
	}
	apiBreachUpdate := call(s.handleAdminComplianceAPI, http.MethodPatch, base+"/compliance/breaches/"+apiBreachResponse.Breach.ID, `{"status":"contained","containment":"Credentials rotated"}`, apiBreachResponse.Breach.ID)
	if apiBreachUpdate.Code != http.StatusOK || !strings.Contains(apiBreachUpdate.Body.String(), `"status":"contained"`) {
		t.Fatalf("compliance breach update status = %d, body=%s", apiBreachUpdate.Code, apiBreachUpdate.Body)
	}
	stored, err := s.loadAdminBreaches()
	apiBreachRecord := findAdminBreach(stored.Breaches, apiBreachResponse.Breach.ID)
	if err != nil || apiBreachRecord == nil || apiBreachRecord.Status != "contained" || apiBreachRecord.ContainedAt == nil || len(apiBreachRecord.Timeline) != 2 || apiBreachRecord.Timeline[1].Details != "status=detected->contained" {
		t.Fatalf("stored compliance breach = %#v, err=%v", apiBreachRecord, err)
	}
	resolved := call(s.handleAdminComplianceAPI, http.MethodPost, base+"/compliance/breaches/"+apiBreachResponse.Breach.ID+"/resolve", `{"root_cause":"credential reuse","remediation":"credentials rotated"}`, apiBreachResponse.Breach.ID)
	if resolved.Code != http.StatusOK || !strings.Contains(resolved.Body.String(), `"root_cause":"credential reuse"`) || !strings.Contains(resolved.Body.String(), `"remediation":"credentials rotated"`) {
		t.Fatalf("resolve with breach notes status = %d, body=%s", resolved.Code, resolved.Body)
	}
	lockedNotes := call(s.handleAdminComplianceAPI, http.MethodPatch, base+"/compliance/breaches/"+apiBreachResponse.Breach.ID, `{"root_cause":"late edit"}`, apiBreachResponse.Breach.ID)
	if lockedNotes.Code != http.StatusUnprocessableEntity {
		t.Fatalf("resolved breach note update status = %d, want 422", lockedNotes.Code)
	}
	patchResolve := call(s.handleAdminComplianceAPI, http.MethodPost, base+"/compliance/breaches", `{"occurred_at":"2026-12-01T12:00:00Z","discovered_at":"2026-12-01T12:30:00Z","severity":"high","type":"data exposure","summary":"Second breach","description":"Investigation started","detection_method":"manual","affected_data":["email"],"affected_count":1}`, "")
	if patchResolve.Code != http.StatusCreated {
		t.Fatalf("create breach for direct patch resolution status = %d, body=%s", patchResolve.Code, patchResolve.Body)
	}
	var patchResolveResponse struct {
		Breach adminBreach `json:"breach"`
	}
	if err := json.Unmarshal(patchResolve.Body.Bytes(), &patchResolveResponse); err != nil {
		t.Fatalf("decode direct patch resolution breach: %v", err)
	}
	patchedResolved := call(s.handleAdminComplianceAPI, http.MethodPatch, base+"/compliance/breaches/"+patchResolveResponse.Breach.ID, `{"status":"resolved"}`, patchResolveResponse.Breach.ID)
	if patchedResolved.Code != http.StatusOK || !strings.Contains(patchedResolved.Body.String(), `"status":"resolved"`) || !strings.Contains(patchedResolved.Body.String(), `"resolved_at":"`) {
		t.Fatalf("direct patch resolution status = %d, body=%s", patchedResolved.Code, patchedResolved.Body)
	}
	persistedResolvedData, err := s.loadAdminBreaches()
	persistedResolved := findAdminBreach(persistedResolvedData.Breaches, patchResolveResponse.Breach.ID)
	if err != nil || persistedResolved == nil || persistedResolved.ResolvedAt == nil {
		t.Fatalf("resolved timestamp was not persisted: breach=%#v err=%v", persistedResolved, err)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance/audit", "", ""); got.Code != http.StatusOK {
		t.Fatalf("audit status = %d", got.Code)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance", "", ""); got.Code != http.StatusOK {
		t.Fatalf("compliance status = %d", got.Code)
	}
	s.Store = nil
	if got := call(s.handleAdminNodesAPI, http.MethodGet, base+"/nodes", "", ""); got.Code != http.StatusServiceUnavailable {
		t.Fatalf("nodes without cluster storage status = %d", got.Code)
	}
	if got := call(s.handleAdminComplianceAPI, http.MethodPatch, base+"/compliance/standards", `{"standard":"soc2","enabled":true}`, ""); got.Code != http.StatusOK {
		t.Fatalf("enable standard status = %d, body=%s", got.Code, got.Body)
	}
	var patchResponse map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(call(s.handleAdminComplianceAPI, http.MethodGet, base+"/compliance/standards", "", "").Body.Bytes()), &patchResponse); err != nil || patchResponse["ok"] != true {
		t.Fatalf("standards response = %#v, err=%v", patchResponse, err)
	}
}

func hasBreachTimelineAction(events []adminBreachEvent, action string) bool {
	for _, event := range events {
		if event.Action == action {
			return true
		}
	}
	return false
}

func TestComplianceAssessmentInventoryAndRoundedScore(t *testing.T) {
	if len(casspeedComplianceControls) != 89 {
		t.Fatalf("control inventory size = %d, want 89", len(casspeedComplianceControls))
	}
	for _, test := range []struct {
		passed, partial, failed int
		want                    *int
	}{{0, 0, 0, nil}, {1, 0, 3, intPointer(25)}, {1, 1, 1, intPointer(50)}, {2, 1, 0, intPointer(83)}} {
		if got := roundedComplianceScore(test.passed, test.partial, test.failed); (got == nil) != (test.want == nil) || got != nil && *got != *test.want {
			t.Errorf("roundedComplianceScore(%d,%d,%d) = %v, want %v", test.passed, test.partial, test.failed, got, test.want)
		}
	}
	server := &Server{Config: &config.Config{}}
	standards := []complianceStandard{{ID: "gdpr", Enabled: true}, {ID: "hipaa", Enabled: false}}
	scores, findings := server.complianceAssessment(standards)
	if scores["gdpr"].Score == nil || len(scores["gdpr"].Controls) == 0 || len(findings) == 0 {
		t.Fatalf("enabled standard assessment = %#v, findings=%#v", scores["gdpr"], findings)
	}
	if scores["hipaa"].Score != nil || len(scores["hipaa"].Controls) != 0 {
		t.Fatalf("disabled standard assessment = %#v", scores["hipaa"])
	}
	for index := 1; index < len(findings); index++ {
		previousSeverity, currentSeverity := 1, 1
		if findings[index-1].Severity == "high" {
			previousSeverity = 0
		}
		if findings[index].Severity == "high" {
			currentSeverity = 0
		}
		if previousSeverity > currentSeverity || previousSeverity == currentSeverity && findings[index-1].ID > findings[index].ID {
			t.Fatalf("findings are not ordered: %q before %q", findings[index-1].ID, findings[index].ID)
		}
	}
}

func intPointer(value int) *int { return &value }

func TestAdminComplianceAPIRejectsMalformedRequests(t *testing.T) {
	s := &Server{Config: &config.Config{}, ConfigPath: filepath.Join(t.TempDir(), "server.yml"), encryptionKey: []byte("0123456789abcdef0123456789abcdef")}
	base := configuredAdminAPIPath(s.Config)
	call := func(handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		for index, part := range parts {
			if part == "breaches" && index+1 < len(parts) {
				rctx := chi.NewRouteContext()
				rctx.URLParams.Add("id", parts[index+1])
				r = r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
				break
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, apiTokenIdentity{Admin: true, Owner: "admin:42"}))
		handler(w, r)
		return w
	}
	for _, tc := range []struct {
		name, method, path, body string
		want                     int
		handler                  http.HandlerFunc
	}{
		{"standards list", http.MethodGet, base + "/compliance/standards", "", http.StatusOK, s.handleAdminComplianceAPI},
		{"unknown standard", http.MethodPatch, base + "/compliance/standards", `{"standard":"unknown","enabled":true}`, http.StatusUnprocessableEntity, s.handleAdminComplianceAPI},
		{"missing enabled flag", http.MethodPatch, base + "/compliance/standards", `{"standard":"soc2"}`, http.StatusUnprocessableEntity, s.handleAdminComplianceAPI},
		{"unsupported compliance method", http.MethodDelete, base + "/compliance/standards", "", http.StatusMethodNotAllowed, s.handleAdminComplianceAPI},
		{"invalid breach body", http.MethodPost, base + "/compliance/breaches", `{`, http.StatusBadRequest, s.handleAdminComplianceAPI},
		{"invalid compliance timestamps", http.MethodPost, base + "/compliance/breaches", `{"occurred_at":"yesterday","discovered_at":"2026-11-30T10:00:00Z","severity":"high","type":"data exposure","summary":"Breach","description":"Breach","affected_data":["email"],"affected_count":1,"detection_method":"manual"}`, http.StatusUnprocessableEntity, s.handleAdminComplianceAPI},
		{"negative compliance affected count", http.MethodPost, base + "/compliance/breaches", `{"occurred_at":"2026-11-29T10:00:00Z","discovered_at":"2026-11-30T10:00:00Z","severity":"high","type":"data exposure","summary":"Breach","description":"Breach","affected_data":["email"],"affected_count":-1,"detection_method":"manual"}`, http.StatusUnprocessableEntity, s.handleAdminComplianceAPI},
		{"unknown compliance report", http.MethodGet, base + "/compliance/report/missing", "", http.StatusNotFound, s.handleAdminComplianceAPI},
		{"legacy singular breach route is not mounted", http.MethodPost, base + "/compliance/breach", `{}`, http.StatusMethodNotAllowed, s.handleAdminComplianceAPI},
		{"missing breach update", http.MethodPatch, base + "/compliance/breaches/missing", `{"status":"closed"}`, http.StatusNotFound, s.handleAdminComplianceAPI},
		{"breach collection", http.MethodGet, base + "/compliance/breaches", "", http.StatusOK, s.handleAdminBreachesAPI},
		{"unsupported breach method", http.MethodDelete, base + "/compliance/breaches", "", http.StatusMethodNotAllowed, s.handleAdminBreachesAPI},
		{"missing breach", http.MethodGet, base + "/compliance/breaches/missing", "", http.StatusNotFound, s.handleAdminBreachesAPI},
		{"unknown breach action", http.MethodPost, base + "/compliance/breaches/br_missing/unknown", `{}`, http.StatusNotFound, s.handleAdminBreachesAPI},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := call(tc.handler, tc.method, tc.path, tc.body)
			if w.Code != tc.want {
				t.Fatalf("status = %d, body=%s; want %d", w.Code, w.Body, tc.want)
			}
		})
	}
}

func TestAllowedBreachTransitionOnlyMovesForward(t *testing.T) {
	for _, test := range []struct {
		from, to string
		want     bool
	}{
		{"detected", "contained", true},
		{"contained", "resolved", true},
		{"resolved", "resolved", false},
		{"contained", "investigating", false},
		{"detected", "closed", false},
	} {
		if got := allowedBreachTransition(test.from, test.to); got != test.want {
			t.Errorf("allowedBreachTransition(%q, %q) = %t, want %t", test.from, test.to, got, test.want)
		}
	}
}

func TestFilterComplianceAuditEvents(t *testing.T) {
	first := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	second := first.Add(time.Minute)
	events := []map[string]any{
		{"timestamp": second, "event": "compliance.breach.updated", "cursor": "second"},
		{"timestamp": first, "event": "compliance.breach.reported", "cursor": "first"},
	}
	page, cursor, err := filterComplianceAuditEvents(events, url.Values{"limit": {"1"}})
	if err != nil || len(page) != 1 || page[0]["event"] != "compliance.breach.updated" || cursor != "second" {
		t.Fatalf("first audit page = %#v, %q, %v", page, cursor, err)
	}
	page, cursor, err = filterComplianceAuditEvents(events, url.Values{"cursor": {"second"}})
	if err != nil || len(page) != 1 || page[0]["event"] != "compliance.breach.reported" || cursor != "" {
		t.Fatalf("filtered audit page = %#v, %q, %v", page, cursor, err)
	}
	page, cursor, err = filterComplianceAuditEvents(events, url.Values{"event_type": {"compliance.breach.reported"}})
	if err != nil || len(page) != 1 || page[0]["event"] != "compliance.breach.reported" || cursor != "" {
		t.Fatalf("event-type audit filter = %#v, %q, %v", page, cursor, err)
	}
	for _, query := range []url.Values{{"limit": {"101"}}, {"cursor": {"unknown"}}, {"from": {"not-a-date"}}, {"from": {"2026-12-01T00:00:00Z"}, "to": {"2026-11-30T00:00:00Z"}}} {
		if _, _, err := filterComplianceAuditEvents(events, query); err == nil {
			t.Errorf("accepted invalid audit query %#v", query)
		}
	}
}

func TestConfiguredAdminAPIPathAndNormalizedUnique(t *testing.T) {
	if got := configuredAdminAPIPath(nil); got != "/api/v1/server/administration" {
		t.Fatalf("default API path = %q", got)
	}
	cfg := &config.Config{}
	cfg.Server.AdminPath = "/manage/"
	if got := configuredAdminAPIPath(cfg); got != "/api/v1/server/manage" {
		t.Fatalf("configured API path = %q", got)
	}
	got := normalizedUnique([]string{" alpha ", "alpha", "", "beta", " BETA "})
	if len(got) != 2 || got[0] != "alpha" || got[1] != "beta" {
		t.Fatalf("normalized unique values = %#v", got)
	}
}

func TestComplianceAssessmentUsesSnapshotContract(t *testing.T) {
	server := &Server{Config: &config.Config{}}
	scores, findings := server.complianceAssessment([]complianceStandard{{ID: "gdpr", Enabled: true}})
	if got := complianceControlID("gdpr", "Data Export"); got != "gdpr/data-export" {
		t.Fatalf("compliance control ID = %q", got)
	}
	encodedScore, err := json.Marshal(scores["gdpr"])
	if err != nil {
		t.Fatal(err)
	}
	var score map[string]json.RawMessage
	if err := json.Unmarshal(encodedScore, &score); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"score", "pass", "partial", "fail", "not_assessed"} {
		if _, exists := score[field]; !exists {
			t.Errorf("compliance score is missing %q: %s", field, encodedScore)
		}
	}
	if len(score) != 5 {
		t.Errorf("compliance score has %d fields, want 5: %s", len(score), encodedScore)
	}
	if _, exists := score["controls"]; exists {
		t.Fatalf("compliance score contains non-contract controls: %s", encodedScore)
	}
	if scores["gdpr"].NotAssessed == 0 {
		t.Fatal("controls without a runtime check were not counted as not assessed")
	}
	var cookieControl *complianceControlAssessment
	for index := range scores["gdpr"].Controls {
		if scores["gdpr"].Controls[index].Label == "Cookie consent" {
			cookieControl = &scores["gdpr"].Controls[index]
			break
		}
	}
	if cookieControl == nil || cookieControl.Status != "not_assessed" {
		t.Fatalf("cookie consent control assessment = %#v", cookieControl)
	}
	if len(findings) == 0 {
		t.Fatal("enabled standard has no product findings")
	}
	encodedFinding, err := json.Marshal(findings[0])
	if err != nil {
		t.Fatal(err)
	}
	var finding map[string]json.RawMessage
	if err := json.Unmarshal(encodedFinding, &finding); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"control_id", "standard", "requirement", "status", "severity", "evidence_source", "evidence", "remediation"} {
		if _, exists := finding[field]; !exists {
			t.Errorf("compliance finding is missing %q: %s", field, encodedFinding)
		}
	}
	if len(finding) != 8 {
		t.Errorf("compliance finding has %d fields, want 8: %s", len(finding), encodedFinding)
	}
	if _, exists := finding["id"]; exists {
		t.Fatalf("compliance finding contains non-contract id: %s", encodedFinding)
	}
}
