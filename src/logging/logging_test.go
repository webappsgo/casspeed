package logging

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/config"
)

// ---- New() tests ---------------------------------------------------------

func TestNew_CreatesLogFiles(t *testing.T) {
	dir := t.TempDir()
	logger, err := New(dir)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if logger == nil {
		t.Fatal("expected non-nil logger")
	}

	// All five log files should have been created.
	for _, name := range []string{"access.log", "server.log", "error.log", "audit.log", "security.log"} {
		path := filepath.Join(dir, name)
		if _, statErr := os.Stat(path); os.IsNotExist(statErr) {
			t.Errorf("log file %q not created", name)
		}
	}
}

func TestNew_SubDirCreated(t *testing.T) {
	dir := t.TempDir()
	subDir := filepath.Join(dir, "logs", "app")
	logger, err := New(subDir)
	if err != nil {
		t.Fatalf("New with nested dir error: %v", err)
	}
	if logger == nil {
		t.Fatal("expected non-nil logger")
	}
}

func TestSchedulerLoggerWritesOnlyToServerLog(t *testing.T) {
	dir := t.TempDir()
	logger, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	logger.Scheduler.Print("scheduler-file-only")

	contents, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "scheduler-file-only") {
		t.Fatalf("scheduler message missing from server log: %q", contents)
	}
}

func TestNew_LoggersNotNil(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if l.Access == nil {
		t.Error("Access logger is nil")
	}
	if l.Server == nil {
		t.Error("Server logger is nil")
	}
	if l.Error == nil {
		t.Error("Error logger is nil")
	}
	if l.Audit == nil {
		t.Error("Audit logger is nil")
	}
	if l.Security == nil {
		t.Error("Security logger is nil")
	}
}

func TestConfiguredTextAndJSONLogFormats(t *testing.T) {
	var textOutput strings.Builder
	newSlogLogger(&textOutput, slog.LevelInfo, "text").Print("Server started on :8080")
	if got := textOutput.String(); !strings.Contains(got, " [INFO] Server started on :8080\n") || strings.Contains(got, "time=") {
		t.Fatalf("text log format = %q", got)
	}
	var jsonOutput strings.Builder
	newSlogLogger(&jsonOutput, slog.LevelInfo, "json").Print("Server started on :8080")
	var entry map[string]any
	if err := json.Unmarshal([]byte(jsonOutput.String()), &entry); err != nil {
		t.Fatalf("JSON log line is invalid: %v: %q", err, jsonOutput.String())
	}
	if entry["level"] != "INFO" || entry["msg"] != "Server started on :8080" || entry["time"] == nil {
		t.Fatalf("JSON log entry = %#v", entry)
	}
}

func TestLoggerReconfigureKeepsConcurrentLoggersStable(t *testing.T) {
	dir := t.TempDir()
	configDir := t.TempDir()
	settings := config.Default().Server.Logs
	logger, err := NewWithConfig(dir, configDir, settings, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(context.Background()) })
	logger.Server.Printf("before reconfigure")
	var writers sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		writers.Add(1)
		go func(worker int) {
			defer writers.Done()
			for entry := 0; entry < 25; entry++ {
				logger.Server.Printf("worker=%d entry=%d", worker, entry)
			}
		}(worker)
	}
	settings.ServerLog.Format = "json"
	if err := logger.Reconfigure(dir, configDir, settings, nil); err != nil {
		t.Fatalf("reconfigure logger: %v", err)
	}
	logger.Server.Printf("after reconfigure")
	writers.Wait()
	data, err := os.ReadFile(filepath.Join(dir, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "before reconfigure") || !strings.Contains(string(data), `"msg":"after reconfigure"`) {
		t.Fatalf("server log did not switch formats cleanly: %s", data)
	}
}

// ---- AuditLog tests ------------------------------------------------------

func TestAuditLog_WritesEntry(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	// Should not panic or error.
	l.AuditLog("user.login", map[string]interface{}{
		"username": "alice",
		"ip":       "127.0.0.1",
	})

	// Verify file has content.
	data, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	if len(data) == 0 {
		t.Error("audit.log should not be empty after AuditLog call")
	}
	var entry map[string]any
	if err := json.Unmarshal(data, &entry); err != nil {
		t.Fatalf("audit.log entry is not a JSON record: %q: %v", data, err)
	}
	if entry["event"] != "user.login" {
		t.Fatalf("audit event = %#v, want user.login", entry["event"])
	}
}

func TestAuditLogErrorReportsAppendFailure(t *testing.T) {
	logger, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close(context.Background()) })
	if err := logger.audit.file.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := logger.AuditLogError("compliance.breach_report_generated", map[string]interface{}{"breach_id": "br_test"}); err == nil {
		t.Fatal("AuditLogError succeeded after the audit file was closed")
	}
}

func TestAuditLog_EmptyData(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	// Must not panic with nil/empty data.
	l.AuditLog("system.start", nil)
	l.AuditLog("system.stop", map[string]interface{}{})
}

func TestAuditLogUsesULIDAndHashChain(t *testing.T) {
	directory := t.TempDir()
	logger, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("admin.login", map[string]interface{}{"actor_id": "admin-1"})
	logger.AuditLog("backup.created", map[string]interface{}{"filename": "snapshot.tar.gz"})
	contents, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit line count = %d, want 2", len(lines))
	}
	var first, second map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &second); err != nil {
		t.Fatal(err)
	}
	if len(first["id"].(string)) != 26 || first["prev"] != zeroAuditHash || first["category"] != "authentication" {
		t.Fatalf("first audit record has invalid integrity fields: %#v", first)
	}
	hash := sha256.Sum256([]byte(lines[0]))
	if second["prev"] != hex.EncodeToString(hash[:]) || len(second["id"].(string)) != 26 {
		t.Fatalf("second audit record does not continue the chain: %#v", second)
	}
	info, err := os.Stat(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("audit log mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestAuditRotationWritesAnchorAndContinuesChain(t *testing.T) {
	directory := t.TempDir()
	logger, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("server.started", nil)
	before, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lastHash := hashAuditLine(strings.TrimSuffix(string(before), "\n"))
	if err := logger.RotateLogs(logger.audit.file.openedAt.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("server.stopped", nil)
	after, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(after))), &entry); err != nil {
		t.Fatal(err)
	}
	anchor, err := os.ReadFile(filepath.Join(directory, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if entry["prev"] != lastHash || strings.TrimSpace(string(anchor)) != lastHash {
		t.Fatalf("rotated audit chain prev=%v anchor=%q, want %s", entry["prev"], anchor, lastHash)
	}
}

func TestAuditRotationKeepNonePreservesAnchorAndFileMode(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "audit.log")
	file, err := NewRotationWriter(path, RotationOptions{Rotate: "daily", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := newAuditChainWriter(file, 0640)
	if err != nil {
		_ = file.file.Close()
		t.Fatal(err)
	}
	defer func() {
		if file.file != nil {
			_ = file.file.Close()
		}
	}()
	if _, err := writer.Write([]byte(`{"event":"server.started"}`)); err != nil {
		t.Fatal(err)
	}
	lastHash := writer.prev
	if err := writer.rotate(file.openedAt.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(path + ".????-??-??*")
	if err != nil || len(archives) != 0 {
		t.Fatalf("keep=none archives = %v, error = %v", archives, err)
	}
	anchorPath := filepath.Join(directory, "audit.anchor")
	anchor, err := os.ReadFile(anchorPath)
	if err != nil || strings.TrimSpace(string(anchor)) != lastHash {
		t.Fatalf("audit anchor = %q, error = %v; want %s", anchor, err, lastHash)
	}
	for name, want := range map[string]os.FileMode{path: 0640, anchorPath: 0600} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", filepath.Base(name), got, want)
		}
	}
	if _, err := writer.Write([]byte(`{"event":"server.stopped"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := newAuditChainWriter(file, 0640); err != nil {
		t.Fatalf("verify chain after keep=none rotation: %v", err)
	}
}

func TestAuditAnchorUsesConfiguredFilenameStem(t *testing.T) {
	directory := t.TempDir()
	logPath := filepath.Join(directory, "security-events.jsonl")
	file, err := NewRotationWriter(logPath, RotationOptions{Rotate: "daily", Keep: "none"})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := newAuditChainWriter(file, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if writer.anchor != filepath.Join(directory, "security-events.anchor") {
		t.Fatalf("audit anchor path = %q", writer.anchor)
	}
	if _, err := writer.Write([]byte(`{"event":"server.started"}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.rotate(file.openedAt.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "security-events.anchor")); err != nil {
		t.Fatalf("configured audit anchor was not created: %v", err)
	}
}

func TestAuditSizeRotationWritesAnchorAndContinuesChain(t *testing.T) {
	directory := t.TempDir()
	logger, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("server.started", nil)
	before, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lastHash := hashAuditLine(strings.TrimSuffix(string(before), "\n"))
	logger.audit.file.maxBytes = int64(len(before))
	logger.audit.file.keep = retentionPolicy{forever: true}
	logger.AuditLog("server.stopped", nil)
	anchor, err := os.ReadFile(filepath.Join(directory, "audit.anchor"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(anchor)) != lastHash {
		t.Fatalf("size rotation anchor = %q, want %s", anchor, lastHash)
	}
	archives, err := filepath.Glob(filepath.Join(directory, "audit.log.????-??-??*"))
	if err != nil || len(archives) != 1 {
		t.Fatalf("size rotation archives = %v, error = %v", archives, err)
	}
	active, err := os.ReadFile(filepath.Join(directory, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(active))), &entry); err != nil {
		t.Fatal(err)
	}
	if entry["prev"] != lastHash {
		t.Fatalf("post-rotation prev = %v, want %s", entry["prev"], lastHash)
	}
	if _, err := New(directory); err != nil {
		t.Fatalf("reopen valid size-rotated chain: %v", err)
	}
}

func TestAuditRotationRejectsTamperedActiveFile(t *testing.T) {
	directory := t.TempDir()
	logger, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("server.started", nil)
	path := filepath.Join(directory, "audit.log")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(contents), "server.started", "server.altered", 1)
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if err := logger.RotateLogs(logger.audit.file.openedAt.Add(24 * time.Hour)); err != nil {
		t.Fatalf("rotation should report tampering and keep logging: %v", err)
	}
	archives, err := filepath.Glob(filepath.Join(directory, "audit.log.????-??-??*"))
	if err != nil || len(archives) != 0 {
		t.Fatalf("tampered audit file was archived: %v, %v", archives, err)
	}
	logger.AuditLog("server.stopped", nil)
	contents, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	var failures int
	var last map[string]any
	for _, line := range lines {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatal(err)
		}
		if entry["event"] == "security.audit_chain_broken" {
			failures++
		}
		last = entry
	}
	if failures != 1 || last["event"] != "server.stopped" {
		t.Fatalf("tamper report count=%d final event=%v", failures, last["event"])
	}
}

func TestAuditChainRejectsSymlinkAnchor(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "other")
	anchor := filepath.Join(directory, "audit.anchor")
	if err := os.WriteFile(target, []byte(zeroAuditHash+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, anchor); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := New(directory); err == nil {
		t.Fatal("expected symlink audit anchor to be rejected")
	}
	contents, err := os.ReadFile(target)
	if err != nil || string(contents) != zeroAuditHash+"\n" {
		t.Fatalf("audit anchor target changed: %q, %v", contents, err)
	}
}

func TestAuditMirrorFailureIsRecordedAfterAuthoritativeEntry(t *testing.T) {
	logger, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logger.SetAuditMirror(func(AuditRecord) error { return os.ErrPermission })
	logger.AuditLog("config.updated", nil)
	contents, err := os.ReadFile(filepath.Join(logger.logDir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit entries after failed mirror = %d, want source event and mirror failure", len(lines))
	}
	var source, failure map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &source); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &failure); err != nil {
		t.Fatal(err)
	}
	if source["event"] != "config.updated" || failure["event"] != "audit.mirror_failed" || failure["prev"] != hashAuditLine(lines[0]) {
		t.Fatalf("unexpected failed mirror audit sequence: %#v %#v", source, failure)
	}
}

func TestNormalizeAuditEntryRedactsCredentialsAndEmailAddresses(t *testing.T) {
	entry, err := normalizeAuditEntry([]byte(`{"event":"email.test_sent","data":{"recipient":"jane@example.com","password":"swordfish","message":"sent to jane@example.com"}}`))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"jane@example.com", "swordfish"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("audit data contains sensitive value %q: %s", forbidden, encoded)
		}
	}
	if !strings.Contains(string(encoded), "j***e@e***.com") || !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatalf("audit data was not masked: %s", encoded)
	}
}

func TestAuditChainTamperingIsReportedOnce(t *testing.T) {
	directory := t.TempDir()
	logger, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	logger.AuditLog("server.started", nil)
	logger.AuditLog("server.stopped", nil)
	path := filepath.Join(directory, "audit.log")
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(contents), "server.started", "server.altered", 1)
	if err := os.WriteFile(path, []byte(tampered), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(directory); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(contents)), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit lines after tamper detection = %d, want 3", len(lines))
	}
	var reported map[string]any
	if err := json.Unmarshal([]byte(lines[2]), &reported); err != nil {
		t.Fatal(err)
	}
	if reported["event"] != "security.audit_chain_broken" || reported["severity"] != "critical" {
		t.Fatalf("tamper report = %#v", reported)
	}
	if _, err := New(directory); err != nil {
		t.Fatal(err)
	}
	contents, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(contents)), "\n"); len(lines) != 3 {
		t.Fatalf("repeated startup added a duplicate tamper report; lines=%d", len(lines))
	}
}

func TestAuditChainSeparatesMissingFinalRecordNewline(t *testing.T) {
	directory := t.TempDir()
	first, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	first.AuditLog("server.before_restart", nil)
	path := filepath.Join(directory, "audit.log")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(original) == 0 || original[len(original)-1] != '\n' {
		t.Fatal("expected initial audit entry to end with a newline")
	}
	withoutBoundary := original[:len(original)-1]
	if err := os.WriteFile(path, withoutBoundary, 0600); err != nil {
		t.Fatal(err)
	}
	second, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	second.AuditLog("server.after_restart", nil)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("audit record lines = %d, want 2: %q", len(lines), contents)
	}
	var previous, next map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &previous); err != nil {
		t.Fatalf("preserved audit record is not valid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &next); err != nil {
		t.Fatalf("new audit record is not valid JSON: %v", err)
	}
	if next["event"] != "server.after_restart" || next["prev"] != hashAuditLine(lines[0]) {
		t.Fatalf("new audit record does not continue chain: %#v", next)
	}
}

func TestAuditChainPreservesPartialTailAndWritesReadableFailureRecords(t *testing.T) {
	directory := t.TempDir()
	first, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	first.AuditLog("server.before_failure", nil)
	path := filepath.Join(directory, "audit.log")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	partial := original[:len(original)-12]
	if err := os.WriteFile(path, partial, 0600); err != nil {
		t.Fatal(err)
	}
	second, err := New(directory)
	if err != nil {
		t.Fatal(err)
	}
	second.AuditLog("server.after_failure", nil)
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
	if len(lines) != 3 || lines[0] != strings.TrimSuffix(string(partial), "\n") {
		t.Fatalf("partial audit tail was not preserved as its own line: %q", contents)
	}
	for index, line := range lines[1:] {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("recovery audit record %d is not parseable: %v", index+1, err)
		}
		if index == 0 && entry["event"] != "security.audit_chain_broken" {
			t.Fatalf("first recovery event = %v, want chain failure", entry["event"])
		}
	}
}
