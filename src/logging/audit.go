package logging

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const zeroAuditHash = "0000000000000000000000000000000000000000000000000000000000000000"

var auditEmailPattern = regexp.MustCompile(`(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}`)
var auditSecretPattern = regexp.MustCompile(`(?i)(token|password|secret|session[_ -]?id|recovery[_ -]?key|private[_ -]?key)([=: ]+)([^\s,;]+)`)

type auditChainWriter struct {
	mu             sync.Mutex
	file           *rotationWriter
	anchor         string
	prev           string
	broken         string
	lineNum        int
	reportedBroken bool
	mirror         func(AuditRecord) error
	fileMode       os.FileMode
}

type AuditRecord struct {
	ID         string
	Timestamp  time.Time
	Level      string
	Category   string
	Action     string
	ActorType  string
	ActorID    string
	ActorIP    string
	TargetType string
	TargetID   string
	Details    map[string]any
	Success    bool
}

func newAuditChainWriter(file *rotationWriter, fileMode os.FileMode) (*auditChainWriter, error) {
	if fileMode != 0640 {
		fileMode = 0600
	}
	base := filepath.Base(file.path)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "" {
		stem = base
	}
	writer := &auditChainWriter{file: file, anchor: filepath.Join(filepath.Dir(file.path), stem+".anchor"), prev: zeroAuditHash, fileMode: fileMode}
	if err := os.Chmod(file.path, fileMode); err != nil {
		return nil, fmt.Errorf("set audit log permissions: %w", err)
	}
	anchorInfo, anchorStatErr := os.Lstat(writer.anchor)
	if anchorStatErr == nil {
		if !anchorInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("inspect audit anchor: refusing non-regular file")
		}
		if err := os.Chmod(writer.anchor, 0600); err != nil {
			return nil, fmt.Errorf("set audit anchor permissions: %w", err)
		}
	} else if !os.IsNotExist(anchorStatErr) {
		return nil, fmt.Errorf("inspect audit anchor: %w", anchorStatErr)
	}
	anchor, anchorErr := os.ReadFile(writer.anchor)
	if anchorErr == nil {
		trimmed := strings.TrimSpace(string(anchor))
		if len(trimmed) == 64 && strings.Trim(trimmed, "0123456789abcdef") == "" {
			writer.prev = trimmed
		} else {
			writer.broken = "anchor_mismatch"
		}
	} else if !os.IsNotExist(anchorErr) {
		return nil, fmt.Errorf("read audit anchor: %w", anchorErr)
	}
	contents, err := os.ReadFile(file.path)
	if err != nil {
		return nil, fmt.Errorf("read current audit log: %w", err)
	}
	if len(contents) > 0 {
		lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
		previous := zeroAuditHash
		if anchorErr == nil && writer.broken == "" {
			previous = writer.prev
		}
		for index, line := range lines {
			var entry struct {
				Prev    string         `json:"prev"`
				Event   string         `json:"event"`
				Details map[string]any `json:"details"`
			}
			if json.Unmarshal([]byte(line), &entry) != nil || entry.Prev != previous {
				writer.broken = "anchor_mismatch"
				if index == 0 && os.IsNotExist(anchorErr) && entry.Prev != "" && entry.Prev != zeroAuditHash {
					writer.broken = "anchor_missing"
				}
				writer.lineNum = index + 1
				previous = hashAuditLine(line)
				continue
			}
			if entry.Event == "security.audit_chain_broken" {
				writer.reportedBroken = true
			}
			previous = hashAuditLine(line)
		}
		writer.prev = previous
	} else if anchorErr != nil && !os.IsNotExist(anchorErr) {
		return nil, fmt.Errorf("read audit anchor: %w", anchorErr)
	}
	if len(contents) > 0 && contents[len(contents)-1] != '\n' {
		if _, err := file.file.Write([]byte{'\n'}); err != nil {
			return nil, fmt.Errorf("separate incomplete final audit record: %w", err)
		}
		if err := file.file.Sync(); err != nil {
			return nil, fmt.Errorf("sync audit record boundary: %w", err)
		}
	}
	return writer, nil
}

func (w *auditChainWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now().UTC()
	entry, err := normalizeAuditEntry(data)
	if err != nil {
		return 0, err
	}
	id, err := newAuditULID(now)
	if err != nil {
		return 0, err
	}
	entry["id"] = id
	entry["time"] = now.Format("2006-01-02T15:04:05.000Z")
	entry["prev"] = w.prev
	details, _ := entry["details"].(map[string]any)
	if details == nil {
		details = make(map[string]any)
	}
	details["audit_id"] = id
	entry["details"] = details
	encoded, err := json.Marshal(entry)
	if err != nil {
		return 0, fmt.Errorf("encode audit entry: %w", err)
	}
	encoded = append(encoded, '\n')
	due, err := w.file.rotationDue(now, int64(len(encoded)))
	if err != nil {
		return 0, err
	}
	if due {
		if err := w.rotate(now); err != nil {
			return 0, err
		}
	}
	entry["prev"] = w.prev
	encoded, err = json.Marshal(entry)
	if err != nil {
		return 0, fmt.Errorf("encode audit entry: %w", err)
	}
	encoded = append(encoded, '\n')
	n, err := w.file.writeUnrotated(encoded)
	if err != nil {
		return 0, err
	}
	if n != len(encoded) {
		return 0, fmt.Errorf("short write to audit log")
	}
	if err := w.file.file.Sync(); err != nil {
		return 0, fmt.Errorf("sync audit log: %w", err)
	}
	w.prev = hashAuditLine(strings.TrimSuffix(string(encoded), "\n"))
	if w.mirror != nil {
		if mirrorErr := w.mirror(auditRecord(entry, now)); mirrorErr != nil {
			if err := w.appendMirrorFailureLocked(now); err != nil {
				return len(data), fmt.Errorf("append mirror failure audit event: %w", err)
			}
		}
	}
	return len(data), nil
}

func (w *auditChainWriter) appendMirrorFailureLocked(now time.Time) error {
	id, err := newAuditULID(now)
	if err != nil {
		return err
	}
	entry := map[string]any{
		"id": id, "time": now.Format("2006-01-02T15:04:05.000Z"), "event": "audit.mirror_failed",
		"category": "server", "severity": "error", "actor": map[string]any{"type": "system"},
		"details": map[string]any{"audit_id": id}, "result": "failure", "prev": w.prev,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	due, err := w.file.rotationDue(now, int64(len(encoded)))
	if err != nil {
		return err
	}
	if due {
		if err := w.rotate(now); err != nil {
			return err
		}
	}
	entry["prev"] = w.prev
	encoded, err = json.Marshal(entry)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if _, err := w.file.writeUnrotated(encoded); err != nil {
		return err
	}
	if err := w.file.file.Sync(); err != nil {
		return err
	}
	w.prev = hashAuditLine(strings.TrimSuffix(string(encoded), "\n"))
	return nil
}

func auditRecord(entry map[string]any, now time.Time) AuditRecord {
	actor, _ := entry["actor"].(map[string]any)
	target, _ := entry["target"].(map[string]any)
	details, _ := entry["details"].(map[string]any)
	actorType, _ := actor["type"].(string)
	actorID, _ := actor["id"].(string)
	actorIP, _ := actor["ip"].(string)
	level, _ := entry["severity"].(string)
	category, _ := entry["category"].(string)
	event, _ := entry["event"].(string)
	targetType, _ := target["type"].(string)
	targetID, _ := target["id"].(string)
	id, _ := entry["id"].(string)
	result, _ := entry["result"].(string)
	return AuditRecord{ID: id, Timestamp: now, Level: level, Category: category, Action: event, ActorType: actorType, ActorID: actorID, ActorIP: actorIP, TargetType: targetType, TargetID: targetID, Details: details, Success: result == "success"}
}

func (w *auditChainWriter) SetMirror(mirror func(AuditRecord) error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mirror = mirror
}

func (w *auditChainWriter) Reopen() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	previousHash := w.prev
	var oldInfo os.FileInfo
	if w.file.file != nil {
		oldInfo, _ = w.file.file.Stat()
		if err := w.file.file.Sync(); err != nil {
			return err
		}
		if err := w.file.file.Close(); err != nil {
			return err
		}
		w.file.file = nil
	}
	pathInfo, err := os.Lstat(w.file.path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	rotated := err != nil || oldInfo == nil || !os.SameFile(oldInfo, pathInfo)
	if rotated {
		if err == nil && pathInfo.Size() != 0 {
			return errors.New("refusing to reopen a non-empty externally rotated audit log")
		}
		if err := writeAuditAnchor(w.anchor, previousHash); err != nil {
			return fmt.Errorf("write audit anchor before reopen: %w", err)
		}
		w.prev = previousHash
		w.lineNum = 0
	}
	if err := w.file.open(time.Now()); err != nil {
		return err
	}
	if err := os.Chmod(w.file.path, w.fileMode); err != nil {
		return err
	}
	return nil
}

func (w *auditChainWriter) rotate(now time.Time) error {
	line, err := w.verifyActiveFile()
	if err != nil {
		w.broken = "anchor_mismatch"
		w.lineNum = line
		if !w.reportedBroken {
			if appendErr := w.appendChainBrokenLocked(now); appendErr != nil {
				return fmt.Errorf("record audit chain failure: %w", appendErr)
			}
		}
		return nil
	}
	oldAnchor, anchorErr := os.ReadFile(w.anchor)
	if anchorErr != nil && !os.IsNotExist(anchorErr) {
		return fmt.Errorf("read audit anchor before rotation: %w", anchorErr)
	}
	hadAnchor := anchorErr == nil
	if err := w.file.file.Sync(); err != nil {
		return fmt.Errorf("sync active audit file before rotation: %w", err)
	}
	if err := w.file.file.Close(); err != nil {
		w.file.file = nil
		return fmt.Errorf("close active audit file before rotation: %w", err)
	}
	w.file.file = nil
	archive, err := w.file.nextArchivePath(now)
	if err != nil {
		_ = w.file.open(now)
		return err
	}
	if err := os.Rename(w.file.path, archive); err != nil {
		openErr := w.file.open(now)
		return errors.Join(fmt.Errorf("archive audit file: %w", err), openErr)
	}
	if err := syncDirectory(filepath.Dir(w.file.path)); err != nil {
		rollbackErr := os.Rename(archive, w.file.path)
		if rollbackErr == nil {
			rollbackErr = syncDirectory(filepath.Dir(w.file.path))
		}
		openErr := w.file.open(now)
		if openErr == nil {
			openErr = os.Chmod(w.file.path, w.fileMode)
		}
		return errors.Join(fmt.Errorf("sync audit log directory after archive: %w", err), rollbackErr, openErr)
	}
	if err := writeAuditAnchor(w.anchor, w.prev); err != nil {
		var restoreAnchorErr error
		if hadAnchor {
			restoreAnchorErr = writeAuditAnchor(w.anchor, strings.TrimSpace(string(oldAnchor)))
		} else {
			restoreAnchorErr = os.Remove(w.anchor)
			if os.IsNotExist(restoreAnchorErr) {
				restoreAnchorErr = nil
			}
			if restoreAnchorErr == nil {
				restoreAnchorErr = syncDirectory(filepath.Dir(w.anchor))
			}
		}
		rollbackErr := os.Rename(archive, w.file.path)
		if rollbackErr == nil {
			rollbackErr = syncDirectory(filepath.Dir(w.file.path))
		}
		openErr := w.file.open(now)
		if openErr == nil {
			openErr = os.Chmod(w.file.path, w.fileMode)
		}
		return errors.Join(fmt.Errorf("write audit anchor: %w", err), restoreAnchorErr, rollbackErr, openErr)
	}
	if err := w.file.open(now); err != nil {
		return err
	}
	if err := os.Chmod(w.file.path, w.fileMode); err != nil {
		return fmt.Errorf("set audit log permissions after rotation: %w", err)
	}
	var failures []error
	if w.file.compress {
		if err := compressArchive(archive); err != nil {
			failures = append(failures, err)
		}
	}
	if err := w.file.pruneArchives(now); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func writeAuditAnchor(path, value string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".audit-anchor-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(value + "\n"); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func (w *auditChainWriter) verifyActiveFile() (int, error) {
	contents, err := os.ReadFile(w.file.path)
	if err != nil {
		return 0, err
	}
	previous := zeroAuditHash
	anchor, err := os.ReadFile(w.anchor)
	if err == nil {
		previous = strings.TrimSpace(string(anchor))
		if len(previous) != 64 || strings.Trim(previous, "0123456789abcdef") != "" {
			return 0, fmt.Errorf("invalid audit anchor")
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	if len(contents) > 0 {
		lines := strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n")
		for index, line := range lines {
			var entry struct {
				Prev string `json:"prev"`
			}
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				return index + 1, fmt.Errorf("invalid record at line %d", index+1)
			}
			if entry.Prev != previous {
				return index + 1, fmt.Errorf("hash chain mismatch at line %d", index+1)
			}
			previous = hashAuditLine(line)
		}
	}
	if previous != w.prev {
		line := strings.Count(string(contents), "\n")
		if line == 0 && len(contents) > 0 {
			line = 1
		}
		return line, fmt.Errorf("active file hash does not match writer state")
	}
	return 0, nil
}

func (w *auditChainWriter) appendChainBrokenLocked(now time.Time) error {
	id, err := newAuditULID(now)
	if err != nil {
		return err
	}
	entry := map[string]any{
		"id": id, "time": now.Format("2006-01-02T15:04:05.000Z"), "event": "security.audit_chain_broken",
		"category": "security", "severity": "critical", "actor": map[string]any{"type": "system"},
		"details": map[string]any{"file": filepath.Base(w.file.path), "line": w.lineNum, "reason": w.broken},
		"result":  "failure", "prev": w.prev,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	if _, err := w.file.writeUnrotated(encoded); err != nil {
		return err
	}
	if err := w.file.file.Sync(); err != nil {
		return err
	}
	w.prev = hashAuditLine(strings.TrimSuffix(string(encoded), "\n"))
	w.reportedBroken = true
	return nil
}

func normalizeAuditEntry(data []byte) (map[string]any, error) {
	var decoded map[string]any
	message := sanitizeAuditString(strings.TrimSpace(string(data)))
	if err := json.Unmarshal([]byte(message), &decoded); err != nil || decoded == nil {
		event := strings.Fields(message)
		name := "audit.legacy_event"
		if len(event) > 0 {
			name = strings.TrimSuffix(event[0], ":")
		}
		decoded = map[string]any{"event": name, "details": map[string]any{"message": message}}
	} else if event, ok := decoded["event"].(string); ok {
		if details, found := decoded["data"]; found {
			decoded["details"] = details
			delete(decoded, "data")
		}
		decoded["event"] = event
	}
	event, _ := decoded["event"].(string)
	if event == "" {
		return nil, fmt.Errorf("audit event name is empty")
	}
	decoded["category"] = auditCategory(event)
	severity := "info"
	lower := strings.ToLower(event)
	if event == "security.audit_chain_broken" {
		severity = "critical"
	} else if strings.Contains(lower, "brute_force") || strings.Contains(lower, "attack") || strings.Contains(lower, "suspicious") {
		severity = "critical"
	} else if strings.Contains(lower, "failed") || strings.Contains(lower, "rejected") || strings.Contains(lower, "invalid") {
		severity = "warn"
		if strings.HasPrefix(lower, "backup.") || strings.HasPrefix(lower, "server.") || strings.HasPrefix(lower, "scheduler.") {
			severity = "error"
		}
	}
	decoded["severity"] = severity
	actor := map[string]any{"type": "system"}
	if details, ok := decoded["details"].(map[string]any); ok {
		actorID, _ := details["actor_id"].(string)
		if actorID == "" {
			actorID, _ = details["user_id"].(string)
		}
		actorType, _ := details["actor_type"].(string)
		if actorID != "" {
			if actorType == "" {
				actorType = "admin"
				if strings.HasPrefix(event, "user.") {
					actorType = "user"
				}
			}
			actor["type"] = actorType
			actor["id"] = actorID
		} else if strings.Contains(strings.ToLower(event), "login") && strings.Contains(strings.ToLower(event), "failed") {
			actor["type"] = "anonymous"
		}
		if ip, ok := details["ip"].(string); ok && ip != "" {
			actor["ip"] = ip
		} else if ip, ok := details["remote"].(string); ok && ip != "" {
			actor["ip"] = ip
		}
		if userAgent, ok := details["user_agent"].(string); ok && userAgent != "" {
			actor["user_agent"] = userAgent
		}
		if source, ok := details["source"].(string); ok && (source == "web" || source == "api" || source == "mcp" || source == "cli" || source == "scheduler") {
			decoded["source"] = source
		}
		if targetType, ok := details["target_type"].(string); ok && targetType != "" {
			target := map[string]any{"type": targetType}
			if targetID, ok := details["target_id"].(string); ok && targetID != "" {
				target["id"] = targetID
			}
			decoded["target"] = target
		}
	}
	decoded["actor"] = sanitizeAuditValue(actor)
	if details, ok := decoded["details"].(map[string]any); ok {
		decoded["details"] = sanitizeAuditValue(details)
	}
	result := "success"
	if details, ok := decoded["details"].(map[string]any); ok {
		if success, found := details["success"].(bool); found && !success {
			result = "failure"
		}
	}
	if severity == "warn" || severity == "error" || severity == "critical" {
		result = "failure"
	}
	decoded["result"] = result
	delete(decoded, "timestamp")
	return decoded, nil
}

func sanitizeAuditString(value string) string {
	value = auditSecretPattern.ReplaceAllString(value, "$1$2[REDACTED]")
	return auditEmailPattern.ReplaceAllStringFunc(value, func(address string) string {
		parts := strings.SplitN(address, "@", 2)
		local := parts[0]
		if len(local) > 1 {
			local = local[:1] + "***" + local[len(local)-1:]
		} else {
			local = "*"
		}
		domainParts := strings.Split(parts[1], ".")
		if len(domainParts) > 1 {
			domainParts[0] = domainParts[0][:1] + "***"
		}
		return local + "@" + strings.Join(domainParts, ".")
	})
}

func sanitizeAuditValue(value any) any {
	switch typed := value.(type) {
	case string:
		return sanitizeAuditString(typed)
	case map[string]any:
		clean := make(map[string]any, len(typed))
		for key, item := range typed {
			if auditSensitiveKey(key) {
				clean[key] = "[REDACTED]"
				continue
			}
			clean[key] = sanitizeAuditValue(item)
		}
		return clean
	case []any:
		clean := make([]any, len(typed))
		for index, item := range typed {
			clean[index] = sanitizeAuditValue(item)
		}
		return clean
	default:
		return value
	}
}

func auditSensitiveKey(key string) bool {
	key = strings.ToLower(key)
	for _, marker := range []string{"token", "password", "secret", "session_id", "session-id", "recovery_key", "recovery-key", "private_key", "private-key"} {
		if strings.Contains(key, marker) {
			return true
		}
	}
	return false
}

func auditCategory(event string) string {
	prefix, _, _ := strings.Cut(event, ".")
	switch prefix {
	case "admin":
		lower := strings.ToLower(event)
		switch {
		case strings.Contains(lower, "token"):
			return "tokens"
		case strings.Contains(lower, "invite"), strings.Contains(lower, "moderation"), strings.Contains(lower, "user"):
			return "users"
		case strings.Contains(lower, "login"), strings.Contains(lower, "logout"), strings.Contains(lower, "password"), strings.Contains(lower, "session"):
			return "authentication"
		case strings.Contains(lower, "security"):
			return "security"
		default:
			return "configuration"
		}
	case "auth", "login", "logout":
		return "authentication"
	case "user":
		if strings.Contains(event, "login") || strings.Contains(event, "logout") || strings.Contains(event, "auth") {
			return "authentication"
		}
		return "users"
	case "config", "configuration":
		return "configuration"
	case "security":
		return "security"
	case "token", "tokens":
		return "tokens"
	case "backup", "restore":
		return "backup"
	case "cluster":
		return "cluster"
	case "users":
		return "users"
	default:
		return "server"
	}
}

func hashAuditLine(line string) string {
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:])
}

func newAuditULID(now time.Time) (string, error) {
	var raw [16]byte
	ms := uint64(now.UnixMilli())
	for index := 5; index >= 0; index-- {
		raw[index] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(raw[6:]); err != nil {
		return "", fmt.Errorf("generate audit ULID: %w", err)
	}
	number := new(big.Int).SetBytes(raw[:])
	base := big.NewInt(32)
	mod := new(big.Int)
	output := make([]byte, 26)
	for index := len(output) - 1; index >= 0; index-- {
		number.QuoRem(number, base, mod)
		output[index] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"[mod.Int64()]
	}
	return string(output), nil
}
