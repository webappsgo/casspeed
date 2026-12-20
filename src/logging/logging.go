package logging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
)

type Logger struct {
	Access           *log.Logger
	Server           *log.Logger
	Scheduler        *log.Logger
	Error            *log.Logger
	Audit            *log.Logger
	Security         *log.Logger
	Debug            *log.Logger
	logDir           string
	rotators         []*rotationWriter
	audit            *auditChainWriter
	auditRemote      io.Writer
	remote           []RemoteSink
	reconfigureMu    sync.Mutex
	accessOutput     *dynamicWriter
	auditOutput      *dynamicWriter
	serverHandler    *dynamicSlogHandler
	schedulerHandler *dynamicSlogHandler
	errorHandler     *dynamicSlogHandler
	securityHandler  *dynamicSlogHandler
	debugHandler     *dynamicSlogHandler
}

type dynamicWriter struct {
	mu     sync.RWMutex
	target io.Writer
}

func newDynamicWriter(target io.Writer) *dynamicWriter {
	return &dynamicWriter{target: target}
}

func (w *dynamicWriter) Write(data []byte) (int, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.target == nil {
		return len(data), nil
	}
	return w.target.Write(data)
}

type dynamicSlogHandler struct {
	mu      sync.RWMutex
	handler slog.Handler
}

func newDynamicSlogHandler(handler slog.Handler) *dynamicSlogHandler {
	return &dynamicSlogHandler{handler: handler}
}

func (h *dynamicSlogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handler.Enabled(ctx, level)
}

func (h *dynamicSlogHandler) Handle(ctx context.Context, record slog.Record) error {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handler.Handle(ctx, record)
}

func (h *dynamicSlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return newDynamicSlogHandler(h.handler.WithAttrs(attrs))
}

func (h *dynamicSlogHandler) WithGroup(name string) slog.Handler {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return newDynamicSlogHandler(h.handler.WithGroup(name))
}

func (h *dynamicSlogHandler) snapshot() slog.Handler {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.handler
}

func New(logDir string, policies ...config.LogsConfig) (*Logger, error) {
	logs := config.LogsConfig{}
	if len(policies) > 0 {
		logs = policies[0]
	} else {
		logs.Access.Filename, logs.Access.Rotate = "access.log", "monthly"
		logs.ServerLog.Filename, logs.ServerLog.Rotate = "server.log", "weekly,50MB"
		logs.Error.Filename, logs.Error.Rotate = "error.log", "weekly,50MB"
		logs.Audit.Filename, logs.Audit.Rotate = "audit.log", "daily"
		logs.Security.Filename, logs.Security.Rotate = "security.log", "weekly,50MB"
	}
	return NewWithConfig(logDir, "", logs, nil)
}

// NewWithConfig initializes local loggers and configured asynchronous sinks.
func NewWithConfig(logDir, configDir string, logs config.LogsConfig, secrets []string, runtimeDebug ...bool) (*Logger, error) {
	return newConfiguredLogger(logDir, configDir, logs, secrets, true, runtimeDebug...)
}

func newConfiguredLogger(logDir, configDir string, logs config.LogsConfig, secrets []string, reportAuditState bool, runtimeDebug ...bool) (*Logger, error) {
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return nil, fmt.Errorf("creating log directory: %w", err)
	}
	defaults := logs.Defaults
	if defaults.Rotate == "" {
		defaults.Rotate = "weekly,50MB"
	}
	if defaults.Keep == "" {
		defaults.Keep = "none"
	}
	newWriter := func(defaultFilename, filename, rotate, keep string) (*rotationWriter, error) {
		if filename == "" {
			filename = defaultFilename
		}
		if rotate == "" {
			rotate = defaults.Rotate
		}
		if keep == "" {
			keep = defaults.Keep
		}
		return NewRotationWriter(filepath.Join(logDir, filename), RotationOptions{Rotate: rotate, Keep: keep})
	}

	accessFile, err := newWriter("access.log", logs.Access.Filename, logs.Access.Rotate, logs.Access.Keep)
	if err != nil {
		return nil, err
	}

	serverFile, err := newWriter("server.log", logs.ServerLog.Filename, logs.ServerLog.Rotate, logs.ServerLog.Keep)
	if err != nil {
		return nil, err
	}

	errorFile, err := newWriter("error.log", logs.Error.Filename, logs.Error.Rotate, logs.Error.Keep)
	if err != nil {
		return nil, err
	}

	auditFile, err := newWriter("audit.log", logs.Audit.Filename, logs.Audit.Rotate, logs.Audit.Keep)
	if err != nil {
		return nil, err
	}
	auditFile.compress = logs.Audit.Compress

	securityFile, err := newWriter("security.log", logs.Security.Filename, logs.Security.Rotate, logs.Security.Keep)
	if err != nil {
		return nil, err
	}
	debugEnabled := logs.Debug.Enabled != nil && *logs.Debug.Enabled
	if len(runtimeDebug) > 0 && runtimeDebug[0] {
		debugEnabled = true
	}
	var debugFile *rotationWriter
	if debugEnabled {
		debugFile, err = newWriter("debug.log", logs.Debug.Filename, logs.Debug.Rotate, logs.Debug.Keep)
		if err != nil {
			for _, writer := range []*rotationWriter{accessFile, serverFile, errorFile, securityFile, auditFile} {
				_ = writer.file.Close()
			}
			return nil, err
		}
	}

	auditMode := os.FileMode(0600)
	if strings.TrimSpace(logs.Audit.Group) != "" {
		auditMode = 0640
	}
	auditChain, err := newAuditChainWriter(auditFile, auditMode)
	if err != nil {
		for _, writer := range []*rotationWriter{accessFile, serverFile, errorFile, securityFile, auditFile} {
			_ = writer.file.Close()
		}
		if debugFile != nil {
			_ = debugFile.file.Close()
		}
		return nil, fmt.Errorf("initialize audit log: %w", err)
	}
	remoteSinks, err := createRemoteSinks(logs.Remote, configDir, secrets)
	if err != nil {
		for _, writer := range []*rotationWriter{accessFile, serverFile, errorFile, securityFile, auditFile} {
			_ = writer.file.Close()
		}
		if debugFile != nil {
			_ = debugFile.file.Close()
		}
		return nil, err
	}
	remoteAccess := newRemoteLogWriter(remoteSinks, "access", "info")
	remoteServer := newRemoteLogWriter(remoteSinks, "server", "info")
	remoteError := newRemoteLogWriter(remoteSinks, "error", "error")
	remoteAudit := newRemoteLogWriter(remoteSinks, "audit", "info")
	remoteSecurity := newRemoteLogWriter(remoteSinks, "security", "info")
	level := slog.LevelInfo
	switch strings.ToLower(logs.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	rotators := []*rotationWriter{accessFile, serverFile, errorFile, securityFile}
	if debugFile != nil {
		rotators = append(rotators, debugFile)
	}
	accessOutput := newDynamicWriter(io.MultiWriter(accessFile, os.Stdout, remoteAccess))
	serverHandler := newDynamicSlogHandler(newSlogHandler(io.MultiWriter(serverFile, os.Stdout, remoteServer), level, logs.ServerLog.Format))
	schedulerHandler := newDynamicSlogHandler(newSlogHandler(serverFile, level, logs.ServerLog.Format))
	errorHandler := newDynamicSlogHandler(newSlogHandler(io.MultiWriter(errorFile, os.Stderr, remoteError), slog.LevelError, logs.Error.Format))
	securityHandler := newDynamicSlogHandler(newSlogHandler(securityFormatSink(logs.Security.Format, securityFile, os.Stdout, remoteSecurity), slog.LevelInfo, logs.Security.Format))
	debugOutput := io.Writer(io.Discard)
	if debugFile != nil {
		remoteDebug := newRemoteLogWriter(remoteSinks, "debug", "debug")
		debugOutput = io.MultiWriter(debugFile, remoteDebug)
	}
	debugHandler := newDynamicSlogHandler(newSlogHandler(debugOutput, slog.LevelDebug, logs.Debug.Format))
	auditOutput := newDynamicWriter(remoteAudit)
	logger := &Logger{
		Access:           log.New(accessOutput, "", 0),
		Server:           slog.NewLogLogger(serverHandler, level),
		Scheduler:        slog.NewLogLogger(schedulerHandler, level),
		Error:            slog.NewLogLogger(errorHandler, slog.LevelError),
		Audit:            slog.NewLogLogger(newRawAuditHandler(io.MultiWriter(auditChain, auditOutput)), slog.LevelInfo),
		Security:         slog.NewLogLogger(securityHandler, slog.LevelInfo),
		Debug:            slog.NewLogLogger(debugHandler, slog.LevelDebug),
		logDir:           logDir,
		rotators:         rotators,
		audit:            auditChain,
		auditRemote:      auditOutput,
		remote:           remoteSinks,
		accessOutput:     accessOutput,
		auditOutput:      auditOutput,
		serverHandler:    serverHandler,
		schedulerHandler: schedulerHandler,
		errorHandler:     errorHandler,
		securityHandler:  securityHandler,
		debugHandler:     debugHandler,
	}
	if reportAuditState && auditChain.broken != "" && !auditChain.reportedBroken {
		logger.AuditLog("security.audit_chain_broken", map[string]interface{}{
			"file": filepath.Base(auditFile.path), "line": auditChain.lineNum, "reason": auditChain.broken,
		})
		auditChain.reportedBroken = true
	}
	return logger, nil
}

func createRemoteSinks(cfg config.RemoteLogsConfig, configDir string, secrets []string) ([]RemoteSink, error) {
	var sinks []RemoteSink
	warn := func(message string) { log.Printf("WARN: %s", message) }
	if cfg.Loki.Enabled {
		sink, err := NewLokiSink(cfg.Loki, secrets, warn)
		if err != nil {
			return nil, fmt.Errorf("initialize remote Loki sink: %w", err)
		}
		sinks = append(sinks, sink)
	}
	if cfg.Syslog.Enabled {
		sink, err := NewSyslogSink(cfg.Syslog, configDir, secrets, warn)
		if err != nil {
			for _, existing := range sinks {
				_ = existing.Close(context.Background())
			}
			return nil, fmt.Errorf("initialize remote syslog sink: %w", err)
		}
		sinks = append(sinks, sink)
	}
	return sinks, nil
}

type remoteLogWriter struct {
	sinks []RemoteSink
	kind  string
	level string
}

func newRemoteLogWriter(sinks []RemoteSink, kind, level string) io.Writer {
	return &remoteLogWriter{sinks: sinks, kind: kind, level: level}
}

func (w *remoteLogWriter) Write(data []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(data), "\r\n"), "\n") {
		if line == "" {
			continue
		}
		level := w.level
		lower := strings.ToLower(line)
		for _, candidate := range []string{"debug", "info", "warn", "error"} {
			if strings.Contains(lower, "level="+candidate) || strings.Contains(lower, "["+strings.ToUpper(candidate)+"]") {
				level = candidate
				break
			}
		}
		event := RemoteEvent{Kind: w.kind, Level: level, Timestamp: time.Now().UTC(), Message: line}
		for _, sink := range w.sinks {
			sink.Enqueue(event)
		}
	}
	return len(data), nil
}

// Close drains remote queues within the caller's shutdown deadline and closes local files.
func (l *Logger) Close(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.reconfigureMu.Lock()
	defer l.reconfigureMu.Unlock()
	var failures []error
	for _, sink := range l.remote {
		if err := sink.Close(ctx); err != nil {
			failures = append(failures, err)
		}
	}
	files := make([]*rotationWriter, 0, len(l.rotators)+1)
	files = append(files, l.rotators...)
	if l.audit != nil && l.audit.file != nil {
		files = append(files, l.audit.file)
	}
	for _, writer := range files {
		if writer.file == nil {
			continue
		}
		if err := writer.file.Sync(); err != nil {
			failures = append(failures, err)
		}
		if err := writer.file.Close(); err != nil {
			failures = append(failures, err)
		}
		writer.file = nil
	}
	return errors.Join(failures...)
}

func (l *Logger) Reconfigure(logDir, configDir string, logs config.LogsConfig, secrets []string, runtimeDebug ...bool) error {
	if l == nil {
		return errors.New("logger is unavailable")
	}
	l.reconfigureMu.Lock()
	defer l.reconfigureMu.Unlock()
	if l.serverHandler == nil || l.schedulerHandler == nil || l.errorHandler == nil || l.securityHandler == nil || l.debugHandler == nil || l.accessOutput == nil || l.auditOutput == nil {
		return errors.New("logger cannot be reconfigured")
	}
	if l.audit == nil || l.audit.file == nil {
		return errors.New("logger audit stream is unavailable")
	}
	lockedHandlers := []*dynamicSlogHandler{l.serverHandler, l.schedulerHandler, l.errorHandler, l.securityHandler, l.debugHandler}
	for _, handler := range lockedHandlers {
		handler.mu.Lock()
	}
	l.accessOutput.mu.Lock()
	l.auditOutput.mu.Lock()
	l.audit.file.mu.Lock()
	defer func() {
		l.audit.file.mu.Unlock()
		l.auditOutput.mu.Unlock()
		l.accessOutput.mu.Unlock()
		for index := len(lockedHandlers) - 1; index >= 0; index-- {
			lockedHandlers[index].mu.Unlock()
		}
	}()
	candidate, err := newConfiguredLogger(logDir, configDir, logs, secrets, false, runtimeDebug...)
	if err != nil {
		return err
	}
	if candidate.audit == nil || candidate.audit.file == nil {
		discardCandidateLogger(candidate)
		return errors.New("candidate logger audit stream is unavailable")
	}
	if candidate.audit.file.file == nil {
		discardCandidateLogger(candidate)
		return errors.New("candidate logger audit file is unavailable")
	}
	if err := candidate.audit.file.file.Close(); err != nil {
		discardCandidateLogger(candidate)
		return fmt.Errorf("close unused candidate audit file: %w", err)
	}
	candidate.audit.file.file = nil
	oldRotators := l.rotators
	oldRemote := l.remote
	l.serverHandler.handler = candidate.serverHandler.snapshot()
	l.schedulerHandler.handler = candidate.schedulerHandler.snapshot()
	l.errorHandler.handler = candidate.errorHandler.snapshot()
	l.securityHandler.handler = candidate.securityHandler.snapshot()
	l.debugHandler.handler = candidate.debugHandler.snapshot()
	l.accessOutput.target = candidate.accessOutput
	l.auditOutput.target = candidate.auditOutput
	l.audit.file.compress = logs.Audit.Compress
	l.auditRemote = l.auditOutput
	l.logDir = logDir
	l.rotators = candidate.rotators
	l.remote = candidate.remote
	if err := closeRotationWriters(oldRotators); err != nil {
		log.Printf("WARN: close previous log writers after reconfiguration: %v", err)
	}
	for _, sink := range oldRemote {
		if err := sink.Close(context.Background()); err != nil {
			log.Printf("WARN: close previous remote log sink after reconfiguration: %v", err)
		}
	}
	return nil
}

func discardCandidateLogger(candidate *Logger) {
	if candidate == nil {
		return
	}
	if candidate.audit != nil && candidate.audit.file != nil && candidate.audit.file.file != nil {
		_ = candidate.audit.file.file.Close()
		candidate.audit.file.file = nil
	}
	_ = closeRotationWriters(candidate.rotators)
	for _, sink := range candidate.remote {
		_ = sink.Close(context.Background())
	}
}

func closeRotationWriters(writers []*rotationWriter) error {
	var failures []error
	for _, writer := range writers {
		if writer == nil || writer.file == nil {
			continue
		}
		if err := writer.file.Sync(); err != nil {
			failures = append(failures, err)
		}
		if err := writer.file.Close(); err != nil {
			failures = append(failures, err)
		}
		writer.file = nil
	}
	return errors.Join(failures...)
}

func (l *Logger) Reopen() error {
	if l == nil {
		return nil
	}
	l.reconfigureMu.Lock()
	defer l.reconfigureMu.Unlock()
	var failures []error
	for _, writer := range l.rotators {
		if err := writer.Reopen(); err != nil {
			failures = append(failures, err)
		}
	}
	if l.audit != nil {
		if err := l.audit.Reopen(); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

type rawAuditHandler struct {
	writer io.Writer
}

func newRawAuditHandler(writer io.Writer) slog.Handler {
	return rawAuditHandler{writer: writer}
}

func (h rawAuditHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h rawAuditHandler) Handle(_ context.Context, record slog.Record) error {
	message := strings.TrimRight(record.Message, "\n") + "\n"
	_, err := io.WriteString(h.writer, message)
	return err
}

func (h rawAuditHandler) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h rawAuditHandler) WithGroup(string) slog.Handler { return h }

func newSlogLogger(writer io.Writer, level slog.Level, format ...string) *log.Logger {
	selected := "text"
	if len(format) > 0 && format[0] != "" {
		selected = format[0]
	}
	return slog.NewLogLogger(newSlogHandler(writer, level, selected), level)
}

func newSlogHandler(writer io.Writer, level slog.Level, selected string) slog.Handler {
	var handler slog.Handler
	if selected == "json" {
		handler = slog.NewJSONHandler(writer, &slog.HandlerOptions{Level: level})
	} else {
		handler = textLogHandler{writer: writer, level: level}
	}
	return handler
}

type textLogHandler struct {
	writer io.Writer
	level  slog.Level
	attrs  []slog.Attr
	group  string
}

func (h textLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.level
}

func (h textLogHandler) Handle(_ context.Context, record slog.Record) error {
	now := record.Time
	if now.IsZero() {
		now = time.Now()
	}
	var line strings.Builder
	line.WriteString(now.Format(time.RFC3339Nano))
	line.WriteString(" [")
	line.WriteString(strings.ToUpper(record.Level.String()))
	line.WriteString("] ")
	line.WriteString(cleanTextLogValue(record.Message))
	attrs := append([]slog.Attr(nil), h.attrs...)
	record.Attrs(func(attr slog.Attr) bool {
		attrs = append(attrs, attr)
		return true
	})
	for _, attr := range attrs {
		if attr.Equal(slog.Attr{}) {
			continue
		}
		key := attr.Key
		if h.group != "" {
			key = h.group + "." + key
		}
		value := cleanTextLogValue(fmt.Sprint(attr.Value.Resolve().Any()))
		line.WriteByte(' ')
		line.WriteString(cleanTextLogValue(key))
		line.WriteByte('=')
		line.WriteString(strconv.QuoteToASCII(value))
	}
	line.WriteByte('\n')
	_, err := io.WriteString(h.writer, line.String())
	return err
}

func (h textLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	h.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return h
}

func (h textLogHandler) WithGroup(name string) slog.Handler {
	if h.group == "" {
		h.group = name
	} else {
		h.group += "." + name
	}
	return h
}

func cleanTextLogValue(value string) string {
	var cleaned strings.Builder
	cleaned.Grow(len(value))
	for _, char := range value {
		if char < 0x20 || char > 0x7e {
			cleaned.WriteByte(' ')
			continue
		}
		cleaned.WriteByte(byte(char))
	}
	return cleaned.String()
}

func (l *Logger) AuditLog(event string, data map[string]interface{}) {
	_ = l.AuditLogError(event, data)
}

func (l *Logger) AuditLogError(event string, data map[string]interface{}) error {
	if l == nil || l.audit == nil {
		return errors.New("audit log is unavailable")
	}
	entry := map[string]interface{}{
		"timestamp": time.Now().UTC().Format(time.RFC3339),
		"event":     event,
		"data":      data,
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	if _, err := l.audit.Write(encoded); err != nil {
		return fmt.Errorf("append audit event: %w", err)
	}
	if l.auditRemote != nil {
		if _, err := l.auditRemote.Write(append(encoded, '\n')); err != nil {
			return fmt.Errorf("send audit event to remote sinks: %w", err)
		}
	}
	return nil
}

func (l *Logger) SetAuditMirror(mirror func(AuditRecord) error) {
	if l == nil || l.audit == nil {
		return
	}
	l.audit.SetMirror(mirror)
}
