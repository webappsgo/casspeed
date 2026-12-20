package logging

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type rotationPolicy uint8

const (
	rotationWeekly rotationPolicy = iota
	rotationDaily
	rotationMonthly
	rotationYearly
	rotationNever
)

// RotationOptions configures time/size rotation and archive retention.
// Rotate accepts never, daily, weekly, monthly, yearly, NMB, NGB, or a
// time policy followed by a comma and a size limit (for example weekly,50MB).
// Keep accepts none, forever, a count, or a count suffixed by d, w, or m.
type RotationOptions struct {
	Rotate string
	Keep   string
}

type retentionPolicy struct {
	forever bool
	count   int
	age     time.Duration
}

type rotationWriter struct {
	mu       sync.Mutex
	path     string
	policy   rotationPolicy
	maxBytes int64
	keep     retentionPolicy
	compress bool
	file     *os.File
	openedAt time.Time
}

var archiveNamePattern = regexp.MustCompile(`^(.*)\.([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\.([0-9]+))?(?:\.gz)?$`)

// NewRotationWriter creates a rotating log writer with the supplied policies.
func NewRotationWriter(path string, options RotationOptions) (*rotationWriter, error) {
	policy, maxBytes, err := parseRotation(options.Rotate)
	if err != nil {
		return nil, fmt.Errorf("logging.rotate: %w", err)
	}
	keep, err := parseRetention(options.Keep)
	if err != nil {
		return nil, fmt.Errorf("logging.keep: %w", err)
	}
	w := &rotationWriter{path: path, policy: policy, maxBytes: maxBytes, keep: keep}
	if err := w.open(time.Now()); err != nil {
		return nil, err
	}
	return w, nil
}

// newRotationWriter preserves compatibility with existing in-package callers.
func newRotationWriter(path string, policy rotationPolicy, maxBytes int64) (*rotationWriter, error) {
	w := &rotationWriter{path: path, policy: policy, maxBytes: maxBytes, keep: retentionPolicy{forever: true}}
	if err := w.open(time.Now()); err != nil {
		return nil, err
	}
	return w, nil
}

func parseRotation(value string) (rotationPolicy, int64, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		value = "never"
	}
	parts := strings.Split(value, ",")
	if len(parts) > 2 || len(parts) == 2 && parts[0] == "" {
		return rotationNever, 0, fmt.Errorf("invalid rotation policy %q", value)
	}
	var policy rotationPolicy
	var size int64
	if len(parts) == 1 {
		if parsed, ok := parseSize(parts[0]); ok {
			policy, size = rotationNever, parsed
		} else {
			var ok bool
			policy, ok = parseTimePolicy(parts[0])
			if !ok {
				return rotationNever, 0, fmt.Errorf("unsupported rotation policy %q", value)
			}
		}
	} else {
		var ok bool
		policy, ok = parseTimePolicy(parts[0])
		if !ok || policy == rotationNever {
			return rotationNever, 0, fmt.Errorf("unsupported time rotation policy %q", parts[0])
		}
		size, ok = parseSize(parts[1])
		if !ok {
			return rotationNever, 0, fmt.Errorf("invalid rotation size %q", parts[1])
		}
	}
	return policy, size, nil
}

func parseTimePolicy(value string) (rotationPolicy, bool) {
	switch value {
	case "never":
		return rotationNever, true
	case "daily":
		return rotationDaily, true
	case "weekly":
		return rotationWeekly, true
	case "monthly":
		return rotationMonthly, true
	case "yearly":
		return rotationYearly, true
	default:
		return rotationNever, false
	}
}

func parseSize(value string) (int64, bool) {
	value = strings.TrimSpace(strings.ToUpper(value))
	var unit int64
	switch {
	case strings.HasSuffix(value, "MB"):
		unit, value = 1<<20, strings.TrimSuffix(value, "MB")
	case strings.HasSuffix(value, "GB"):
		unit, value = 1<<30, strings.TrimSuffix(value, "GB")
	default:
		return 0, false
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 || n > int64(^uint64(0)>>1)/unit {
		return 0, false
	}
	return n * unit, true
}

func parseRetention(value string) (retentionPolicy, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" || value == "none" {
		return retentionPolicy{}, nil
	}
	if value == "forever" {
		return retentionPolicy{forever: true}, nil
	}
	suffix := value[len(value)-1]
	switch suffix {
	case 'd', 'w', 'm':
		n, err := strconv.Atoi(value[:len(value)-1])
		if err != nil || n <= 0 {
			return retentionPolicy{}, fmt.Errorf("invalid retention policy %q", value)
		}
		unit := 24 * time.Hour
		switch suffix {
		case 'w':
			unit *= 7
		case 'm':
			unit *= 30
		}
		if int64(n) > int64(^uint64(0)>>1)/int64(unit) {
			return retentionPolicy{}, fmt.Errorf("retention policy %q is too large", value)
		}
		return retentionPolicy{age: time.Duration(n) * unit}, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n <= 0 {
		return retentionPolicy{}, fmt.Errorf("invalid retention policy %q", value)
	}
	return retentionPolicy{count: n}, nil
}

func (w *rotationWriter) open(now time.Time) error {
	if info, err := os.Lstat(w.path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("open log file %s: refusing non-regular file", filepath.Base(w.path))
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect log file %s: %w", filepath.Base(w.path), err)
	}
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", filepath.Base(w.path), err)
	}
	w.file = file
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		w.file = nil
		return fmt.Errorf("inspect log file %s: %w", filepath.Base(w.path), err)
	}
	w.openedAt = info.ModTime()
	if w.openedAt.IsZero() {
		w.openedAt = now
	}
	return nil
}

func (w *rotationWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.rotateIfDue(time.Now(), int64(len(data))); err != nil {
		return 0, err
	}
	if w.file == nil {
		if err := w.open(time.Now()); err != nil {
			return 0, err
		}
	}
	return w.file.Write(data)
}

func (w *rotationWriter) Reopen() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		if err := w.file.Sync(); err != nil {
			return err
		}
		if err := w.file.Close(); err != nil {
			return err
		}
		w.file = nil
	}
	return w.open(time.Now())
}

func (w *rotationWriter) writeUnrotated(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.open(time.Now()); err != nil {
			return 0, err
		}
	}
	return w.file.Write(data)
}

func (w *rotationWriter) rotateIfDue(now time.Time, incomingBytes int64) error {
	if w.file == nil {
		return w.open(now)
	}
	due, err := w.rotationDue(now, incomingBytes)
	if err != nil || !due {
		return err
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync log file %s: %w", filepath.Base(w.path), err)
	}
	if err := w.file.Close(); err != nil {
		w.file = nil
		return fmt.Errorf("close log file %s: %w", filepath.Base(w.path), err)
	}
	w.file = nil
	archive, err := w.nextArchivePath(now)
	if err != nil {
		_ = w.open(now)
		return err
	}
	if err := os.Rename(w.path, archive); err != nil {
		openErr := w.open(now)
		return errors.Join(fmt.Errorf("archive log file %s: %w", filepath.Base(w.path), err), openErr)
	}
	var failures []error
	if w.compress {
		if err := compressArchive(archive); err != nil {
			failures = append(failures, err)
		}
	}
	if err := syncDirectory(filepath.Dir(w.path)); err != nil {
		failures = append(failures, err)
	}
	if err := w.open(now); err != nil {
		failures = append(failures, err)
	}
	if w.file != nil {
		if err := w.pruneArchives(now); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func compressArchive(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect log archive %s for compression: %w", filepath.Base(path), err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to compress non-regular log archive %s", filepath.Base(path))
	}
	source, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log archive %s: %w", filepath.Base(path), err)
	}
	defer func() { _ = source.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".log-compress-*")
	if err != nil {
		return fmt.Errorf("create compressed log archive: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set compressed log archive permissions: %w", err)
	}
	compressor := gzip.NewWriter(tmp)
	if _, err := io.Copy(compressor, source); err != nil {
		_ = compressor.Close()
		_ = tmp.Close()
		return fmt.Errorf("compress log archive %s: %w", filepath.Base(path), err)
	}
	if err := compressor.Close(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("finish compressed log archive %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync compressed log archive %s: %w", filepath.Base(path), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close compressed log archive %s: %w", filepath.Base(path), err)
	}
	compressed := path + ".gz"
	if err := os.Rename(tmpPath, compressed); err != nil {
		return fmt.Errorf("install compressed log archive %s: %w", filepath.Base(path), err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove uncompressed log archive %s: %w", filepath.Base(path), err)
	}
	return syncDirectory(filepath.Dir(path))
}

func (w *rotationWriter) rotationDue(now time.Time, incomingBytes int64) (bool, error) {
	if w.file == nil {
		return false, nil
	}
	info, err := w.file.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect log file %s: %w", filepath.Base(w.path), err)
	}
	due := w.timeBoundaryPassed(now)
	if w.maxBytes > 0 && info.Size()+incomingBytes > w.maxBytes {
		due = true
	}
	return due && info.Size() > 0, nil
}

func (w *rotationWriter) nextArchivePath(now time.Time) (string, error) {
	base := w.path + "." + now.UTC().Format("2006-01-02")
	for i := 0; ; i++ {
		candidate := base
		if i > 0 {
			candidate += "." + strconv.Itoa(i)
		}
		occupied := false
		for _, path := range []string{candidate, candidate + ".gz"} {
			_, err := os.Lstat(path)
			if err == nil {
				occupied = true
				break
			}
			if !errors.Is(err, os.ErrNotExist) {
				return "", fmt.Errorf("inspect archive %s: %w", filepath.Base(path), err)
			}
		}
		if !occupied {
			return candidate, nil
		}
	}
}

func (w *rotationWriter) pruneArchives(now time.Time) error {
	if w.keep.forever {
		return nil
	}
	dir := filepath.Dir(w.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("list log archives: %w", err)
	}
	base := filepath.Base(w.path)
	archives := make([]archiveFile, 0)
	for _, entry := range entries {
		match := archiveNamePattern.FindStringSubmatch(entry.Name())
		if len(match) == 0 || match[1] != base {
			continue
		}
		date, err := time.Parse("2006-01-02", match[2])
		if err != nil {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		sequence := 0
		if match[3] != "" {
			sequence, _ = strconv.Atoi(match[3])
		}
		archives = append(archives, archiveFile{name: entry.Name(), date: date, sequence: sequence, modified: info.ModTime()})
	}
	sort.Slice(archives, func(i, j int) bool {
		if archives[i].date.Equal(archives[j].date) {
			return archives[i].sequence > archives[j].sequence
		}
		return archives[i].date.After(archives[j].date)
	})
	remove := make([]archiveFile, 0)
	if w.keep.age > 0 {
		cutoff := now.UTC().Add(-w.keep.age)
		for _, archive := range archives {
			if archive.modified.Before(cutoff) {
				remove = append(remove, archive)
			}
		}
	} else {
		keepCount := w.keep.count
		if keepCount > len(archives) {
			keepCount = len(archives)
		}
		remove = append(remove, archives[keepCount:]...)
	}
	for _, archive := range remove {
		path := filepath.Join(dir, archive.name)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect old log archive %s: %w", archive.name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove old log archive %s: %w", archive.name, err)
		}
	}
	return nil
}

type archiveFile struct {
	name     string
	date     time.Time
	sequence int
	modified time.Time
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync log directory: %w", err)
	}
	return nil
}

func (w *rotationWriter) timeBoundaryPassed(now time.Time) bool {
	opened, current := w.openedAt.UTC(), now.UTC()
	if !current.After(opened) {
		return false
	}
	switch w.policy {
	case rotationDaily:
		return current.Year() != opened.Year() || current.YearDay() != opened.YearDay()
	case rotationWeekly:
		weekStart := func(value time.Time) time.Time {
			midnight := time.Date(value.Year(), value.Month(), value.Day(), 0, 0, 0, 0, time.UTC)
			return midnight.AddDate(0, 0, -((int(midnight.Weekday()) + 6) % 7))
		}
		return !weekStart(current).Equal(weekStart(opened))
	case rotationMonthly:
		return current.Year() != opened.Year() || current.Month() != opened.Month()
	case rotationYearly:
		return current.Year() != opened.Year()
	default:
		return false
	}
}

// RotateLogs checks every configured log against its time and size policy.
func (l *Logger) RotateLogs(now time.Time) error {
	if l == nil {
		return nil
	}
	var failures []error
	if l.audit != nil {
		if err := l.audit.Rotate(now); err != nil {
			failures = append(failures, err)
		}
	}
	for _, writer := range l.rotators {
		writer.mu.Lock()
		err := writer.rotateIfDue(now, 0)
		writer.mu.Unlock()
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (w *auditChainWriter) Rotate(now time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	due, err := w.file.rotationDue(now, 0)
	if err != nil || !due {
		return err
	}
	return w.rotate(now)
}
