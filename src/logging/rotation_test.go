package logging

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotationWriterArchivesOldContentOnSizeRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.log")
	writer, err := newRotationWriter(path, rotationWeekly, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.file.Close() }()
	if _, err := writer.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("6")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "6" {
		t.Fatalf("active log after size rotation = %q", data)
	}
	archives, err := filepath.Glob(path + ".????-??-??*")
	if err != nil || len(archives) != 1 {
		t.Fatalf("archive files = %v, error = %v", archives, err)
	}
	data, err = os.ReadFile(archives[0])
	if err != nil || string(data) != "12345" {
		t.Fatalf("archived log = %q, error = %v", data, err)
	}
}

func TestRotationWriterCompressesRetainedArchives(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := NewRotationWriter(path, RotationOptions{Rotate: "daily", Keep: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.file.Close() }()
	writer.compress = true
	if _, err := writer.Write([]byte("record\n")); err != nil {
		t.Fatal(err)
	}
	if err := writer.rotateIfDue(writer.openedAt.Add(24*time.Hour), 0); err != nil {
		t.Fatal(err)
	}
	archives, err := filepath.Glob(path + ".????-??-??*.gz")
	if err != nil || len(archives) != 1 {
		t.Fatalf("compressed archives = %v, error = %v", archives, err)
	}
	compressed, err := os.Open(archives[0])
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		_ = compressed.Close()
		t.Fatal(err)
	}
	contents, err := io.ReadAll(reader)
	_ = reader.Close()
	_ = compressed.Close()
	if err != nil || string(contents) != "record\n" {
		t.Fatalf("decompressed archive = %q, error = %v", contents, err)
	}
	if _, err := os.Stat(strings.TrimSuffix(archives[0], ".gz")); !os.IsNotExist(err) {
		t.Fatalf("uncompressed archive remains: %v", err)
	}
}

func TestParseRotationAndRetentionOptions(t *testing.T) {
	tests := []struct {
		rotate  string
		policy  rotationPolicy
		bytes   int64
		keep    string
		count   int
		age     time.Duration
		forever bool
	}{
		{rotate: "never", policy: rotationNever, keep: "none"},
		{rotate: "daily", policy: rotationDaily, keep: "3", count: 3},
		{rotate: "weekly,50MB", policy: rotationWeekly, bytes: 50 << 20, keep: "2w", age: 14 * 24 * time.Hour},
		{rotate: "monthly,2GB", policy: rotationMonthly, bytes: 2 << 30, keep: "12m", age: 360 * 24 * time.Hour},
		{rotate: "yearly", policy: rotationYearly, keep: "forever", forever: true},
		{rotate: "1GB", policy: rotationNever, bytes: 1 << 30, keep: "7d", age: 7 * 24 * time.Hour},
	}
	for _, test := range tests {
		policy, size, err := parseRotation(test.rotate)
		if err != nil || policy != test.policy || size != test.bytes {
			t.Errorf("parseRotation(%q) = (%v, %d, %v)", test.rotate, policy, size, err)
		}
		keep, err := parseRetention(test.keep)
		if err != nil || keep.count != test.count || keep.age != test.age || keep.forever != test.forever {
			t.Errorf("parseRetention(%q) = (%+v, %v)", test.keep, keep, err)
		}
	}
	for _, invalid := range []string{"hourly", "weekly,0MB", "weekly,1GB,2MB"} {
		if _, _, err := parseRotation(invalid); err == nil {
			t.Errorf("parseRotation(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestRotationWriterUsesUTCCalendarBoundaries(t *testing.T) {
	opened := time.Date(2026, time.March, 31, 23, 30, 0, 0, time.UTC)
	tests := []struct {
		name   string
		policy rotationPolicy
		now    time.Time
		want   bool
	}{
		{name: "daily boundary", policy: rotationDaily, now: opened.Add(time.Hour), want: true},
		{name: "same day", policy: rotationDaily, now: opened.Add(10 * time.Minute)},
		{name: "weekly monday", policy: rotationWeekly, now: opened.Add(6 * 24 * time.Hour), want: true},
		{name: "same week", policy: rotationWeekly, now: opened.Add(24 * time.Hour)},
		{name: "monthly boundary", policy: rotationMonthly, now: opened.Add(time.Hour), want: true},
		{name: "same month", policy: rotationMonthly, now: opened.Add(-time.Hour)},
		{name: "yearly boundary", policy: rotationYearly, now: time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC), want: true},
		{name: "never", policy: rotationNever, now: opened.Add(365 * 24 * time.Hour)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			writer := rotationWriter{policy: test.policy, openedAt: opened}
			if got := writer.timeBoundaryPassed(test.now); got != test.want {
				t.Fatalf("timeBoundaryPassed() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestRotationRetentionPrunesDeterministically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.log")
	writer, err := NewRotationWriter(path, RotationOptions{Rotate: "never", Keep: "2"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.file.Close() }()
	for _, name := range []string{
		"server.log.2026-01-01", "server.log.2026-01-02", "server.log.2026-01-02.1",
		"server.log.2026-01-03", "other.log.2026-01-04", "server.log.2026-01-01.tmp",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.pruneArchives(time.Date(2026, time.January, 4, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"server.log.2026-01-03", "server.log.2026-01-02.1"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("expected retained archive %s: %v", name, err)
		}
	}
	for _, name := range []string{"server.log.2026-01-01", "server.log.2026-01-02"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("old archive %s remains: %v", name, err)
		}
	}
	for _, name := range []string{"other.log.2026-01-04", "server.log.2026-01-01.tmp"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("unrelated file %s was touched: %v", name, err)
		}
	}
}

func TestRotationWriterDoesNotOverwriteCompressedArchive(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "audit.log")
	writer, err := NewRotationWriter(path, RotationOptions{Rotate: "daily", Keep: "forever"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.file.Close() }()
	date := writer.openedAt.Add(24 * time.Hour).UTC().Format("2006-01-02")
	archive := filepath.Join(directory, "audit.log."+date+".gz")
	if err := os.WriteFile(archive, []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := writer.nextArchivePath(writer.openedAt.Add(24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(directory, "audit.log."+date+".1")
	if got != want {
		t.Fatalf("next archive = %q, want %q", got, want)
	}
	contents, err := os.ReadFile(archive)
	if err != nil || string(contents) != "preserve" {
		t.Fatalf("existing compressed archive changed: %q, %v", contents, err)
	}
}

func TestRotationWriterDoesNotFollowSymlinkAsActiveLog(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	path := filepath.Join(dir, "server.log")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := NewRotationWriter(path, RotationOptions{Rotate: "daily", Keep: "none"}); err == nil {
		t.Fatal("expected symlink active log to be rejected")
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "keep" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

func TestLoggerRotateLogsUsesScheduledTime(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	writer, err := newRotationWriter(path, rotationDaily, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.file.Close() }()
	if _, err := writer.Write([]byte("audit entry\n")); err != nil {
		t.Fatal(err)
	}
	opened := writer.openedAt
	logger := &Logger{rotators: []*rotationWriter{writer}}
	if err := logger.RotateLogs(opened.Add(24 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 {
		t.Fatalf("active log after daily rotation = %q", data)
	}
	archives, err := filepath.Glob(path + ".????-??-??*")
	if err != nil || len(archives) != 1 {
		t.Fatalf("archive files = %v, error = %v", archives, err)
	}
	data, err = os.ReadFile(archives[0])
	if err != nil || string(data) != "audit entry\n" {
		t.Fatalf("archived log = %q, error = %v", data, err)
	}
}
