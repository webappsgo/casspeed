package main

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestHostMetricHelpersAndVolumeRoot(t *testing.T) {
	if got := floatPointer(12.5); got == nil || *got != 12.5 {
		t.Fatalf("floatPointer() = %v", got)
	}
	if got := intPointer(42); got == nil || *got != 42 {
		t.Fatalf("intPointer() = %v", got)
	}
	root := systemVolumeRoot()
	if !filepath.IsAbs(root) || root != filepath.Clean(root) {
		t.Fatalf("systemVolumeRoot() = %q, want a clean absolute path", root)
	}
}

func TestCollectHostMetricsReturnsValidAvailableMeasurements(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	metrics := collectHostMetrics(ctx)
	if metrics.CPUPercent != nil && (*metrics.CPUPercent < 0 || *metrics.CPUPercent > 100) {
		t.Errorf("CPU percentage = %v, want 0 through 100", *metrics.CPUPercent)
	}
	if metrics.MemoryPercent != nil && (*metrics.MemoryPercent < 0 || *metrics.MemoryPercent > 100) {
		t.Errorf("memory percentage = %v, want 0 through 100", *metrics.MemoryPercent)
	}
	if metrics.DiskPercent != nil && (*metrics.DiskPercent < 0 || *metrics.DiskPercent > 100) {
		t.Errorf("disk percentage = %v, want 0 through 100", *metrics.DiskPercent)
	}
	for name, value := range map[string]*int64{
		"memory used":      metrics.MemoryUsedBytes,
		"memory total":     metrics.MemoryTotalBytes,
		"disk used":        metrics.DiskUsedBytes,
		"disk total":       metrics.DiskTotalBytes,
		"network received": metrics.NetworkRXBytes,
		"network sent":     metrics.NetworkTXBytes,
	} {
		if value != nil && *value < 0 {
			t.Errorf("%s = %d, want nonnegative bytes", name, *value)
		}
	}
	for name, value := range map[string]*float64{"load1": metrics.Load1, "load5": metrics.Load5, "load15": metrics.Load15} {
		if value != nil && *value < 0 {
			t.Errorf("%s = %f, want nonnegative load", name, *value)
		}
	}
}
