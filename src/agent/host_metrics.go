package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

func collectHostMetrics(ctx context.Context) metricSample {
	var out metricSample
	if values, err := cpu.PercentWithContext(ctx, 300*time.Millisecond, false); err == nil && len(values) > 0 {
		out.CPUPercent = floatPointer(values[0])
	}
	if value, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		out.MemoryPercent = floatPointer(value.UsedPercent)
		out.MemoryUsedBytes = intPointer(value.Used)
		out.MemoryTotalBytes = intPointer(value.Total)
	}
	root := systemVolumeRoot()
	if value, err := disk.UsageWithContext(ctx, root); err == nil {
		out.DiskPercent = floatPointer(value.UsedPercent)
		out.DiskUsedBytes = intPointer(value.Used)
		out.DiskTotalBytes = intPointer(value.Total)
	}
	if counters, err := net.IOCountersWithContext(ctx, false); err == nil && len(counters) > 0 {
		var rx, tx uint64
		for _, counter := range counters {
			rx += counter.BytesRecv
			tx += counter.BytesSent
		}
		out.NetworkRXBytes = intPointer(rx)
		out.NetworkTXBytes = intPointer(tx)
	}
	if value, err := load.AvgWithContext(ctx); err == nil && value != nil {
		out.Load1 = floatPointer(value.Load1)
		out.Load5 = floatPointer(value.Load5)
		out.Load15 = floatPointer(value.Load15)
	}
	return out
}

func systemVolumeRoot() string {
	workingDirectory, err := os.Getwd()
	if err != nil {
		return string(filepath.Separator)
	}
	if volume := filepath.VolumeName(workingDirectory); volume != "" {
		return volume + string(filepath.Separator)
	}
	return string(filepath.Separator)
}

func floatPointer(value float64) *float64 { return &value }
func intPointer(value uint64) *int64      { converted := int64(value); return &converted }
