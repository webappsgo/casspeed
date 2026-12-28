package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

func (checks HealthChecks) MarshalJSON() ([]byte, error) {
	fields := []struct{ name, status string }{
		{"database", checks.Database}, {"cache", checks.Cache},
		{"disk", checks.Disk}, {"scheduler", checks.Scheduler},
	}
	if checks.Cluster != "" {
		fields = append(fields, struct{ name, status string }{"cluster", checks.Cluster})
	}
	if checks.Tor != "" {
		fields = append(fields, struct{ name, status string }{"tor", checks.Tor})
	}
	if checks.I2P != "" {
		fields = append(fields, struct{ name, status string }{"i2p", checks.I2P})
	}
	seen := make(map[string]bool, len(checks.Dynamic))
	for _, name := range checks.DynamicOrder {
		if seen[name] {
			continue
		}
		if status, ok := checks.Dynamic[name]; ok {
			fields = append(fields, struct{ name, status string }{name, status})
			seen[name] = true
		}
	}
	remaining := make([]string, 0, len(checks.Dynamic)-len(seen))
	for name := range checks.Dynamic {
		if !seen[name] {
			remaining = append(remaining, name)
		}
	}
	sort.Strings(remaining)
	for _, name := range remaining {
		fields = append(fields, struct{ name, status string }{name, checks.Dynamic[name]})
	}
	var output bytes.Buffer
	output.WriteByte('{')
	for index, field := range fields {
		if index > 0 {
			output.WriteByte(',')
		}
		name, err := json.Marshal(field.name)
		if err != nil {
			return nil, err
		}
		status, err := json.Marshal(field.status)
		if err != nil {
			return nil, err
		}
		output.Write(name)
		output.WriteByte(':')
		output.Write(status)
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

func (checks HealthChecks) TextLines() []string {
	lines := make([]string, 0, len(checks.Dynamic))
	seen := make(map[string]bool, len(checks.Dynamic))
	for _, name := range checks.DynamicOrder {
		if seen[name] {
			continue
		}
		if status, ok := checks.Dynamic[name]; ok {
			lines = append(lines, fmt.Sprintf("checks.%s: %s", name, status))
			seen[name] = true
		}
	}
	remaining := make([]string, 0, len(checks.Dynamic)-len(seen))
	for name := range checks.Dynamic {
		if !seen[name] {
			remaining = append(remaining, name)
		}
	}
	sort.Strings(remaining)
	for _, name := range remaining {
		lines = append(lines, fmt.Sprintf("checks.%s: %s", name, checks.Dynamic[name]))
	}
	return lines
}
