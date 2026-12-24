package server

import (
	"encoding/json"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

func clusterNodeDetailResponse(node store.ClusterNode) map[string]any {
	response := clusterNodeResponse(node)
	var info map[string]any
	if time.Since(node.LastHeartbeat) <= 90*time.Second {
		_ = json.Unmarshal([]byte(node.SystemInfo), &info)
	}
	cpu := mapValue(info, "cpu", nil)
	memory := mapValue(info, "memory", nil)
	disk := mapValue(info, "disk", nil)
	system := map[string]any{
		"cpu_percent":        heartbeatValue(cpu, "usage_percent", info, "cpu_percent"),
		"memory_used_bytes":  heartbeatValue(memory, "used_bytes", info, "memory_used_bytes"),
		"memory_total_bytes": heartbeatValue(memory, "total_bytes", info, "memory_total_bytes"),
		"disk_used_bytes":    heartbeatValue(disk, "used_bytes", info, "disk_used_bytes"),
		"disk_total_bytes":   heartbeatValue(disk, "total_bytes", info, "disk_total_bytes"),
	}
	if system["cpu_percent"] == nil || system["memory_used_bytes"] == nil || system["memory_total_bytes"] == nil || system["disk_used_bytes"] == nil || system["disk_total_bytes"] == nil {
		system["status"] = "degraded"
	} else {
		system["status"] = "healthy"
	}
	database := mapValue(info, "database", map[string]any{"status": "unavailable", "latency_ms": nil})
	tor := mapValue(info, "tor", map[string]any{"status": "unavailable", "onion_address": nil})
	if database["status"] == nil || database["latency_ms"] == nil && database["status"] == "healthy" {
		database = map[string]any{"status": "degraded", "latency_ms": database["latency_ms"]}
	}
	if tor["status"] == nil {
		tor = map[string]any{"status": "unavailable", "onion_address": nil}
	}
	if time.Since(node.LastHeartbeat) > 90*time.Second {
		database = map[string]any{"status": "unavailable", "latency_ms": nil}
		tor = map[string]any{"status": "unavailable", "onion_address": nil}
	}
	response["system"] = system
	response["database"] = database
	response["tor"] = tor
	return response
}

func heartbeatValue(group map[string]any, key string, legacy map[string]any, legacyKey string) any {
	if value := infoValue(group, key); value != nil {
		return value
	}
	return infoValue(legacy, legacyKey)
}

func infoValue(info map[string]any, key string) any {
	if info == nil {
		return nil
	}
	return info[key]
}

func mapValue(info map[string]any, key string, fallback map[string]any) map[string]any {
	if info == nil {
		return fallback
	}
	value, ok := info[key].(map[string]any)
	if !ok {
		return fallback
	}
	return value
}
