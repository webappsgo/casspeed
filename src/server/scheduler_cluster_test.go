package server

import (
	"context"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/tor"
)

func TestSchedulerBuiltinTaskTypesMatchClusterScope(t *testing.T) {
	for taskID, want := range map[string]string{
		"ssl_renewal":                "global",
		"cookie_key_rotation":        "global",
		"geoip_update":               "local",
		"blocklist_update":           "local",
		"ip_block_cleanup":           "global",
		"privacy_request_worker":     "global",
		"privacy_request_cleanup":    "global",
		"cve_update":                 "local",
		"update_check":               "global",
		"security_cleanup":           "global",
		"keyserver_retry":            "global",
		"breach_notification_worker": "global",
		"webhook_delivery_worker":    "global",
		"learned_origins_cleanup":    "global",
		"saml_cert_rotation":         "global",
		"backup_daily":               "local",
		"backup_hourly":              "local",
		"session_cleanup":            "local",
		"public_ip_refresh":          "local",
		"token_cleanup":              "local",
		"log_rotation":               "local",
		"healthcheck_self":           "local",
		"health_probe":               "local",
		"cluster_heartbeat":          "local",
		"cluster_prune":              "global",
		"cluster_update_rollout":     "local",
		"database_check":             "local",
		"disk_check":                 "local",
		"tor_health":                 "local",
		"i2p_health":                 "local",
	} {
		if got := schedulerTaskType(taskID); got != want {
			t.Errorf("schedulerTaskType(%q) = %q, want %q", taskID, got, want)
		}
	}
}

func TestSchedulerRegistersEveryAlwaysOnBuiltinTaskWithHandler(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Config.Server.Auth.SAML.Enabled = true
	server.Config.Server.Auth.SAML.Providers = []config.SAMLProviderConfig{{Name: "test-saml", Enabled: true}}
	if err := server.initializeScheduler("UTC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Scheduler.Stop)
	want := strings.Fields(`ssl_renewal cookie_key_rotation geoip_update blocklist_update security_cleanup keyserver_retry cve_update update_check session_cleanup privacy_request_worker privacy_request_cleanup public_ip_refresh database_check disk_check ip_block_cleanup token_cleanup log_rotation backup_daily backup_hourly healthcheck_self health_probe`)
	for _, id := range want {
		task, err := server.Scheduler.GetTask(id)
		if err != nil {
			t.Errorf("required built-in task %q is not registered: %v", id, err)
			continue
		}
		if task.Handler == nil {
			t.Errorf("required built-in task %q has no handler", id)
		}
	}
	wantSchedules := map[string]string{
		"ssl_renewal": "0 3 * * *", "geoip_update": "0 3 * * 0", "blocklist_update": "0 4 * * *",
		"cookie_key_rotation": "20 3 * * *",
		"security_cleanup": "30 3 * * *", "keyserver_retry": "@every 15m", "cve_update": "0 5 * * *",
		"update_check": "0 6 * * *", "session_cleanup": "*/15 * * * *", "privacy_request_worker": "*/1 * * * *",
		"privacy_request_cleanup": "45 3 * * *", "public_ip_refresh": "@every 12h", "database_check": "@every 1m",
		"disk_check": "@every 5m", "ip_block_cleanup": "@every 1m",
		"token_cleanup": "*/15 * * * *", "log_rotation": "0 0 * * *", "backup_daily": "0 2 * * *",
		"backup_hourly": "@hourly", "healthcheck_self": "@every 5m", "health_probe": "@every 30s",
		"breach_notification_worker": "*/1 * * * *", "webhook_delivery_worker": "*/1 * * * *",
		"learned_origins_cleanup": "0 3 * * *", "saml_cert_rotation": "30 3 * * *",
	}
	for id, schedule := range wantSchedules {
		task, err := server.Scheduler.GetTask(id)
		if err != nil {
			t.Errorf("built-in task %q is not registered: %v", id, err)
			continue
		}
		if task.Schedule != schedule {
			t.Errorf("built-in task %q schedule=%q, want %q", id, task.Schedule, schedule)
		}
		if id == "backup_hourly" && task.Enabled {
			t.Error("hourly backup must be disabled by default")
		} else if id != "backup_hourly" && !task.Enabled {
			t.Errorf("built-in task %q must be enabled by default", id)
		}
	}
	probe, err := server.Scheduler.GetTask("health_probe")
	if err != nil {
		t.Fatal(err)
	}
	if err := probe.Handler(context.Background()); err != nil {
		t.Fatalf("registered health_probe handler did not execute: %v", err)
	}
	if _, err := server.Scheduler.GetTask("cluster_heartbeat"); err == nil {
		t.Fatal("cluster heartbeat was registered without shared cluster storage")
	}
	if _, err := server.Scheduler.GetTask("cluster_prune"); err == nil {
		t.Fatal("cluster pruning was registered without shared cluster storage")
	}
	if _, err := server.Scheduler.GetTask("cluster_update_rollout"); err == nil {
		t.Fatal("cluster update rollout was registered without shared cluster storage")
	}
	if tor.CheckTorAvailable() {
		if task, err := server.Scheduler.GetTask("tor_health"); err != nil || task.Handler == nil {
			t.Errorf("installed Tor health task missing handler: task=%#v err=%v", task, err)
		} else if task.Schedule != "@every 10m" {
			t.Errorf("Tor health schedule=%q, want @every 10m", task.Schedule)
		}
	} else if _, err := server.Scheduler.GetTask("tor_health"); err == nil {
		t.Error("Tor health task registered while Tor is unavailable")
	}
	if server.Config.Server.I2P.Enabled {
		if task, err := server.Scheduler.GetTask("i2p_health"); err != nil || task.Handler == nil {
			t.Errorf("enabled I2P health task missing handler: task=%#v err=%v", task, err)
		} else if task.Schedule != "@every 10m" {
			t.Errorf("I2P health schedule=%q, want @every 10m", task.Schedule)
		}
	} else if _, err := server.Scheduler.GetTask("i2p_health"); err == nil {
		t.Error("I2P health task registered while I2P is disabled")
	}
}

func TestClusterUpdateRolloutTaskRegistersAndRunsOnlyInSharedMode(t *testing.T) {
	shared := &clusterUpdateTestStore{}
	cfg := config.Default()
	cfg.Server.Cluster.NodeID = "node-a"
	server := &Server{Config: cfg, Store: shared}
	if err := server.initializeScheduler("UTC"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Scheduler.Stop)
	for _, id := range []string{"cluster_heartbeat", "cluster_prune", "cluster_update_rollout"} {
		task, err := server.Scheduler.GetTask(id)
		if err != nil || task.Handler == nil {
			t.Fatalf("shared-cluster task %q is not executable: task=%#v err=%v", id, task, err)
		}
		wantSchedule := "@every 30s"
		wantType := "local"
		if id == "cluster_prune" {
			wantSchedule = "@every 1m"
			wantType = "global"
		}
		if task.Schedule != wantSchedule || task.TaskType != wantType || !task.Enabled {
			t.Errorf("shared-cluster task %q has schedule/type/enabled = %q/%q/%t", id, task.Schedule, task.TaskType, task.Enabled)
		}
	}
	task, err := server.Scheduler.GetTask("cluster_update_rollout")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Handler(context.Background()); err != nil {
		t.Fatalf("empty cluster update poll failed: %v", err)
	}
}

func TestSchedulerSkippableFlagsMatchBuiltInContract(t *testing.T) {
	server := minimalServer()
	server.Config.Server.Scheduler.Tasks = map[string]config.ScheduledTask{
		"session_cleanup": {Enabled: false}, "backup_hourly": {Enabled: false},
		"backup_daily": {Enabled: false}, "public_ip_refresh": {Enabled: false},
		"geoip_update": {Enabled: false}, "blocklist_update": {Enabled: false},
		"cve_update": {Enabled: false}, "update_check": {Enabled: false},
		"ssl_renewal": {Enabled: false}, "security_cleanup": {Enabled: false},
		"keyserver_retry": {Enabled: false}, "ip_block_cleanup": {Enabled: false},
		"privacy_request_cleanup": {Enabled: false},
	}
	for _, taskID := range []string{"ssl_renewal", "cookie_key_rotation", "security_cleanup", "keyserver_retry", "ip_block_cleanup", "privacy_request_cleanup", "session_cleanup", "privacy_request_worker", "token_cleanup", "healthcheck_self"} {
		task := server.configuredSchedulerTask(taskID, taskID, "@hourly", func(context.Context) error { return nil })
		if !task.Enabled {
			t.Errorf("non-skippable task %q was disabled by configuration", taskID)
		}
	}
	for _, taskID := range []string{"backup_daily", "backup_hourly", "public_ip_refresh", "geoip_update", "blocklist_update", "cve_update", "update_check"} {
		task := server.configuredSchedulerTask(taskID, taskID, "@hourly", func(context.Context) error { return nil })
		if task.Enabled {
			t.Errorf("skippable task %q ignored its disabled setting", taskID)
		}
	}
}
