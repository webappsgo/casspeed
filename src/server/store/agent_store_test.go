package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func TestManagedAgentRegistrationLifecycleAndMetricHistory(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	newAgent := func(id, name string) ManagedAgent {
		t.Helper()
		hash := sha256.Sum256([]byte("token-" + id))
		token := &model.APIToken{
			ID: "pending", OwnerType: "user", OwnerID: "42", Name: "agent-" + id,
			Token: hex.EncodeToString(hash[:]), TokenPrefix: "usr_agent", TokenLast4: id,
			Scope: "agent", AgentID: id, CreatedAt: now,
		}
		if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
			t.Fatalf("create agent token %s: %v", id, err)
		}
		agent := ManagedAgent{ID: id, Name: name, Scope: "user", OwnerID: "42", TokenID: token.ID, Tags: "[]", IntervalSeconds: 30, CreatedAt: now, UpdatedAt: now}
		if err := st.CreateManagedAgent(ctx, agent); err != nil {
			t.Fatalf("create managed agent %s: %v", id, err)
		}
		return agent
	}

	first := newAgent("agent-one", "workstation")
	second := newAgent("agent-two", "spare")
	if err := st.ActivateAgentCredential(ctx, first.TokenID, first.ID); err != nil {
		t.Fatalf("activate agent credential: %v", err)
	}
	claimed, err := st.RegisterManagedAgent(ctx, ManagedAgent{
		ID: first.ID, Name: first.Name, Scope: first.Scope, OwnerID: first.OwnerID,
		Hostname: "host-one", OS: "linux", Arch: "amd64", Version: "1.2.3", Tags: `["lab"]`,
		UptimeSeconds: 10, IntervalSeconds: 30, IPAddress: "192.0.2.10",
	}, first.TokenID, now)
	if err != nil || !claimed {
		t.Fatalf("register first agent = %t, %v", claimed, err)
	}
	claimed, err = st.RegisterManagedAgent(ctx, ManagedAgent{
		ID: second.ID, Name: first.Name, Scope: second.Scope, OwnerID: second.OwnerID,
		Hostname: "host-two", OS: "linux", Arch: "arm64", Version: "1.2.3", Tags: "[]",
		IntervalSeconds: 60,
	}, second.TokenID, now)
	if err != nil || !claimed {
		t.Fatalf("register second agent = %t, %v", claimed, err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, first, first.TokenID, now); err != nil || claimed {
		t.Fatalf("repeat registration = %t, %v; want unclaimed", claimed, err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, ManagedAgent{ID: second.ID, Name: "expired", Scope: second.Scope, OwnerID: second.OwnerID}, second.TokenID, now.Add(time.Hour)); err != nil || claimed {
		t.Fatalf("expired registration = %t, %v; want unclaimed", claimed, err)
	}

	agents, err := st.ListManagedAgents(ctx, "user", "42", now.Add(time.Second))
	if err != nil || len(agents) != 2 || agents[0].Name != "workstation" || agents[0].Status != "online" || agents[1].Name != "workstation-2" {
		t.Fatalf("listed managed agents = %#v, %v", agents, err)
	}
	first.Name = "renamed"
	first.Tags = `["lab","portable"]`
	if err := st.UpdateManagedAgent(ctx, first); err != nil {
		t.Fatalf("update managed agent: %v", err)
	}
	if changed, err := st.HeartbeatManagedAgent(ctx, "user", first.ID, now.Add(time.Second), "192.0.2.11", 20, 45, "1.2.4"); err != nil || !changed {
		t.Fatalf("heartbeat = %t, %v", changed, err)
	}
	updated, err := st.GetManagedAgent(ctx, "user", "42", "renamed", now.Add(2*time.Second))
	if err != nil || updated == nil || updated.Tags != first.Tags || updated.Version != "1.2.4" || updated.Status != "online" || updated.IPAddress != "192.0.2.11" {
		t.Fatalf("updated managed agent = %#v, %v", updated, err)
	}
	if changed, err := st.HeartbeatManagedAgent(ctx, "user", "missing", now, "", 0, 0, ""); err != nil || changed {
		t.Fatalf("missing agent heartbeat = %t, %v", changed, err)
	}

	cpu, memory := 23.5, 51.0
	used, total := int64(1024), int64(4096)
	sampleTime := now.Add(2 * time.Second)
	samples := []AgentMetricSample{{
		RecordedAt: sampleTime, CPUPercent: &cpu, MemoryPercent: &memory,
		MemoryUsedBytes: &used, MemoryTotalBytes: &total,
		CustomMetrics: json.RawMessage(`{"download_mbps":123.4}`),
	}}
	if err := st.InsertAgentMetrics(ctx, "user", first.ID, samples); err != nil {
		t.Fatalf("insert agent metrics: %v", err)
	}
	if err := st.InsertAgentMetrics(ctx, "user", "missing", samples); err != sql.ErrNoRows {
		t.Fatalf("insert metrics for missing agent = %v; want sql.ErrNoRows", err)
	}
	listed, count, err := st.ListAgentMetrics(ctx, "user", "42", first.ID, now, sampleTime, 10, 0)
	if err != nil || count != 1 || len(listed) != 1 || listed[0].CPUPercent == nil || *listed[0].CPUPercent != cpu || string(listed[0].CustomMetrics) != string(samples[0].CustomMetrics) {
		t.Fatalf("listed metrics = %#v, count=%d, err=%v", listed, count, err)
	}

	if removed, err := st.DeleteManagedAgent(ctx, "user", "42", "renamed"); err != nil || !removed {
		t.Fatalf("delete managed agent = %t, %v", removed, err)
	}
	if deleted, err := st.GetManagedAgent(ctx, "user", "42", first.ID, now); err != nil || deleted != nil {
		t.Fatalf("deleted managed agent = %#v, %v", deleted, err)
	}
	if removed, err := st.DeleteManagedAgent(ctx, "user", "42", "absent"); err != nil || removed {
		t.Fatalf("delete absent managed agent = %t, %v", removed, err)
	}
	if removed, err := st.DeleteManagedAgent(ctx, "user", "42", second.ID); err != nil || !removed {
		t.Fatalf("delete second managed agent = %t, %v", removed, err)
	}
}

func TestAdminManagedAgentsUseNullOwnerAcrossLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	hash := sha256.Sum256([]byte("admin-agent-token"))
	token := &model.APIToken{
		ID: "pending", OwnerType: "admin", OwnerID: "7", Name: "agent-admin-test",
		Token: hex.EncodeToString(hash[:]), TokenPrefix: "adm_agent", TokenLast4: "test",
		Scope: "agent", AgentID: "admin-agent", CreatedAt: now,
	}
	if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	agent := ManagedAgent{ID: "admin-agent", Name: "admin-workstation", Scope: "admin", OwnerID: "7", TokenID: token.ID, Tags: "[]", IntervalSeconds: 30, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateManagedAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if listed, err := st.ListManagedAgents(ctx, "admin", "7", now); err != nil || len(listed) != 1 || listed[0].ID != agent.ID {
		t.Fatalf("admin agent list = %#v, %v", listed, err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, agent, token.ID, now); err != nil || !claimed {
		t.Fatalf("admin agent registration = %t, %v", claimed, err)
	}
	if loaded, err := st.GetManagedAgent(ctx, "admin", "7", agent.ID, now); err != nil || loaded == nil || loaded.OwnerID != "" {
		t.Fatalf("admin agent lookup = %#v, %v", loaded, err)
	}
	if deleted, err := st.DeleteManagedAgent(ctx, "admin", "7", agent.ID); err != nil || !deleted {
		t.Fatalf("admin agent delete = %t, %v", deleted, err)
	}
}

func TestManagedAgentDeletionAcrossSeparateUserAndServerDatabases(t *testing.T) {
	ctx := context.Background()
	st, err := NewSQLiteStore(filepath.Join(t.TempDir(), "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UTC()
	tokenHash := sha256.Sum256([]byte("separate-database-agent-token"))
	token := &model.APIToken{
		ID: "pending", OwnerType: "user", OwnerID: "99", Name: "agent-separate",
		Token: hex.EncodeToString(tokenHash[:]), TokenPrefix: "usr_agent", TokenLast4: "sepa",
		Scope: "agent", AgentID: "separate-agent", CreatedAt: now,
	}
	if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	agent := ManagedAgent{ID: "separate-agent", Name: "separate", Scope: "user", OwnerID: "99", TokenID: token.ID, Tags: "[]", IntervalSeconds: 30, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateManagedAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, agent, token.ID, now); err != nil || !claimed {
		t.Fatalf("register managed agent = %t, %v", claimed, err)
	}
	if err := st.RollbackManagedAgentRegistration(ctx, agent.ID); err != nil {
		t.Fatalf("rollback registration: %v", err)
	}
	rolledBack, err := st.GetManagedAgent(ctx, "user", "99", agent.ID, now)
	if err != nil || rolledBack == nil || rolledBack.Status != "pending" || rolledBack.Hostname != "" {
		t.Fatalf("agent after rollback = %#v, %v", rolledBack, err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, agent, token.ID, now.Add(time.Second)); err != nil || !claimed {
		t.Fatalf("re-register managed agent = %t, %v", claimed, err)
	}
	if err := st.InsertAgentMetrics(ctx, "user", agent.ID, []AgentMetricSample{{RecordedAt: now}}); err != nil {
		t.Fatalf("insert agent metrics: %v", err)
	}
	if _, err := st.server().ExecContext(ctx, `CREATE TRIGGER reject_agent_delete BEFORE DELETE ON agents BEGIN SELECT RAISE(ABORT, 'test rollback'); END`); err != nil {
		t.Fatal(err)
	}
	if deleted, err := st.DeleteManagedAgent(ctx, "user", "99", agent.ID); err == nil || deleted {
		t.Fatalf("delete with server transaction failure = %t, %v; want rollback error", deleted, err)
	}
	var restoredTokenCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE id=?`, token.ID).Scan(&restoredTokenCount); err != nil || restoredTokenCount != 1 {
		t.Fatalf("agent credential count after rollback = %d, %v; want restored credential", restoredTokenCount, err)
	}
	if _, err := st.server().ExecContext(ctx, `DROP TRIGGER reject_agent_delete`); err != nil {
		t.Fatal(err)
	}
	if deleted, err := st.DeleteManagedAgent(ctx, "user", "99", agent.ID); err != nil || !deleted {
		t.Fatalf("delete managed agent = %t, %v", deleted, err)
	}
	var tokenCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE id=?`, token.ID).Scan(&tokenCount); err != nil || tokenCount != 0 {
		t.Fatalf("agent credential count after deletion = %d, %v", tokenCount, err)
	}
	var metricCount int
	if err := st.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_metrics WHERE agent_id=?`, agent.ID).Scan(&metricCount); err != nil || metricCount != 0 {
		t.Fatalf("agent metrics count after deletion = %d, %v", metricCount, err)
	}
}

func TestRevokingAgentTokenMarksMachineOfflineAndCleanupRemovesIt(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	created := time.Now().UTC()
	token := &model.APIToken{ID: "pending", OwnerType: "user", OwnerID: "17", Name: "agent-test", Token: hex.EncodeToString(sha256.New().Sum(nil)), TokenPrefix: "usr_abcd", TokenLast4: "wxyz", Scope: "agent", AgentID: "agent-test-id", CreatedAt: created}
	if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	agent := ManagedAgent{ID: "agent-test-id", Name: "machine", Scope: "user", OwnerID: "17", TokenID: token.ID, Tags: "[]", Status: "pending", IntervalSeconds: 60, CreatedAt: created, UpdatedAt: created}
	if err := st.CreateManagedAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if deleted, err := st.DeleteOwnedAPIToken(ctx, "user", "17", token.ID); err != nil || !deleted {
		t.Fatalf("DeleteOwnedAPIToken() = %t, %v", deleted, err)
	}
	afterRevoke, err := st.GetManagedAgent(ctx, "user", "17", agent.ID, time.Now().UTC())
	if err != nil || afterRevoke == nil || afterRevoke.Status != "offline" {
		t.Fatalf("agent after token revoke = %#v, %v; want offline", afterRevoke, err)
	}
	removed, err := st.CleanupOrphanedManagedAgents(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("CleanupOrphanedManagedAgents() = %d, %v; want 1", removed, err)
	}
	afterCleanup, err := st.GetManagedAgent(ctx, "user", "17", agent.ID, time.Now().UTC())
	if err != nil || afterCleanup != nil {
		t.Fatalf("agent after cleanup = %#v, %v; want absent", afterCleanup, err)
	}
}

func TestStaleAgentTransitionIsReportedOnlyOnce(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)
	created := time.Now().UTC().Add(-2 * time.Minute)
	tokenHash := sha256.Sum256([]byte("stale-fixture"))
	token := &model.APIToken{ID: "pending", OwnerType: "user", OwnerID: "18", Name: "agent-stale", Token: hex.EncodeToString(tokenHash[:]), TokenPrefix: "usr_stale", TokenLast4: "stale", Scope: "agent", AgentID: "stale-agent", CreatedAt: created}
	if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}
	agent := ManagedAgent{ID: "stale-agent", Name: "remote-machine", Scope: "user", OwnerID: "18", TokenID: token.ID, Tags: "[]", Status: "pending", IntervalSeconds: 30, CreatedAt: created, UpdatedAt: created}
	if err := st.CreateManagedAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if claimed, err := st.RegisterManagedAgent(ctx, agent, token.ID, created); err != nil || !claimed {
		t.Fatalf("RegisterManagedAgent() = %t, %v", claimed, err)
	}
	transitionAt := created.Add(2 * time.Minute)
	changed, err := st.MarkStaleManagedAgentsOffline(ctx, transitionAt)
	if err != nil || len(changed) != 1 || changed[0].ID != agent.ID || changed[0].Status != "offline" {
		t.Fatalf("stale transition = %#v, %v", changed, err)
	}
	changed, err = st.MarkStaleManagedAgentsOffline(ctx, transitionAt.Add(time.Minute))
	if err != nil || len(changed) != 0 {
		t.Fatalf("repeated stale transition = %#v, %v; want no duplicate event", changed, err)
	}
}
