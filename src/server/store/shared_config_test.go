package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func newAtomicClusterInitializerTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	st := newTestStore(t)
	if _, err := st.server().DB.Exec(`CREATE TABLE srv_config_meta (id INTEGER PRIMARY KEY, version INTEGER NOT NULL DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.server().DB.Exec(`INSERT INTO srv_config_meta(id,version) VALUES(1,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.server().DB.Exec(`CREATE TABLE srv_cluster_state ("key" TEXT NOT NULL, value TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY ("key",node_id))`); err != nil {
		t.Fatal(err)
	}
	st.dialect = postgresQueryDialect{}
	st.server().dialect = postgresQueryDialect{}
	return st
}

func TestInitializeClusterWritesAllGlobalStateAtomicallyAndStaysStable(t *testing.T) {
	st := newAtomicClusterInitializerTestStore(t)
	ctx := context.Background()
	hash := strings.Repeat("a", 64)
	clusterID, initialized, err := st.InitializeCluster(ctx, "node-primary", hash)
	if err != nil || !initialized || !strings.HasPrefix(clusterID, "cluster_") {
		t.Fatalf("InitializeCluster() = %q, %t, %v", clusterID, initialized, err)
	}
	var storedID, primary, storedHash, marker string
	for key, destination := range map[string]*string{
		"cluster.id": &storedID, "cluster.primary": &primary,
		"cluster.api_key_hash": &storedHash, "cluster.api_key_initialized": &marker,
	} {
		if err := st.server().DB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE "key"=? AND node_id=''`, key).Scan(destination); err != nil {
			t.Fatalf("read initialized key %s: %v", key, err)
		}
	}
	var decodedID string
	if err := json.Unmarshal([]byte(storedID), &decodedID); err != nil || decodedID != clusterID {
		t.Fatalf("stored cluster ID = %q (%v), want %q", storedID, err, clusterID)
	}
	var record struct {
		NodeID string `json:"node_id"`
		Epoch  int64  `json:"epoch"`
	}
	if err := json.Unmarshal([]byte(primary), &record); err != nil || record.NodeID != "node-primary" || record.Epoch != 1 {
		t.Fatalf("stored primary = %q, decoded %#v, %v", primary, record, err)
	}
	if storedHash != hash || marker != "1" {
		t.Fatalf("stored API-key state = (%q, %q), want (%q, 1)", storedHash, marker, hash)
	}
	secondID, secondInitialized, err := st.InitializeCluster(ctx, "node-secondary", strings.Repeat("b", 64))
	if err != nil || secondInitialized || secondID != clusterID {
		t.Fatalf("repeated InitializeCluster() = %q, %t, %v", secondID, secondInitialized, err)
	}
	var unchangedPrimary, unchangedHash string
	if err := st.server().DB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE "key"='cluster.primary' AND node_id=''`).Scan(&unchangedPrimary); err != nil {
		t.Fatal(err)
	}
	if err := st.server().DB.QueryRowContext(ctx, `SELECT value FROM srv_cluster_state WHERE "key"='cluster.api_key_hash' AND node_id=''`).Scan(&unchangedHash); err != nil {
		t.Fatal(err)
	}
	if unchangedPrimary != primary || unchangedHash != hash {
		t.Fatalf("repeated initialization replaced state: primary=%q hash=%q", unchangedPrimary, unchangedHash)
	}
}

func TestInitializeClusterRejectsPartialGlobalState(t *testing.T) {
	st := newAtomicClusterInitializerTestStore(t)
	if _, err := st.server().DB.Exec(`INSERT INTO srv_cluster_state("key",value,node_id) VALUES('cluster.primary','{}','')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.InitializeCluster(context.Background(), "node-primary", strings.Repeat("a", 64)); err == nil {
		t.Fatal("InitializeCluster accepted partial global cluster state")
	}
	var count int
	if err := st.server().DB.QueryRow(`SELECT COUNT(*) FROM srv_cluster_state`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("partial initialization rows = %d; want original row only", count)
	}
}
