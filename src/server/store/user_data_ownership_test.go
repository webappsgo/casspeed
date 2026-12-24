package store

import (
	"context"
	"fmt"
	"testing"

	"github.com/casapps/casspeed/src/server/model"
)

var userDataOwnershipExemptions = map[string]string{
	"privacy_requests": "request metadata keeps its opaque subject reference and is retained for 30 days after terminal state; deletion clears user_id",
}

func TestUserDataOwnershipRegistryCoversOwnedTables(t *testing.T) {
	st := newBareTestStore(t)
	ctx := context.Background()
	registered := make(map[string]bool, len(userDataOwnershipRegistry))
	for _, entry := range userDataOwnershipRegistry {
		validCleanup := entry.Database == userDataDatabaseUsers && entry.deleteSQL != "" || entry.Database == userDataDatabaseServer && entry.cleanupAction == "server_db_delete"
		if entry.Table == "" || entry.Action == "" || !validCleanup {
			t.Errorf("incomplete ownership registry entry: %#v", entry)
			continue
		}
		key := string(entry.Database) + ":" + entry.Table
		if registered[key] {
			t.Errorf("duplicate ownership registry entry for %s", key)
		}
		registered[key] = true
		if st.serverDB == nil || st.serverDB == st.db {
			registered["users.db:"+entry.Table] = true
		}
	}
	databases := []struct {
		name string
		db   *instrumentedDB
	}{{name: "users.db", db: st.db}}
	if st.serverDB != nil && st.serverDB != st.db {
		databases = append(databases, struct {
			name string
			db   *instrumentedDB
		}{name: "server.db", db: st.serverDB})
	}
	for _, database := range databases {
		rows, err := database.db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
		if err != nil {
			t.Fatal(err)
		}
		var tables []string
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				t.Fatal(err)
			}
			tables = append(tables, table)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			key := database.name + ":" + table
			columns, err := database.db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info('%s')", table))
			if err != nil {
				t.Fatalf("inspect %s columns: %v", key, err)
			}
			owned := false
			for columns.Next() {
				var index, notNull, primaryKey int
				var name, dataType string
				var defaultValue any
				if err := columns.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
					_ = columns.Close()
					t.Fatal(err)
				}
				owned = owned || name == "user_id"
			}
			if err := columns.Err(); err != nil {
				_ = columns.Close()
				t.Fatal(err)
			}
			_ = columns.Close()
			foreignKeys, err := database.db.QueryContext(ctx, fmt.Sprintf("PRAGMA foreign_key_list('%s')", table))
			if err != nil {
				t.Fatalf("inspect %s foreign keys: %v", key, err)
			}
			for foreignKeys.Next() {
				var id, sequence int
				var referencedTable, from, to, onUpdate, onDelete, match string
				if err := foreignKeys.Scan(&id, &sequence, &referencedTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
					_ = foreignKeys.Close()
					t.Fatal(err)
				}
				owned = owned || referencedTable == "users"
			}
			if err := foreignKeys.Err(); err != nil {
				_ = foreignKeys.Close()
				t.Fatal(err)
			}
			_ = foreignKeys.Close()
			reason := userDataOwnershipExemptions[table]
			if owned && !registered[key] && reason == "" {
				t.Errorf("user-owned table %s is neither registered nor exempted with a written reason", key)
			}
			if reason != "" && registered[key] {
				t.Errorf("table %s is both registered and exempted: %s", key, reason)
			}
		}
	}
	user := &model.User{Username: "ownership-registry", Email: "ownership@example.test"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("create export registry fixture user: %v", err)
	}
	resources, err := st.ListUserDataExportResources(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatalf("read registry-driven export resources: %v", err)
	}
	for _, records := range resources {
		for _, record := range records {
			for _, forbidden := range []string{"user_id", "owner_id", "token_hash", "owner_token_hash", "password_hash"} {
				if _, exists := record[forbidden]; exists {
					t.Errorf("registered export resource includes forbidden column %s", forbidden)
				}
			}
		}
	}
}
