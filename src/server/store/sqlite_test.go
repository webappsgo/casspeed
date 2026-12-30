package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

func newBareTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore(:memory:) error: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func newSharedTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	st := newBareTestStore(t)
	statements := []string{
		`CREATE TABLE cluster_nodes (id TEXT PRIMARY KEY, hostname TEXT NOT NULL UNIQUE, ip_address TEXT NOT NULL DEFAULT '', public_url TEXT NOT NULL DEFAULT '', display_name TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', commit_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'healthy', last_heartbeat TIMESTAMP NOT NULL, joined_at TIMESTAMP NOT NULL, system_info TEXT NOT NULL DEFAULT '{}', installation_secret_version INTEGER NOT NULL DEFAULT 0, server_security_encryption_key_version INTEGER NOT NULL DEFAULT 0, cookie_signing_key_version INTEGER NOT NULL DEFAULT 0, csrf_token_secret_version INTEGER NOT NULL DEFAULT 0, learned_origins_version TIMESTAMP)`,
		`CREATE TABLE cluster_join_tokens (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, created_by TEXT NOT NULL, hostname TEXT NOT NULL DEFAULT '', label TEXT NOT NULL DEFAULT '', created_at TIMESTAMP NOT NULL, expires_at TIMESTAMP NOT NULL, used_at TIMESTAMP, used_by TEXT, lockout_until TIMESTAMP)`,
		`CREATE UNIQUE INDEX idx_cluster_join_tokens_hostname_active ON cluster_join_tokens(hostname) WHERE used_at IS NULL`,
		`CREATE TABLE srv_secrets_meta (id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO srv_secrets_meta(id,version) VALUES(1,0)`,
		`CREATE TABLE srv_secrets (key TEXT PRIMARY KEY, value_enc TEXT NOT NULL, version INTEGER NOT NULL, updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_by TEXT NOT NULL)`,
		`CREATE TABLE cluster_state (key TEXT NOT NULL, value TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(key,node_id))`,
	}
	for _, statement := range statements {
		if _, err := st.server().Exec(statement); err != nil {
			t.Fatalf("create shared database test fixture: %v", err)
		}
	}
	return st
}

// newTestStore provides the shared-table test fixture used by the store suite.
func newTestStore(t *testing.T) *SQLiteStore {
	return newSharedTestStore(t)
}

func TestTOTPStorageUsesOneAccountScopedTable(t *testing.T) {
	st := newBareTestStore(t)
	ctx := context.Background()
	for _, table := range []string{"user_totp_secrets", "admin_totp_secrets"} {
		var count int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("legacy table %s still exists", table)
		}
	}
	readColumns := func(table string) ([]string, error) {
		rows, err := st.db.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rows.Close() }()
		var names []string
		for rows.Next() {
			var index, notNull, primaryKey int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				return nil, err
			}
			names = append(names, name)
		}
		return names, rows.Err()
	}
	columns, err := readColumns("totp_secrets")
	if err != nil {
		t.Fatal(err)
	}
	columnSet := make(map[string]bool, len(columns))
	for _, column := range columns {
		columnSet[column] = true
	}
	if !columnSet["user_type"] || !columnSet["user_id"] || !columnSet["secret"] || !columnSet["state"] || !columnSet["pending_expires_at"] || columnSet["backup_codes"] || columnSet["recovery_code_hashes"] || columnSet["acknowledgement_id"] {
		t.Fatalf("unified TOTP columns = %v", columns)
	}
	for _, table := range []string{"recovery_keys", "recovery_acknowledgements"} {
		var count int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil || count != 1 {
			t.Fatalf("shared recovery table %s exists=%t err=%v", table, count == 1, err)
		}
	}
	userColumns, err := readColumns("users")
	if err != nil {
		t.Fatal(err)
	}
	for _, column := range userColumns {
		if column == "totp_secret" || column == "totp_enabled" {
			t.Fatalf("users table retains TOTP columns: %v", userColumns)
		}
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state) VALUES('user',1,'encrypted-user','active'),('admin',1,'encrypted-admin','active')`); err != nil {
		t.Fatalf("unified account key rejected admin/user ID reuse: %v", err)
	}
}

func TestSQLiteSingleInstanceHasNoRemoteClusterTables(t *testing.T) {
	st := newBareTestStore(t)
	for _, table := range []string{"config", "config_meta", "cluster_state", "cluster_nodes", "cluster_join_tokens", "srv_secrets", "srv_secrets_meta"} {
		var count int
		if err := st.server().QueryRowContext(context.Background(), `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Errorf("single-instance SQLite store contains remote-only table %q", table)
		}
	}
}

func TestCleanupExpiredMFARemovesPendingAndExpiredCredentials(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := st.db.ExecContext(ctx, `INSERT INTO totp_secrets(user_type,user_id,secret,state,pending_expires_at) VALUES('user',10,'pending','pending_setup',?),('user',11,'active','active',NULL)`, now.Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO passkeys(id,user_type,user_id,name,public_key,active,state,pending_expires_at) VALUES('expired-key','user',10,'expired','{}',0,'pending_ack',?)`, now.Add(-time.Minute).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO webauthn_challenges(id,user_type,user_id,session_data,expires_at) VALUES('expired-challenge','user',10,'{}',?)`, now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO reauth_proofs(id,user_id,fingerprint,expires_at,used_at) VALUES('expired-proof',10,'fingerprint',?,NULL),('used-proof',10,'fingerprint',?,?)`, now.Add(-time.Minute), now.Add(time.Hour), now.Unix()); err != nil {
		t.Fatal(err)
	}
	if err := st.CleanupExpiredMFA(ctx, now); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct {
		table string
		want  int
	}{{"totp_secrets", 1}, {"passkeys", 0}, {"webauthn_challenges", 0}, {"reauth_proofs", 0}} {
		var count int
		if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+item.table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != item.want {
			t.Errorf("%s rows after MFA cleanup = %d, want %d", item.table, count, item.want)
		}
	}
}

func TestPendingEmailVerificationUpdatesOnlyRequestedAddress(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{ID: 0, Username: "emailuser", Email: "account@example.com", EmailVerified: true, NotificationEmailVerified: true, PasswordHash: "hash", Visibility: "public", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().Add(time.Hour)
	if err := st.CreatePendingEmailVerification(ctx, model.UserIDString(user.ID), "notification-token-hash", "alerts@example.com", "notification_change", expires); err != nil {
		t.Fatal(err)
	}
	verified, err := st.VerifyEmailAddress(ctx, "notification-token-hash", time.Now().UTC())
	if err != nil || !verified {
		t.Fatalf("notification verification = %t, %v", verified, err)
	}
	loaded, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Email != "account@example.com" || !loaded.EmailVerified || loaded.NotificationEmail != "alerts@example.com" || !loaded.NotificationEmailVerified {
		t.Fatalf("email addresses after notification verification = %#v", loaded)
	}
	if consumed, err := st.VerifyEmailAddress(ctx, "notification-token-hash", time.Now().UTC()); err != nil || consumed {
		t.Fatalf("one-time notification token reused = %t, %v", consumed, err)
	}
	if err := st.CreatePendingEmailVerification(ctx, model.UserIDString(user.ID), "account-token-hash", "new-account@example.com", "account_change", expires); err != nil {
		t.Fatal(err)
	}
	verified, err = st.VerifyEmailAddress(ctx, "account-token-hash", time.Now().UTC())
	if err != nil || !verified {
		t.Fatalf("account email verification = %t, %v", verified, err)
	}
	loaded, err = st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Email != "new-account@example.com" || !loaded.EmailVerified || loaded.NotificationEmail != "alerts@example.com" {
		t.Fatalf("account email verification changed unexpected fields: %#v", loaded)
	}
}

func TestAdminEmailVerificationPersistsAndActivatesOnlyAfterTokenUse(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	account := &model.Admin{Username: "email-admin", Email: "old@example.test", EmailVerified: true, Role: "admin", Enabled: true, Password: "hash", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	other := &model.Admin{Username: "other-email-admin", Email: "taken@example.test", EmailVerified: true, Role: "admin", Enabled: true, Password: "hash", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateAdmin(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := st.CreatePendingAdminEmailVerification(ctx, account.ID, "duplicate-token", "taken@example.test", "account", time.Now().UTC().Add(time.Hour)); err == nil {
		t.Fatal("pending duplicate account email was accepted")
	}
	if err := st.CreatePendingAdminEmailVerification(ctx, account.ID, "admin-email-token", "new@example.test", "account", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.GetAdminByUsername(ctx, account.Username)
	if err != nil || loaded == nil || loaded.Email != "old@example.test" {
		t.Fatalf("pending email replaced active address: %#v, %v", loaded, err)
	}
	verified, err := st.VerifyEmailAddress(ctx, "admin-email-token", time.Now().UTC())
	if err != nil || !verified {
		t.Fatalf("admin email verification = %t, %v", verified, err)
	}
	loaded, err = st.GetAdminByUsername(ctx, account.Username)
	if err != nil || loaded == nil || loaded.Email != "new@example.test" || !loaded.EmailVerified {
		t.Fatalf("verified administrator email = %#v, %v", loaded, err)
	}
}

func TestEmailVerificationMigrationPreservesUserTokensAndRemovesUserOnlyForeignKey(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "migration-user", Email: "migration@example.test", PasswordHash: "hash", Visibility: "public", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DROP TABLE email_verifications`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`CREATE TABLE email_verifications(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL,purpose TEXT NOT NULL DEFAULT 'registration',pending_email TEXT,expires_at TIMESTAMP NOT NULL,created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO email_verifications(token_hash,user_id,purpose,pending_email,expires_at) VALUES('legacy-token',?,'registration',NULL,?)`, user.ID, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateEmailVerifications(); err != nil {
		t.Fatal(err)
	}
	var userType, purpose string
	if err := st.db.QueryRow(`SELECT user_type,purpose FROM email_verifications WHERE token_hash='legacy-token'`).Scan(&userType, &purpose); err != nil {
		t.Fatal(err)
	}
	if userType != "user" || purpose != "registration" {
		t.Fatalf("migrated verification identity = %q/%q", userType, purpose)
	}
	rows, err := st.db.Query(`PRAGMA foreign_key_list(email_verifications)`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		t.Fatal("email verification table still has a single-account-type foreign key")
	}
}

func TestRevokeAllUserSessionsCountsActiveSessionsAndDeletesAll(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, session := range []*model.Session{
		{ID: "active-one", UserID: "opaque-user-key", Data: "{}", ExpiresAt: now.Add(time.Hour)},
		{ID: "active-two", UserID: "opaque-user-key", Data: "{}", ExpiresAt: now.Add(time.Hour)},
		{ID: "expired", UserID: "opaque-user-key", Data: "{}", ExpiresAt: now.Add(-time.Hour)},
		{ID: "other-user", UserID: "another-user", Data: "{}", ExpiresAt: now.Add(time.Hour)},
	} {
		if err := st.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	count, err := st.RevokeAllUserSessions(ctx, "opaque-user-key")
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("revoked count = %d, want 2", count)
	}
	var remaining int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE user_id = ?`, "opaque-user-key").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("remaining targeted sessions = %d, want 0", remaining)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions WHERE user_id = ?`, "another-user").Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("other user's sessions = %d, want 1", remaining)
	}
}

func TestUserNotificationPreferencesPersistPerEventAndLockSecurityEvents(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "notification-preferences", Email: "notify@example.test", PasswordHash: "hash", Approved: true}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	settings, err := st.GetOrCreateUserSettings(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if !settings.NotificationWebUI["profile_updated"] || !settings.NotificationEmail["login_alert"] {
		t.Fatalf("missing event defaults: webui=%v email=%v", settings.NotificationWebUI, settings.NotificationEmail)
	}
	settings.NotificationWebUI["profile_updated"] = false
	settings.NotificationWebUI["api_token_created"] = false
	if err := st.UpdateUserSettings(ctx, settings); err != nil {
		t.Fatal(err)
	}
	loaded, err := st.GetOrCreateUserSettings(ctx, model.UserIDString(user.ID))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.NotificationWebUI["profile_updated"] || loaded.NotificationWebUI["api_token_created"] || !loaded.NotificationEmail["login_alert"] {
		t.Fatalf("optional event preferences did not persist: %#v %#v", loaded.NotificationWebUI, loaded.NotificationEmail)
	}
	for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low"} {
		if !loaded.NotificationWebUI[event] {
			t.Errorf("required WebUI security event %q was not locked on", event)
		}
	}
	for _, event := range []string{"password_changed", "two_factor_changed", "login_alert", "recovery_key_used", "recovery_keys_low"} {
		if !loaded.NotificationEmail[event] {
			t.Errorf("required security email event %q was not locked on", event)
		}
	}
	var webuiJSON, emailJSON string
	if err := st.db.QueryRowContext(ctx, `SELECT notification_webui_json, notification_email_json FROM user_preferences WHERE user_id=?`, model.UserIDString(user.ID)).Scan(&webuiJSON, &emailJSON); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(webuiJSON, `"password_changed"`) || strings.Contains(emailJSON, `"login_alert"`) {
		t.Fatalf("required security preferences were persisted instead of synthesized: webui=%s email=%s", webuiJSON, emailJSON)
	}
}

func TestAdminManagementProtectsPrimaryAndRevokesCredentials(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	primary := &model.Admin{Username: "primary-admin", Password: "hash", Role: "primary", Enabled: true}
	secondary := &model.Admin{Username: "secondary-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, primary); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAdmin(ctx, secondary); err != nil {
		t.Fatal(err)
	}
	if changed, err := st.SetAdminEnabled(ctx, primary.Username, false); err != nil || changed {
		t.Fatalf("disable primary admin: changed=%t err=%v", changed, err)
	}
	if deleted, err := st.DeleteAdmin(ctx, primary.Username); err != nil || deleted {
		t.Fatalf("delete primary admin: deleted=%t err=%v", deleted, err)
	}
	if err := st.CreateAdminSession(ctx, &model.AdminSession{ID: "secondary-session", AdminID: secondary.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if changed, err := st.SetAdminEnabled(ctx, secondary.Username, false); err != nil || !changed {
		t.Fatalf("disable secondary admin: changed=%t err=%v", changed, err)
	}
	if session, err := st.GetAdminSession(ctx, "secondary-session"); err != nil || session != nil {
		t.Fatalf("disabled admin retained active session: session=%#v err=%v", session, err)
	}
	if deleted, err := st.DeleteAdmin(ctx, secondary.Username); err != nil || !deleted {
		t.Fatalf("delete secondary admin: deleted=%t err=%v", deleted, err)
	}
	if count, err := st.CountAdmins(ctx); err != nil || count != 1 {
		t.Fatalf("admin count after deletion: count=%d err=%v", count, err)
	}
}

func TestAdminInviteSingleUseAndUnlimitedCompletion(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	createInvite := func(raw string, maxUses int) {
		t.Helper()
		invite := &model.AdminInvite{CodeHash: tokenHash(raw), MaxUses: maxUses, ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: 1}
		if err := st.CreateAdminInvite(ctx, invite); err != nil {
			t.Fatal(err)
		}
	}
	createInvite("single-use-invite", 1)
	if invite, err := st.GetAdminInviteByCode(ctx, "single-use-invite", now); err != nil || invite == nil || invite.MaxUses != 1 {
		t.Fatalf("valid admin invite = %#v, %v", invite, err)
	}
	first := &model.Admin{Username: "admin-one", Password: "hash", APITokenHash: "token-hash"}
	if completed, err := st.CompleteAdminInvite(ctx, "single-use-invite", now, first); err != nil || !completed {
		t.Fatalf("complete first admin invite: completed=%t err=%v", completed, err)
	}
	if invite, err := st.GetAdminInviteByCode(ctx, "single-use-invite", now); err != nil || invite != nil {
		t.Fatalf("used admin invite remains valid: %#v, %v", invite, err)
	}
	var inviteStatus string
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE kind='server_admin' AND code_hash=?`, tokenHash("single-use-invite")).Scan(&inviteStatus); err != nil || inviteStatus != "used" {
		t.Fatalf("admin invite history status = %q, %v", inviteStatus, err)
	}
	if completed, err := st.CompleteAdminInvite(ctx, "single-use-invite", now, &model.Admin{Username: "admin-two", Password: "hash", APITokenHash: "token-hash-two"}); err != nil || completed {
		t.Fatalf("single-use admin invite reused: completed=%t err=%v", completed, err)
	}
	createInvite("unlimited-invite", 0)
	for _, username := range []string{"admin-two", "admin-three"} {
		account := &model.Admin{Username: username, Password: "hash", APITokenHash: username + "-token"}
		if completed, err := st.CompleteAdminInvite(ctx, "unlimited-invite", now, account); err != nil || !completed {
			t.Fatalf("complete unlimited invite for %q: completed=%t err=%v", username, completed, err)
		}
	}
	if count, err := st.CountAdmins(ctx); err != nil || count != 3 {
		t.Fatalf("created admin count = %d, %v", count, err)
	}
	expiredAt := now.Add(-time.Minute).Unix()
	if _, err := st.db.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('server_admin',?,'admin',1,0,'active',?,1,?)`, tokenHash("expired-admin-invite"), expiredAt, now.Unix()); err != nil {
		t.Fatalf("insert expired admin invite: %v", err)
	}
	if invite, err := st.GetAdminInviteByCode(ctx, "expired-admin-invite", now); err != nil || invite != nil {
		t.Fatalf("expired admin invite lookup = %#v, %v", invite, err)
	}
	var persistedStatus string
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE kind='server_admin' AND code_hash=?`, tokenHash("expired-admin-invite")).Scan(&persistedStatus); err != nil || persistedStatus != "active" {
		t.Fatalf("GET lookup mutated expired admin invite status to %q: %v", persistedStatus, err)
	}
	if err := st.ExpireInvites(ctx, now); err != nil {
		t.Fatalf("expire admin invite outside GET: %v", err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE kind='server_admin' AND code_hash=?`, tokenHash("expired-admin-invite")).Scan(&persistedStatus); err != nil || persistedStatus != "expired" {
		t.Fatalf("scheduled admin invite expiry status = %q: %v", persistedStatus, err)
	}
}

func TestAdminInviteHistoryAndRevocationAreOwnerScoped(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	for _, ownerID := range []int64{10, 20} {
		invite := &model.AdminInvite{CodeHash: tokenHash(fmt.Sprintf("owner-%d", ownerID)), MaxUses: 2, ExpiresAt: now.Add(time.Hour), CreatedAt: now, CreatedBy: ownerID}
		if err := st.CreateAdminInvite(ctx, invite); err != nil {
			t.Fatalf("create invite for owner %d: %v", ownerID, err)
		}
	}
	expiredHash := tokenHash("expired-owner-30")
	if _, err := st.db.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('server_admin',?,'admin',1,0,'active',?,30,?)`, expiredHash, now.Add(-time.Minute).Unix(), now.Unix()); err != nil {
		t.Fatalf("insert expired invite before listing: %v", err)
	}
	owned, err := st.ListAdminInvites(ctx, 10, now)
	if err != nil || len(owned) != 1 || owned[0].CreatedBy != 10 || owned[0].Status != "active" {
		t.Fatalf("owner's invite history = %#v, err=%v", owned, err)
	}
	var expiredStatus string
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE code_hash=?`, expiredHash).Scan(&expiredStatus); err != nil || expiredStatus != "expired" {
		t.Fatalf("invite expired while listing = %q, %v", expiredStatus, err)
	}
	if changed, err := st.RevokeAdminInvite(ctx, 20, owned[0].ID, now); err != nil || changed {
		t.Fatalf("other owner revoked invite: changed=%t err=%v", changed, err)
	}
	if changed, err := st.RevokeAdminInvite(ctx, 10, owned[0].ID, now); err != nil || !changed {
		t.Fatalf("owner revoke: changed=%t err=%v", changed, err)
	}
	if changed, err := st.RevokeAdminInvite(ctx, 10, owned[0].ID, now); err != nil || changed {
		t.Fatalf("repeat revoke: changed=%t err=%v", changed, err)
	}
	owned, err = st.ListAdminInvites(ctx, 10, now)
	if err != nil || len(owned) != 1 || owned[0].Status != "revoked" || owned[0].RevokedAt == nil {
		t.Fatalf("revoked invite history = %#v, err=%v", owned, err)
	}
}

func TestPasskeyPendingActivationAndRecoveryCodesAreOwnerScopedAndOneUse(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "passkey-user", Email: "passkey@example.test", EmailVerified: true, PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	hashes := []string{"hash-a", "hash-b", "hash-c", "hash-d", "hash-e", "hash-f", "hash-g", "hash-h", "hash-i", "hash-j"}
	if err := st.CreatePendingRecoveryKeySet(ctx, "user", userID, hashes); err != nil {
		t.Fatal(err)
	}
	if err := st.SavePasskey(ctx, &model.Passkey{ID: "pending-cred", UserType: "user", UserID: userID, Name: "Phone", CredentialJSON: "{}", CreatedAt: time.Now().UTC(), Active: false, AcknowledgementIDHash: "ack-hash"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AcknowledgeRecoveryKeys(ctx, "user", "999", "ack-hash", time.Now().UTC()); err == nil {
		t.Fatal("acknowledgment by a different owner succeeded")
	}
	if kind, err := st.AcknowledgeRecoveryKeys(ctx, "user", userID, "ack-hash", time.Now().UTC()); err != nil || kind != "passkey" {
		t.Fatalf("acknowledge pending passkey and key set: kind=%q err=%v", kind, err)
	}
	passkey, err := st.GetPasskey(ctx, "pending-cred")
	if err != nil || passkey == nil || !passkey.Active {
		t.Fatalf("activated passkey = %#v, %v", passkey, err)
	}
	if _, used, err := st.ConsumePasskeyRecoveryCode(ctx, "user", "999", "hash-a"); err != nil || used {
		t.Fatalf("foreign owner consumed recovery code: used=%t err=%v", used, err)
	}
	remaining, used, err := st.ConsumePasskeyRecoveryCode(ctx, "user", userID, "hash-a")
	if err != nil || !used || remaining != 9 {
		t.Fatalf("first recovery use: remaining=%d used=%t err=%v", remaining, used, err)
	}
	remaining, used, err = st.ConsumePasskeyRecoveryCode(ctx, "user", userID, "hash-a")
	if err != nil || used || remaining != 9 {
		t.Fatalf("reused recovery code: remaining=%d used=%t err=%v", remaining, used, err)
	}
}

func TestTOTPAndRecoverySetActivateAtomicallyFromOneAcknowledgment(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "recovery-user", Email: "recovery@example.test", EmailVerified: true, PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	hashes := []string{"totp-a", "totp-b", "totp-c", "totp-d", "totp-e", "totp-f", "totp-g", "totp-h", "totp-i", "totp-j"}
	if err := st.SaveUserTOTP(ctx, &model.TOTPSecret{UserID: userID, EncryptedSecret: "enc", RecoveryCodeHashes: hashes, AcknowledgementID: "ack-hash"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AcknowledgeRecoveryKeys(ctx, "user", "999", "ack-hash", time.Now().UTC()); err == nil {
		t.Fatal("foreign owner acknowledgment succeeded")
	}
	if kind, err := st.AcknowledgeRecoveryKeys(ctx, "user", userID, "ack-hash", time.Now().UTC()); err != nil || kind != "totp" {
		t.Fatalf("acknowledge TOTP and recovery keys: kind=%q err=%v", kind, err)
	}
	secret, err := st.GetUserTOTP(ctx, userID)
	if err != nil || secret == nil || !secret.Enabled || len(secret.RecoveryCodeHashes) != 10 {
		t.Fatalf("activated TOTP/recovery set = %#v, err=%v", secret, err)
	}
	if _, err := st.AcknowledgeRecoveryKeys(ctx, "user", userID, "ack-hash", time.Now().UTC()); err == nil {
		t.Fatal("replayed acknowledgment succeeded")
	}
}

func TestUserActivationTokenIsOneUseAndActivatesAccountAtomically(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "activation-user", Email: "activation@example.test", PasswordHash: "temporary", Source: "admin", Approved: false, Disabled: true, CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if user.Approved {
		t.Fatal("non-local account was unexpectedly approved")
	}
	expires := time.Now().UTC().Add(time.Hour)
	if err := st.CreateUserActivationToken(ctx, model.UserIDString(user.ID), "activation-hash", expires); err != nil {
		t.Fatal(err)
	}
	valid, err := st.ValidateUserActivationToken(ctx, "activation-hash", time.Now().UTC())
	if err != nil || !valid {
		t.Fatalf("validate activation token = %t, %v", valid, err)
	}
	completed, err := st.CompleteUserActivationToken(ctx, "activation-hash", time.Now().UTC(), "new-password-hash")
	if err != nil || !completed {
		t.Fatalf("complete activation = %t, %v", completed, err)
	}
	loaded, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil || loaded == nil || !loaded.Approved || loaded.Disabled || loaded.EmailVerified || loaded.AccountStatus != "active" || loaded.PasswordHash != "new-password-hash" {
		t.Fatalf("activated user = %#v, %v", loaded, err)
	}
	completed, err = st.CompleteUserActivationToken(ctx, "activation-hash", time.Now().UTC(), "another-password-hash")
	if err != nil || completed {
		t.Fatalf("reused activation token = %t, %v", completed, err)
	}
	valid, err = st.ValidateUserActivationToken(ctx, "activation-hash", time.Now().UTC())
	if err != nil || valid {
		t.Fatalf("consumed activation token validation = %t, %v", valid, err)
	}
}

func TestLegacyUserActivationTokensMigrateToCanonicalTable(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "legacy-activation-user", Email: "legacy-activation@example.test", PasswordHash: "", Source: "admin", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TABLE user_activation_tokens (user_id INTEGER PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, expires_at TIMESTAMP NOT NULL, created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO user_activation_tokens(user_id,token_hash,expires_at) VALUES(?,?,?)`, user.ID, "legacy-activation-hash", time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateLegacyUserActivationTokens(); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateLegacyUserActivationTokens(); err != nil {
		t.Fatalf("repeated activation migration: %v", err)
	}
	valid, err := st.ValidateUserActivationToken(ctx, "legacy-activation-hash", time.Now().UTC())
	if err != nil || !valid {
		t.Fatalf("migrated activation token = %t, %v", valid, err)
	}
}

func TestUserConsentHistoryIsAppendOnlyAndOwnerScoped(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	owner := &model.User{Username: "consent-owner", Email: "owner@example.test", PasswordHash: "hash", Source: "local"}
	other := &model.User{Username: "consent-other", Email: "other@example.test", PasswordHash: "hash", Source: "local"}
	if err := st.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, other); err != nil {
		t.Fatal(err)
	}
	first := UserConsentRecord{Category: "preferences", Granted: true, PolicyVersion: "1", Source: "account_update", OccurredAt: time.Now().UTC()}
	if err := st.AppendUserConsents(ctx, model.UserIDString(owner.ID), []UserConsentRecord{first}); err != nil {
		t.Fatal(err)
	}
	if err := st.AppendUserConsents(ctx, model.UserIDString(owner.ID), []UserConsentRecord{first}); err != nil {
		t.Fatal(err)
	}
	ownerRecords, err := st.ListUserConsents(ctx, model.UserIDString(owner.ID))
	if err != nil || len(ownerRecords) != 2 {
		t.Fatalf("owner consent records = %d, %v; want two append-only entries", len(ownerRecords), err)
	}
	otherRecords, err := st.ListUserConsents(ctx, model.UserIDString(other.ID))
	if err != nil || len(otherRecords) != 0 {
		t.Fatalf("other owner's consent records = %#v, %v", otherRecords, err)
	}
	if err := st.AppendUserConsents(ctx, model.UserIDString(owner.ID), []UserConsentRecord{{Category: "essential", Granted: false, PolicyVersion: "1", Source: "user_import"}}); err == nil {
		t.Fatal("caller-controlled essential consent was accepted")
	}
}

func TestListUsersFiltersAndPaginates(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	for _, username := range []string{"alpha", "beta", "gamma"} {
		if err := st.CreateUser(ctx, &model.User{Username: username, Email: username + "@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	users, total, err := st.ListUsers(ctx, 1, 1, "a")
	if err != nil || total != 3 || len(users) != 1 {
		t.Fatalf("filtered users for substring `a` = %d/%d, %v", len(users), total, err)
	}
}

func TestUserInviteRegistrationEnforcesUsesAndRollsBackOnInsertFailure(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	admin := &model.Admin{Username: "invite-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, &model.User{Username: "taken", Email: "taken@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	invite := &model.UserInvite{CodeHash: tokenHash("raw-invite"), Username: "new-user", Role: "user", MaxUses: 1, CreatedBy: int64(admin.ID), ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedAt: time.Now().UTC()}
	if err := st.CreateUserInvite(ctx, invite); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteUserInvite(ctx, "raw-invite", time.Now().UTC(), &model.User{Username: "taken", Email: "new@example.test", PasswordHash: "hash"}); err == nil {
		t.Fatal("duplicate user registration succeeded")
	}
	loaded, err := st.GetUserInvite(ctx, invite.ID)
	if err != nil || loaded == nil || loaded.UseCount != 0 {
		t.Fatalf("invite after rolled-back registration = %#v, %v", loaded, err)
	}
	registered := &model.User{Username: "new-user", Email: "new@example.test", PasswordHash: "hash", EmailVerified: false}
	if err := st.CompleteUserInvite(ctx, "raw-invite", time.Now().UTC(), registered); err != nil {
		t.Fatal(err)
	}
	if registered.Role != "user" || !registered.Approved || registered.Disabled || registered.EmailVerified {
		t.Fatalf("invited user state = %#v", registered)
	}
	loaded, err = st.GetUserInvite(ctx, invite.ID)
	if err != nil || loaded == nil || loaded.UseCount != 1 || loaded.Status != "used" {
		t.Fatalf("invite after registration = %#v, %v", loaded, err)
	}
	if err := st.CompleteUserInvite(ctx, "raw-invite", time.Now().UTC(), &model.User{Username: "another-user", Email: "another@example.test", PasswordHash: "hash"}); err == nil {
		t.Fatal("invite exceeded max uses")
	}
	revoked := &model.UserInvite{CodeHash: tokenHash("revoked-invite"), Username: "revoked-user", Role: "user", ExpiresAt: time.Now().UTC().Add(time.Hour), CreatedBy: int64(admin.ID)}
	if err := st.CreateUserInvite(ctx, revoked); err != nil {
		t.Fatal(err)
	}
	if changed, err := st.RevokeUserInvite(ctx, revoked.ID); err != nil || !changed {
		t.Fatalf("revoke active invite changed=%t err=%v", changed, err)
	}
	if changed, err := st.RevokeUserInvite(ctx, revoked.ID); err != nil || changed {
		t.Fatalf("revoke inactive invite changed=%t err=%v", changed, err)
	}
	if stored, err := st.GetUserInvite(ctx, revoked.ID); err != nil || stored == nil || stored.Status != "revoked" || stored.RevokedAt == nil {
		t.Fatalf("revoked invite history = %#v, %v", stored, err)
	}
	if active, err := st.GetUserInviteByCode(ctx, "revoked-invite", time.Now().UTC()); err != nil || active != nil {
		t.Fatalf("revoked invite remained consumable: %#v, %v", active, err)
	}
	expired := &model.UserInvite{CodeHash: tokenHash("expired-invite"), Username: "expired-user", Role: "user", ExpiresAt: time.Now().UTC().Add(-time.Hour), CreatedBy: int64(admin.ID)}
	if err := st.CreateUserInvite(ctx, expired); err != nil {
		t.Fatal(err)
	}
	listed, err := st.ListUserInvites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stored, err := st.GetUserInvite(ctx, expired.ID); err != nil || stored == nil || stored.Status != "expired" {
		t.Fatalf("expired invite history = %#v, %v", stored, err)
	}
	var persistedStatus string
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE id=?`, expired.ID).Scan(&persistedStatus); err != nil || persistedStatus != "active" {
		t.Fatalf("GET lookup mutated expired user invite status to %q: %v", persistedStatus, err)
	}
	foundExpired := false
	for _, invite := range listed {
		if invite.ID == expired.ID && invite.Status == "expired" {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("list did not derive expired invite status: %#v", listed)
	}
	if err := st.ExpireInvites(ctx, time.Now().UTC()); err != nil {
		t.Fatalf("expire user invite outside GET: %v", err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE id=?`, expired.ID).Scan(&persistedStatus); err != nil || persistedStatus != "expired" {
		t.Fatalf("scheduled user invite expiry status = %q: %v", persistedStatus, err)
	}
}

// ---- NewSQLiteStore tests ------------------------------------------------

func TestNewSQLiteStore_InMemory(t *testing.T) {
	st := newTestStore(t)
	if st == nil {
		t.Fatal("expected non-nil store")
	}
}

func TestRateLimitCountersPersistSlidingWindowEvents(t *testing.T) {
	st := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	want := map[string][]time.Time{"rate:read:ip:192.0.2.1": {now, now.Add(time.Second)}}
	if err := st.SaveRateCounters(context.Background(), want); err != nil {
		t.Fatal(err)
	}
	got, err := st.LoadRateCounters(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["rate:read:ip:192.0.2.1"]) != 2 || !got["rate:read:ip:192.0.2.1"][0].Equal(now) {
		t.Fatalf("persisted rate counters = %#v", got)
	}
}

func TestCaptchaChallengeConsumptionIsAtomicAndOneUse(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	expiresAt := time.Now().UTC().Add(time.Minute)
	if err := st.CreateCaptchaChallenge(ctx, "challenge-once", "answer-hash", expiresAt); err != nil {
		t.Fatal(err)
	}
	hash, storedExpiry, err := st.ConsumeCaptchaChallenge(ctx, "challenge-once")
	if err != nil || hash != "answer-hash" || !storedExpiry.Equal(expiresAt) {
		t.Fatalf("consumed challenge = %q, %s, %v", hash, storedExpiry, err)
	}
	if _, _, err := st.ConsumeCaptchaChallenge(ctx, "challenge-once"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("replayed challenge error = %v, want sql.ErrNoRows", err)
	}
}

func TestClusterJoinRegistrationRollbackRestoresTokenAtomically(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.CreateClusterJoinToken(ctx, ClusterJoinToken{ID: "rollback-token", TokenHash: "rollback-hash", Hostname: "rollback.example.test", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if status, err := st.ConsumeClusterJoinToken(ctx, "rollback-hash", "", "rollback.example.test", "1.0.0", "1.0.0", now); err != nil || status != "ok" {
		t.Fatalf("consume join token = %q, %v", status, err)
	}
	node := ClusterNode{ID: "rollback-node", Hostname: "rollback.example.test", DisplayName: "Rollback", PublicURL: "https://rollback.example.test", JoinedAt: now, LastHeartbeat: now}
	if err := st.CompleteClusterJoin(ctx, "rollback-token", node); err != nil {
		t.Fatal(err)
	}
	if err := st.RollbackClusterJoinRegistration(ctx, "rollback-token", node.ID); err != nil {
		t.Fatal(err)
	}
	var nodeCount int
	if err := st.server().QueryRowContext(ctx, `SELECT COUNT(*) FROM cluster_nodes WHERE id=?`, node.ID).Scan(&nodeCount); err != nil {
		t.Fatal(err)
	}
	var usedBy sql.NullString
	if err := st.server().QueryRowContext(ctx, `SELECT used_by FROM cluster_join_tokens WHERE id=?`, "rollback-token").Scan(&usedBy); err != nil {
		t.Fatal(err)
	}
	if nodeCount != 0 || usedBy.Valid {
		t.Fatalf("rolled back join state = node count %d, token used_by %q; want 0 and NULL", nodeCount, usedBy.String)
	}
}

func TestConcurrentRateLimitCounterSnapshotsUseRetriedTransactions(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	const workers = 20
	errors := make(chan error, workers*2)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(2)
		go func(index int) {
			defer group.Done()
			key := fmt.Sprintf("rate:concurrent:%d", index)
			if err := st.SaveRateCounters(ctx, map[string][]time.Time{key: {time.Now().UTC()}}); err != nil {
				errors <- fmt.Errorf("save snapshot %d: %w", index, err)
			}
		}(i)
		go func() {
			defer group.Done()
			if _, err := st.LoadRateCounters(ctx); err != nil {
				errors <- fmt.Errorf("load snapshot: %w", err)
			}
		}()
	}
	group.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	got, err := st.LoadRateCounters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("final rate counter snapshot has %d entries, want 1", len(got))
	}
}

func TestInstrumentedSQLiteWritesUseRetriedWritePath(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.db.ExecContext(ctx, `CREATE TABLE write_path_probe(id INTEGER PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if !isSQLiteTransactionalWrite(`INSERT INTO write_path_probe(value) VALUES(?)`) || !isSQLiteTransactionalWrite(`CREATE INDEX idx_write_path_probe_value ON write_path_probe(value)`) {
		t.Fatal("SQLite inserts and DDL must use the Write transaction path")
	}
	if isSQLiteTransactionalWrite(`PRAGMA foreign_keys=ON`) || isSQLiteTransactionalWrite(`VACUUM`) {
		t.Fatal("SQLite connection and maintenance commands must stay outside Write transactions")
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO write_path_probe(value) VALUES(?)`, "committed"); err != nil {
		t.Fatal(err)
	}
	err := st.WriteUser(ctx, func(tx sqlTransaction) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO write_path_probe(value) VALUES(?)`, "rolled-back"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO missing_write_path_probe(value) VALUES(?)`, "failure")
		return err
	})
	if err == nil {
		t.Fatal("multi-statement Write unexpectedly committed after a statement failure")
	}
	var count int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM write_path_probe`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("rows after failed transaction = %d, want only committed write", count)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.db.ExecContext(canceled, `INSERT INTO write_path_probe(value) VALUES(?)`, "canceled"); err != context.Canceled {
		t.Fatalf("canceled direct write error = %v, want context.Canceled", err)
	}
}

func TestNewSQLiteStore_InvalidPath(t *testing.T) {
	// A path that cannot be created should return an error.
	_, err := NewSQLiteStore("/nonexistent_dir_casspeed/test.db")
	if err == nil {
		t.Error("expected error for unwritable path")
	}
}

func TestMigrateLegacyStringUserIDsPreservesKeyAndReferenceTypes(t *testing.T) {
	ctx := context.Background()
	dsn := filepath.Join(t.TempDir(), "legacy-users.db")
	legacy, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	legacy.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = legacy.Close() })
	for _, statement := range []string{
		`CREATE TABLE users(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,email TEXT UNIQUE NOT NULL,display_name TEXT,bio TEXT,location TEXT,website TEXT,avatar_url TEXT,email_verified INTEGER NOT NULL DEFAULT 1,notification_email TEXT,notification_email_verified INTEGER NOT NULL DEFAULT 1,timezone TEXT,language TEXT NOT NULL DEFAULT 'en',visibility TEXT NOT NULL DEFAULT 'public',org_visibility INTEGER NOT NULL DEFAULT 1,password_hash TEXT NOT NULL,share_show_username INTEGER DEFAULT 0,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO users(id,username,email,password_hash) VALUES('legacy-user','legacy','legacy@example.test','password-hash')`,
		`CREATE TABLE user_totp_secrets(user_id TEXT PRIMARY KEY,encrypted_secret TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 0,recovery_code_hashes TEXT NOT NULL DEFAULT '[]',acknowledgement_id TEXT NOT NULL DEFAULT '',created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
		`INSERT INTO user_totp_secrets(user_id,encrypted_secret,enabled,recovery_code_hashes) VALUES('legacy-user','enc:v1:legacy-secret',1,'["legacy-code-hash"]')`,
		`CREATE TABLE devices(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,name TEXT NOT NULL,last_seen TIMESTAMP,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
		`INSERT INTO devices(id,user_id,name) VALUES('legacy-device','legacy-user','Old device')`,
		`CREATE TABLE sessions(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,data TEXT NOT NULL,expires_at TIMESTAMP NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`,
		`INSERT INTO sessions(id,user_id,data,expires_at) VALUES('legacy-session','legacy-user','{}','2099-01-01T00:00:00Z')`,
		`CREATE TABLE api_tokens(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,token TEXT NOT NULL,name TEXT,last_used TIMESTAMP,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO api_tokens(id,user_id,token,name) VALUES('legacy-token','legacy-user','usr_legacy-token-value','Legacy token')`,
		`CREATE TABLE partial_sessions(token_hash TEXT PRIMARY KEY,user_id TEXT NOT NULL,user_type TEXT NOT NULL DEFAULT 'user',remember INTEGER NOT NULL DEFAULT 0,expires_at TIMESTAMP NOT NULL,created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
		`INSERT INTO partial_sessions(token_hash,user_id,user_type,expires_at) VALUES('partial-hash','legacy-user','user','2099-01-01T00:00:00Z')`,
		`CREATE TABLE passkey_recovery_codes(owner_type TEXT NOT NULL,owner_id INTEGER NOT NULL,code_hash TEXT NOT NULL,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(owner_type,owner_id,code_hash))`,
		`INSERT INTO passkey_recovery_codes(owner_type,owner_id,code_hash) VALUES('user','legacy-user','legacy-recovery-hash')`,
		`CREATE TABLE passkeys(id TEXT PRIMARY KEY,user_type TEXT NOT NULL,user_id TEXT NOT NULL,name TEXT NOT NULL,public_key TEXT NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,transports TEXT NOT NULL DEFAULT '[]',aaguid TEXT,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,last_used TIMESTAMP)`,
		`INSERT INTO passkeys(id,user_type,user_id,name,public_key) VALUES('legacy-credential','user','legacy-user','Old key','{}')`,
		`CREATE TABLE user_login_failures(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id TEXT NOT NULL,failed_at TIMESTAMP NOT NULL)`,
		`INSERT INTO user_login_failures(user_id,failed_at) VALUES('legacy-user','2025-01-01T00:00:00Z')`,
		`CREATE TABLE user_account_lockouts(user_id TEXT PRIMARY KEY,lock_type TEXT NOT NULL,locked_at TIMESTAMP NOT NULL,locked_until TIMESTAMP,failed_attempts INTEGER NOT NULL)`,
		`INSERT INTO user_account_lockouts(user_id,lock_type,locked_at,locked_until,failed_attempts) VALUES('legacy-user','hard','2025-01-01T00:00:00Z','2025-01-01T01:00:00Z',10)`,
	} {
		if _, err := legacy.Exec(statement); err != nil {
			t.Fatalf("prepare legacy schema: %v", err)
		}
	}
	st, err := NewSQLiteStore(dsn)
	if err != nil {
		t.Fatalf("migrate legacy database: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.migrate(); err != nil {
		t.Fatalf("rerun migration on previous-release schema: %v", err)
	}
	loadedUser, err := st.GetUser(context.Background(), "legacy-user")
	if err != nil || loadedUser == nil || model.UserIDString(loadedUser.ID) != "legacy-user" {
		t.Fatalf("loaded legacy user ID = %#v, err=%v; want opaque text ID", loadedUser, err)
	}
	for _, indexName := range []string{"idx_users_username_casefold", "idx_users_email_casefold", "idx_user_login_failures_window", "idx_speed_tests_timestamp", "idx_tokens_owner"} {
		var found int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, indexName).Scan(&found); err != nil || found != 1 {
			t.Errorf("previous-release migration index %s count = %d, err=%v", indexName, found, err)
		}
	}

	var userID string
	if err := st.db.QueryRow(`SELECT id FROM users WHERE username='legacy'`).Scan(&userID); err != nil || userID != "legacy-user" {
		t.Fatalf("stored user id = %q, %v; want unchanged legacy text key", userID, err)
	}
	var secret, state string
	if err := st.db.QueryRow(`SELECT secret,state FROM totp_secrets WHERE user_type='user' AND user_id='legacy-user'`).Scan(&secret, &state); err != nil {
		t.Fatalf("migrated user TOTP = %q %q: %v", secret, state, err)
	}
	var recoveryHash string
	if err := st.db.QueryRow(`SELECT key_hash FROM recovery_keys WHERE user_type='user' AND user_id='legacy-user' AND key_hash='legacy-code-hash'`).Scan(&recoveryHash); err != nil {
		t.Fatalf("legacy TOTP recovery key was not migrated: %v", err)
	}
	if secret != "enc:v1:legacy-secret" || state != "active" || recoveryHash != "legacy-code-hash" {
		t.Fatalf("migrated TOTP values = %q %q %q", secret, state, recoveryHash)
	}
	checks := []struct {
		query string
		args  []any
		want  string
	}{
		{`SELECT user_id FROM devices WHERE id='legacy-device'`, nil, "legacy-user"},
		{`SELECT user_id FROM sessions WHERE data='{}'`, nil, "legacy-user"},
		{`SELECT owner_id FROM tokens WHERE name='Legacy token' AND owner_type='user'`, nil, "legacy-user"},
		{`SELECT user_id FROM partial_sessions WHERE token_hash='partial-hash'`, nil, "legacy-user"},
		{`SELECT user_id FROM recovery_keys WHERE key_hash='legacy-recovery-hash'`, nil, "legacy-user"},
		{`SELECT user_id FROM passkeys WHERE id='legacy-credential'`, nil, "legacy-user"},
		{`SELECT user_id FROM user_login_failures`, nil, "legacy-user"},
		{`SELECT user_id FROM user_account_lockouts`, nil, "legacy-user"},
	}
	for _, check := range checks {
		var got string
		if err := st.db.QueryRow(check.query, check.args...).Scan(&got); err != nil || got != check.want {
			t.Errorf("%s = %q, %v; want %q", check.query, got, err, check.want)
		}
	}
	var passkeyActive int
	if err := st.db.QueryRow(`SELECT active FROM passkeys WHERE id='legacy-credential'`).Scan(&passkeyActive); err != nil || passkeyActive != 1 {
		t.Fatalf("legacy passkey active default = %d, err=%v; want active", passkeyActive, err)
	}
	var sessionID string
	if err := st.db.QueryRow(`SELECT id FROM sessions WHERE user_id='legacy-user'`).Scan(&sessionID); err != nil || sessionID == "legacy-session" {
		t.Fatalf("session token was not safely hashed: %q, %v", sessionID, err)
	}
	activity := UserActivityStore(st)
	activityAt := time.Now().UTC().Truncate(time.Second)
	if err := activity.RecordUserLoginActivity(ctx, "legacy-user", "success", activityAt); err != nil {
		t.Fatalf("record activity for opaque user ID: %v", err)
	}
	if err := activity.RecordUserAPIRequest(ctx, "legacy-user", activityAt); err != nil {
		t.Fatalf("record API activity for opaque user ID: %v", err)
	}
	loginActivity, err := activity.GetRecentUserLoginActivity(ctx, "legacy-user", 10)
	if err != nil || len(loginActivity) != 1 || loginActivity[0].Result != "success" {
		t.Fatalf("read activity for opaque user ID: %#v, %v", loginActivity, err)
	}
	consents := UserConsentStore(st)
	if err := consents.AppendUserConsents(ctx, "legacy-user", []UserConsentRecord{{Category: "analytics", Granted: true, PolicyVersion: "v1", Source: "account_update", OccurredAt: activityAt}}); err != nil {
		t.Fatalf("append consent for opaque user ID: %v", err)
	}
	consentRows, err := consents.ListUserConsents(ctx, "legacy-user")
	if err != nil || len(consentRows) != 1 || !consentRows[0].Granted {
		t.Fatalf("read consent for opaque user ID: %#v, %v", consentRows, err)
	}
	reauth := UserReauthenticationStore(st)
	proof := &model.UserReauthenticationProof{ID: "opaque-proof", UserID: "legacy-user", Fingerprint: "fingerprint", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	if err := reauth.SaveUserReauthenticationProof(ctx, proof); err != nil {
		t.Fatalf("save reauthentication proof for opaque user ID: %v", err)
	}
	if consumed, err := reauth.ConsumeUserReauthenticationProof(ctx, "legacy-user", proof.Fingerprint, proof.ID, time.Now().UTC()); err != nil || !consumed {
		t.Fatalf("consume reauthentication proof for opaque user ID = %v, %v", consumed, err)
	}
	breaches := BreachNotificationStore(st)
	if count, err := breaches.QueueBreachNotifications(ctx, "opaque-breach", []string{"legacy-user"}, activityAt); err != nil || count != 1 {
		t.Fatalf("queue breach notification for opaque user ID = %d, %v", count, err)
	}
	queued, err := breaches.ListQueuedBreachNotifications(ctx, "opaque-breach", 10)
	if err != nil || len(queued) != 1 || queued[0].UserID != "legacy-user" {
		t.Fatalf("read breach notification for opaque user ID: %#v, %v", queued, err)
	}
	if err := breaches.UpdateBreachNotification(ctx, "opaque-breach", "legacy-user", "sent", activityAt, ""); err != nil {
		t.Fatalf("update breach notification for opaque user ID: %v", err)
	}
	for _, table := range []string{"devices", "speed_tests", "api_tokens", "sessions", "totp_secrets", "user_notifications", "user_preferences", "password_reset_tokens", "email_verifications", "user_login_failures", "user_account_lockouts", "passkeys", "webauthn_challenges"} {
		rows, err := st.db.Query(`PRAGMA table_info(` + table + `)`)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for rows.Next() {
			var index, notNull, primary int
			var name, dataType string
			var defaultValue any
			if err := rows.Scan(&index, &name, &dataType, &notNull, &defaultValue, &primary); err != nil {
				_ = rows.Close()
				t.Fatal(err)
			}
			if name == "user_id" {
				found = true
				if dataType != "TEXT" {
					t.Errorf("%s.user_id type = %q, want TEXT to match stored users.id", table, dataType)
				}
			}
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
		if !found {
			t.Errorf("%s has no user_id column", table)
		}
	}
	rows, err := st.db.Query(`PRAGMA foreign_key_check`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	if rows.Next() {
		var table string
		var rowID any
		var parent string
		var fk int
		_ = rows.Scan(&table, &rowID, &parent, &fk)
		t.Fatalf("foreign key violation after migration: table=%s row=%v parent=%s fk=%d", table, rowID, parent, fk)
	}
}

func TestUserLoginFailureThresholdsAndLockoutClearing(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "lockout-user", Email: "lockout@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	userID := model.UserIDString(user.ID)
	start := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 4; i++ {
		lock, err := st.RecordUserLoginFailure(ctx, userID, start.Add(time.Duration(i)*time.Minute))
		if err != nil || lock != nil {
			t.Fatalf("failure %d before soft threshold: lock=%#v err=%v", i+1, lock, err)
		}
	}
	soft, err := st.RecordUserLoginFailure(ctx, userID, start.Add(4*time.Minute))
	if err != nil || soft == nil || soft.LockType != "soft" || soft.LockedUntil == nil || !soft.LockedUntil.Equal(start.Add(19*time.Minute)) {
		t.Fatalf("soft threshold lock=%#v err=%v", soft, err)
	}
	for i := 5; i < 10; i++ {
		if _, err := st.RecordUserLoginFailure(ctx, userID, start.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	hard, err := st.GetUserAccountLockout(ctx, userID, start.Add(9*time.Minute))
	if err != nil || hard == nil || hard.LockType != "hard" || hard.LockedUntil == nil || !hard.LockedUntil.Equal(start.Add(69*time.Minute)) {
		t.Fatalf("hard threshold lock=%#v err=%v", hard, err)
	}
	for i := 10; i < 15; i++ {
		if _, err := st.RecordUserLoginFailure(ctx, userID, start.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	permanent, err := st.GetUserAccountLockout(ctx, userID, start.Add(14*time.Minute))
	if err != nil || permanent == nil || permanent.LockType != "permanent" || permanent.LockedUntil != nil {
		t.Fatalf("permanent threshold lock=%#v err=%v", permanent, err)
	}
	if err := st.ClearUserLoginFailures(ctx, userID); err != nil {
		t.Fatal(err)
	}
	cleared, err := st.GetUserAccountLockout(ctx, userID, start.Add(15*time.Minute))
	if err != nil || cleared != nil {
		t.Fatalf("lockout after clearing=%#v err=%v", cleared, err)
	}
	var failureCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_login_failures WHERE user_id=?`, userID).Scan(&failureCount); err != nil || failureCount != 0 {
		t.Fatalf("failure count after clearing=%d err=%v", failureCount, err)
	}
}

// ---- User CRUD tests -----------------------------------------------------

func TestCreateGetUser(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{
		ID:           0,
		Username:     "alice",
		Email:        "alice@example.com",
		PasswordHash: "hash",
	}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	got, err := st.GetUser(ctx, model.UserIDString(u.ID))
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got == nil {
		t.Fatal("expected user, got nil")
	}
	if got.Username != "alice" {
		t.Errorf("Username = %q, want alice", got.Username)
	}
}

func TestUserNotificationHistoryIsScopedAndMutable(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{ID: 0, Username: "notify", Email: "notify@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	item := &model.Notification{ID: "notification-1", UserID: model.UserIDString(user.ID), Type: "success", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", Link: "/users/tokens", CreatedAt: now}
	if err := st.CreateUserNotification(ctx, item); err != nil {
		t.Fatal(err)
	}
	if count, err := st.CountUnreadUserNotifications(ctx, model.UserIDString(user.ID)); err != nil || count != 1 {
		t.Fatalf("unread count=%d err=%v", count, err)
	}
	items, err := st.GetUserNotifications(ctx, model.UserIDString(user.ID), 5)
	if err != nil || len(items) != 1 || items[0].ID != item.ID || items[0].ReadAt != nil {
		t.Fatalf("notification list=%#v err=%v", items, err)
	}
	if err := st.MarkUserNotificationRead(ctx, "another-user", item.ID, now); err != nil {
		t.Fatal(err)
	}
	if count, err := st.CountUnreadUserNotifications(ctx, model.UserIDString(user.ID)); err != nil || count != 1 {
		t.Fatalf("other user's read changed owner unread count=%d err=%v", count, err)
	}
	if err := st.MarkAllUserNotificationsRead(ctx, model.UserIDString(user.ID), now); err != nil {
		t.Fatal(err)
	}
	if count, err := st.CountUnreadUserNotifications(ctx, model.UserIDString(user.ID)); err != nil || count != 0 {
		t.Fatalf("mark-all unread count=%d err=%v", count, err)
	}
	if err := st.ClearUserNotifications(ctx, model.UserIDString(user.ID)); err != nil {
		t.Fatal(err)
	}
	items, err = st.GetUserNotifications(ctx, model.UserIDString(user.ID), 5)
	if err != nil || len(items) != 0 {
		t.Fatalf("cleared notifications=%#v err=%v", items, err)
	}
}

func TestUserNotificationHistoryAppliesRetentionAndMaximum(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "notify-retention", Email: "notify-retention@example.test", PasswordHash: "hash", CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	st.SetAdminNotificationRetentionDays(1)
	userID := model.UserIDString(user.ID)
	old := &model.Notification{ID: "notification-expired", UserID: userID, Type: "info", Title: "Old", Message: "Expired", CreatedAt: time.Now().UTC().Add(-48 * time.Hour)}
	if err := st.CreateUserNotification(ctx, old); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 101; i++ {
		item := &model.Notification{ID: fmt.Sprintf("notification-%03d", i), UserID: userID, Type: "info", Title: "Current", Message: "Retained", CreatedAt: time.Now().UTC()}
		if err := st.CreateUserNotification(ctx, item); err != nil {
			t.Fatal(err)
		}
	}
	items, err := st.GetUserNotifications(ctx, userID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 100 {
		t.Fatalf("stored notifications = %d, want maximum 100", len(items))
	}
	for _, item := range items {
		if item.ID == old.ID {
			t.Fatal("expired notification remains in user history")
		}
	}
}

func TestGetUser_NotFound(t *testing.T) {
	st := newTestStore(t)
	got, err := st.GetUser(context.Background(), "missing")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for missing user, got %+v", got)
	}
}

func TestGetUserByUsername(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "bob", Email: "bob@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if got == nil || got.ID != u.ID {
		t.Errorf("expected created user, got %+v", got)
	}
}

func TestGetUserByUsername_NotFound(t *testing.T) {
	st := newTestStore(t)
	got, err := st.GetUserByUsername(context.Background(), "nobody")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestGetUserByEmail(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "carol", Email: "carol@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetUserByEmail(ctx, "carol@x.com")
	if err != nil {
		t.Fatalf("GetUserByEmail: %v", err)
	}
	if got == nil || got.ID != u.ID {
		t.Errorf("expected user u2, got %+v", got)
	}
}

func TestDeleteUser(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "dave", Email: "dave@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSpeedTest(ctx, &model.SpeedTest{ID: "owned-by-u3", UserID: model.UserIDString(u.ID), Timestamp: time.Now(), ClientIPHash: "hash"}); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteUser(ctx, model.UserIDString(u.ID)); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	got, _ := st.GetUser(ctx, model.UserIDString(u.ID))
	if got != nil {
		t.Error("user should be gone after delete")
	}
	gotTest, err := st.GetSpeedTest(ctx, "owned-by-u3")
	if err != nil {
		t.Fatal(err)
	}
	if gotTest != nil {
		t.Error("user's speed-test data should be removed with the account")
	}
}

func TestDeleteAnonymousSpeedTestsBefore(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	cutoff := time.Now().UTC().Add(-24 * time.Hour)
	for _, test := range []*model.SpeedTest{
		{ID: "expired-anonymous", Timestamp: cutoff.Add(-time.Second), ClientIPHash: "hash"},
		{ID: "recent-anonymous", Timestamp: cutoff.Add(time.Second), ClientIPHash: "hash"},
	} {
		if err := st.CreateSpeedTest(ctx, test); err != nil {
			t.Fatal(err)
		}
	}
	user := &model.User{ID: 0, Username: "retain", Email: "retain@example.com", PasswordHash: "hash"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSpeedTest(ctx, &model.SpeedTest{ID: "old-account-result", UserID: model.UserIDString(user.ID), Timestamp: cutoff.Add(-time.Hour), ClientIPHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAnonymousSpeedTestsBefore(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	for id, wantPresent := range map[string]bool{"expired-anonymous": false, "recent-anonymous": true, "old-account-result": true} {
		got, err := st.GetSpeedTest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if (got != nil) != wantPresent {
			t.Errorf("result %q present = %t, want %t", id, got != nil, wantPresent)
		}
	}
}

// ---- SpeedTest CRUD tests ------------------------------------------------

func TestCreateGetSpeedTest(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	test := &model.SpeedTest{
		ID:           "test-001",
		Timestamp:    time.Now(),
		DownloadMbps: 100.0,
		UploadMbps:   50.0,
		PingMs:       10.0,
		JitterMs:     2.0,
		PacketLoss:   0.0,
		ClientIPHash: "abc123",
		ShareCode:    "SHARE1",
	}
	if err := st.CreateSpeedTest(ctx, test); err != nil {
		t.Fatalf("CreateSpeedTest: %v", err)
	}

	got, err := st.GetSpeedTest(ctx, "test-001")
	if err != nil {
		t.Fatalf("GetSpeedTest: %v", err)
	}
	if got == nil {
		t.Fatal("expected test, got nil")
	}
	if got.DownloadMbps != 100.0 {
		t.Errorf("DownloadMbps = %f, want 100.0", got.DownloadMbps)
	}
}

func TestGetSpeedTest_NotFound(t *testing.T) {
	st := newTestStore(t)
	got, err := st.GetSpeedTest(context.Background(), "missing")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestGetSpeedTestByShareCode(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	test := &model.SpeedTest{
		ID:           "t2",
		Timestamp:    time.Now(),
		DownloadMbps: 80,
		ClientIPHash: "h",
		ShareCode:    "MYCODE",
	}
	if err := st.CreateSpeedTest(ctx, test); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetSpeedTestByShareCode(ctx, "MYCODE")
	if err != nil {
		t.Fatalf("GetSpeedTestByShareCode: %v", err)
	}
	if got == nil || got.ID != "t2" {
		t.Errorf("expected test t2, got %+v", got)
	}
}

func TestIncrementShareViews(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	test := &model.SpeedTest{
		ID:           "t3",
		Timestamp:    time.Now(),
		ClientIPHash: "h",
		ShareCode:    "VIEWS1",
	}
	if err := st.CreateSpeedTest(ctx, test); err != nil {
		t.Fatal(err)
	}
	if err := st.IncrementShareViews(ctx, "VIEWS1"); err != nil {
		t.Fatal(err)
	}
	if err := st.IncrementShareViews(ctx, "VIEWS1"); err != nil {
		t.Fatal(err)
	}

	got, _ := st.GetSpeedTestByShareCode(ctx, "VIEWS1")
	if got.ShareViews != 2 {
		t.Errorf("ShareViews = %d, want 2", got.ShareViews)
	}
}

func TestDeleteSpeedTest(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	test := &model.SpeedTest{
		ID:           "t4",
		Timestamp:    time.Now(),
		ClientIPHash: "h",
	}
	if err := st.CreateSpeedTest(ctx, test); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteSpeedTest(ctx, "t4"); err != nil {
		t.Fatalf("DeleteSpeedTest: %v", err)
	}
	got, _ := st.GetSpeedTest(ctx, "t4")
	if got != nil {
		t.Error("test should be gone after delete")
	}
}

func TestGetUserSpeedTests(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	// The store returns nil (not an empty slice) when there are no rows.
	// This is accepted behavior for an empty result set.
	_, err := st.GetUserSpeedTests(ctx, "", 10, 0)
	if err != nil {
		t.Fatalf("GetUserSpeedTests: %v", err)
	}
}

// ---- Session tests -------------------------------------------------------

func TestCreateGetDeleteSession(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	// Sessions require a valid user_id FK; create a user first.
	u := &model.User{ID: 0, Username: "eve", Email: "eve@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	sess := &model.Session{
		ID:        "sess-001",
		UserID:    "u4",
		Data:      "{}",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	var storedID string
	if err := st.db.QueryRowContext(ctx, `SELECT id FROM sessions WHERE user_id = ?`, "u4").Scan(&storedID); err != nil {
		t.Fatalf("read stored session ID: %v", err)
	}
	hash := sha256.Sum256([]byte(sess.ID))
	if storedID != hex.EncodeToString(hash[:]) {
		t.Fatalf("stored session ID = %q, want SHA-256 hash", storedID)
	}

	got, err := st.GetSession(ctx, "sess-001")
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if got == nil || got.UserID != "u4" {
		t.Errorf("expected session for u4, got %+v", got)
	}

	if err := st.DeleteSession(ctx, "sess-001"); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	after, _ := st.GetSession(ctx, "sess-001")
	if after != nil {
		t.Error("session should be deleted")
	}
}

func TestDeleteExpiredSessions(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "frank", Email: "frank@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	// Create an already-expired session.
	sess := &model.Session{
		ID:        "sess-expired",
		UserID:    "u5",
		Data:      "{}",
		ExpiresAt: time.Now().Add(-time.Hour),
	}
	if err := st.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteExpiredSessions(ctx); err != nil {
		t.Fatalf("DeleteExpiredSessions: %v", err)
	}
	got, _ := st.GetSession(ctx, "sess-expired")
	if got != nil {
		t.Error("expired session should have been deleted")
	}
}

func TestExternalAuthTransactionLifecycleHashesSecretsAndConsumesOnce(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	requestID := externalAuthTestSecret(1)
	state := externalAuthTestSecret(2)
	code := externalAuthTestSecret(3)
	transaction := &model.ExternalAuthTransaction{
		RequestID: requestID, ProviderKind: "oidc", ProviderName: "corp", State: state,
		NonceCiphertext: "enc:v1:nonce", PKCEVerifierCiphertext: "enc:v1:verifier",
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err != nil {
		t.Fatalf("CreateExternalAuthTransaction: %v", err)
	}
	var requestHash, stateHash string
	if err := st.db.QueryRowContext(ctx, `SELECT request_id_hash, state_hash FROM external_auth_transactions`).Scan(&requestHash, &stateHash); err != nil {
		t.Fatalf("read transaction hashes: %v", err)
	}
	if requestHash != tokenHash(requestID) || stateHash != tokenHash(state) {
		t.Fatalf("stored hashes = (%q, %q), want hashed request ID and state", requestHash, stateHash)
	}
	pending, err := st.GetExternalAuthTransaction(ctx, requestID, now.Add(time.Second))
	if err != nil || pending == nil || pending.Status != model.ExternalAuthTransactionPending {
		t.Fatalf("pending transaction = %#v, %v", pending, err)
	}
	if pending.NonceCiphertext != "enc:v1:nonce" || pending.PKCEVerifierCiphertext != "enc:v1:verifier" {
		t.Fatalf("protected OIDC values were not loaded: %#v", pending)
	}
	completed, err := st.CompleteExternalAuthTransaction(ctx, requestID, state, code, "enc:v1:result", now.Add(2*time.Second))
	if err != nil || !completed {
		t.Fatalf("CompleteExternalAuthTransaction = %t, %v", completed, err)
	}
	var nonceCiphertext, verifierCiphertext string
	if err := st.db.QueryRowContext(ctx, `SELECT state_hash, nonce_ciphertext, pkce_verifier_ciphertext FROM external_auth_transactions`).Scan(&stateHash, &nonceCiphertext, &verifierCiphertext); err != nil {
		t.Fatalf("read completed transaction secrets: %v", err)
	}
	if stateHash != "" || nonceCiphertext != "" || verifierCiphertext != "" {
		t.Fatal("completed transaction retained callback-only secrets")
	}
	result, consumed, err := st.ConsumeExternalAuthTransaction(ctx, requestID, code, now.Add(3*time.Second))
	if err != nil || !consumed || result == nil || result.Status != model.ExternalAuthTransactionCompleted || result.ResultCiphertext != "enc:v1:result" {
		t.Fatalf("consume completed transaction = %#v, %t, %v", result, consumed, err)
	}
	var storedResult string
	if err := st.db.QueryRowContext(ctx, `SELECT result_ciphertext FROM external_auth_transactions`).Scan(&storedResult); err != nil {
		t.Fatalf("read consumed transaction result: %v", err)
	}
	if storedResult != "" {
		t.Fatal("consumed transaction retained its protected result")
	}
	if replay, consumed, err := st.ConsumeExternalAuthTransaction(ctx, requestID, "", now.Add(4*time.Second)); err != nil || consumed || replay != nil {
		t.Fatalf("replayed transaction = %#v, %t, %v", replay, consumed, err)
	}
}

func TestSAMLNameIDAndSessionIndexPersistAndSelectLogoutAccounts(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{Username: "saml-user", Email: "saml-user@example.test", PasswordHash: "unusable", Role: "user", Source: "saml:corp", ExternalID: "stable-user-id", SAMLNameID: "transient-name-id", SAMLSessionIndex: "user-session-index", Approved: true, CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	storedUser, err := st.GetUserByExternalIdentity(ctx, "saml:corp", "stable-user-id")
	if err != nil || storedUser == nil || storedUser.SAMLNameID != user.SAMLNameID || storedUser.SAMLSessionIndex != user.SAMLSessionIndex {
		t.Fatalf("stored SAML user = %+v, err=%v", storedUser, err)
	}
	admin := &model.Admin{Username: "saml-admin", Password: "unusable", Role: "admin", Enabled: true, Source: "saml:corp", ExternalID: "stable-admin-id", SAMLNameID: "transient-name-id", SAMLSessionIndex: "admin-session-index", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC()}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	storedAdmin, err := st.GetAdminByExternalIdentity(ctx, "saml:corp", "stable-admin-id")
	if err != nil || storedAdmin == nil || storedAdmin.SAMLNameID != admin.SAMLNameID || storedAdmin.SAMLSessionIndex != admin.SAMLSessionIndex {
		t.Fatalf("stored SAML admin = %+v, err=%v", storedAdmin, err)
	}
	accounts, err := st.SAMLIdentityAccounts(ctx, "saml:corp", "transient-name-id", "user-session-index")
	if err != nil || len(accounts) != 1 || accounts[0].Kind != "user" || accounts[0].ID != model.UserIDString(user.ID) {
		t.Fatalf("NameID/session-index match = %+v, err=%v", accounts, err)
	}
	accounts, err = st.SAMLIdentityAccounts(ctx, "saml:corp", "transient-name-id", "")
	if err != nil || len(accounts) != 2 {
		t.Fatalf("NameID-only match = %+v, err=%v", accounts, err)
	}
}

func TestSAMLLogoutRevokesOnlyMatchingSessionIndex(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	user := &model.User{Username: "slo-user", Email: "slo-user@example.test", PasswordHash: "unusable", Role: "user", Approved: true, CreatedAt: now, UpdatedAt: now}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ id, index string }{{"slo-session-one", "index-one"}, {"slo-session-two", "index-two"}} {
		session := &model.Session{ID: item.id, UserID: model.UserIDString(user.ID), SAMLProvider: "corp", SAMLNameID: "user-name-id", SAMLSessionIndex: item.index, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
		if err := st.CreateSession(ctx, session); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteUserSAMLSession(ctx, "corp", "user-name-id", "index-one"); err != nil {
		t.Fatal(err)
	}
	if session, err := st.GetSession(ctx, "slo-session-one"); err != nil || session != nil {
		t.Fatalf("matched SAML session remains: session=%+v err=%v", session, err)
	}
	if session, err := st.GetSession(ctx, "slo-session-two"); err != nil || session == nil || session.SAMLSessionIndex != "index-two" {
		t.Fatalf("unmatched SAML session was changed: session=%+v err=%v", session, err)
	}
}

func TestExternalAuthTransactionRejectsStateCodeAndExpiryReplay(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	requestID := externalAuthTestSecret(11)
	state := externalAuthTestSecret(12)
	wrongState := externalAuthTestSecret(13)
	code := externalAuthTestSecret(14)
	wrongCode := externalAuthTestSecret(15)
	transaction := &model.ExternalAuthTransaction{
		RequestID: requestID, ProviderKind: "oidc", ProviderName: "corp", State: state,
		NonceCiphertext: "enc:v1:nonce", PKCEVerifierCiphertext: "enc:v1:verifier",
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if completed, err := st.CompleteExternalAuthTransaction(ctx, requestID, wrongState, code, "enc:v1:result", now.Add(time.Second)); err != nil || completed {
		t.Fatalf("state mismatch completed transaction = %t, %v", completed, err)
	}
	if failed, err := st.FailExternalAuthTransaction(ctx, requestID, now.Add(2*time.Second)); err != nil || !failed {
		t.Fatalf("FailExternalAuthTransaction = %t, %v", failed, err)
	}
	if got, err := st.GetExternalAuthTransaction(ctx, requestID, now.Add(3*time.Second)); err != nil || got != nil {
		t.Fatalf("failed transaction remained available: %#v, %v", got, err)
	}

	requestID = externalAuthTestSecret(21)
	transaction.RequestID = requestID
	transaction.State = state
	transaction.CreatedAt = now
	transaction.ExpiresAt = now.Add(5 * time.Minute)
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if completed, err := st.CompleteExternalAuthTransaction(ctx, requestID, state, code, "enc:v1:result", now.Add(time.Second)); err != nil || !completed {
		t.Fatalf("complete before code mismatch = %t, %v", completed, err)
	}
	if got, consumed, err := st.ConsumeExternalAuthTransaction(ctx, requestID, wrongCode, now.Add(2*time.Second)); err != nil || consumed || got != nil {
		t.Fatalf("wrong code result = %#v, %t, %v", got, consumed, err)
	}
	if got, err := st.GetExternalAuthTransaction(ctx, requestID, now.Add(3*time.Second)); err != nil || got != nil {
		t.Fatalf("wrong code did not end the transaction: %#v, %v", got, err)
	}

	requestID = externalAuthTestSecret(31)
	transaction.RequestID = requestID
	transaction.CreatedAt = now
	transaction.ExpiresAt = now.Add(5 * time.Minute)
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if got, err := st.GetExternalAuthTransaction(ctx, requestID, now.Add(5*time.Minute)); err != nil || got != nil {
		t.Fatalf("expired transaction was returned: %#v, %v", got, err)
	}
	if err := st.DeleteExpiredExternalAuthTransactions(ctx, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("DeleteExpiredExternalAuthTransactions: %v", err)
	}
}

func TestExternalAuthTransactionConcurrentConsumptionIsOneTime(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	requestID := externalAuthTestSecret(41)
	state := externalAuthTestSecret(42)
	code := externalAuthTestSecret(43)
	transaction := &model.ExternalAuthTransaction{
		RequestID: requestID, ProviderKind: "saml", ProviderName: "corp", State: state,
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute),
	}
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err != nil {
		t.Fatal(err)
	}
	if completed, err := st.CompleteExternalAuthTransaction(ctx, requestID, state, code, "enc:v1:result", now.Add(time.Second)); err != nil || !completed {
		t.Fatalf("CompleteExternalAuthTransaction = %t, %v", completed, err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, consumed, err := st.ConsumeExternalAuthTransaction(ctx, requestID, "", now.Add(2*time.Second))
			if err != nil {
				t.Errorf("ConsumeExternalAuthTransaction: %v", err)
				return
			}
			if consumed {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("successful concurrent consumes = %d, want 1", successes)
	}
}

func TestExternalAuthTransactionRejectsLongExpiryAndInvalidRequestID(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	transaction := &model.ExternalAuthTransaction{
		RequestID: "not-a-random-request-id", ProviderKind: "saml", ProviderName: "corp",
		CreatedAt: now, ExpiresAt: now.Add(6 * time.Minute),
	}
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err == nil {
		t.Fatal("transaction with malformed request ID and long expiry was accepted")
	}
	transaction.RequestID = externalAuthTestSecret(51)
	if err := st.CreateExternalAuthTransaction(ctx, transaction); err == nil {
		t.Fatal("transaction exceeding the five-minute limit was accepted")
	}
}

func externalAuthTestSecret(seed byte) string {
	value := make([]byte, 32)
	for index := range value {
		value[index] = seed + byte(index)
	}
	return base64.RawURLEncoding.EncodeToString(value)
}

// ---- Admin tests ---------------------------------------------------------

func TestCreateAdmin(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &model.Admin{
		Username: "superadmin",
		Password: "hashed",
		Role:     "admin",
		Enabled:  true,
	}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	if admin.ID == 0 {
		t.Error("CreateAdmin should set the admin ID from auto-increment")
	}
}

func TestGetAdminByEmail(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	want := &model.Admin{Username: "mail-admin", Email: "mail-admin@example.test", Password: "hashed", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetAdminByEmail(ctx, "MAIL-ADMIN@example.test")
	if err != nil || got == nil || got.Username != want.Username || got.Email != want.Email {
		t.Fatalf("GetAdminByEmail = %#v, %v", got, err)
	}
	missing, err := st.GetAdminByEmail(ctx, "missing@example.test")
	if err != nil || missing != nil {
		t.Fatalf("missing admin = %#v, %v", missing, err)
	}
}

func TestGetPrimaryAdminReturnsCompleteEnabledPrimary(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	primary := &model.Admin{Username: "primary-admin", Email: "primary@example.test", Password: "hashed", Role: "primary", Enabled: true}
	if err := st.CreateAdmin(ctx, primary); err != nil {
		t.Fatal(err)
	}
	disabled := &model.Admin{Username: "disabled-primary", Password: "hashed", Role: "primary", Enabled: false}
	if err := st.CreateAdmin(ctx, disabled); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetPrimaryAdmin(ctx)
	if err != nil || got == nil {
		t.Fatalf("GetPrimaryAdmin = %#v, %v", got, err)
	}
	if got.ID != primary.ID || got.Username != primary.Username || got.Email != primary.Email || !got.Enabled {
		t.Fatalf("GetPrimaryAdmin returned incomplete or ineligible account: %#v", got)
	}
}

func TestGetAdminByUsernameHandlesNullColumns(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	admin := &model.Admin{
		Username: "bugadmin",
		Password: "hashed",
		Role:     "admin",
		Enabled:  true,
	}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}

	got, err := st.GetAdminByUsername(ctx, "bugadmin")
	if err != nil || got == nil || got.ID != admin.ID || got.Username != admin.Username {
		t.Fatalf("GetAdminByUsername = %#v, %v", got, err)
	}
}

func TestGetAdminByUsername_NotFound(t *testing.T) {
	st := newTestStore(t)
	got, err := st.GetAdminByUsername(context.Background(), "nobody")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil, got %+v", got)
	}
}

func TestGetAdminByAPITokenHash(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	admin := &model.Admin{Username: "tokenadmin", Password: "hash", Role: "primary", Enabled: true, APITokenHash: "sha256-token-digest"}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetAdminByAPITokenHash(ctx, "sha256-token-digest")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != admin.ID || !got.Enabled {
		t.Fatalf("admin lookup = %#v, want enabled admin id %d", got, admin.ID)
	}
	missing, err := st.GetAdminByAPITokenHash(ctx, "not-found")
	if err != nil || missing != nil {
		t.Fatalf("missing token lookup = (%#v, %v), want (nil, nil)", missing, err)
	}
}

func TestAdminAPITokenIsHashedRevocableAndBoundToEnabledOwner(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	account := &model.Admin{Username: "api-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, account); err != nil {
		t.Fatal(err)
	}
	secret := "adm_0123456789abcdefghijklmnopqrstuv"
	expires := time.Now().UTC().Add(24 * time.Hour)
	token := &model.APIToken{ID: "admin-login-token", UserID: fmt.Sprint(account.ID), Token: tokenHash(secret), TokenPrefix: secret[:8], Name: "login-1234abcd", Scope: "global", ExpiresAt: &expires, CreatedAt: time.Now().UTC()}
	if err := st.CreateAdminAPIToken(ctx, token); err != nil {
		t.Fatalf("create admin API token: %v", err)
	}
	got, owner, err := st.GetAdminAPITokenByToken(ctx, secret)
	if err != nil || got == nil || owner == nil || owner.ID != account.ID || got.Name != token.Name || got.Scope != "global" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("admin token lookup = (%#v, %#v, %v)", got, owner, err)
	}
	if got.Token != tokenHash(secret) {
		t.Fatalf("stored token hash = %q, want a one-way digest", got.Token)
	}
	listed, err := st.ListAdminAPITokens(ctx)
	if err != nil || len(listed) != 1 || listed[0].ID != token.ID {
		t.Fatalf("listed admin API tokens = (%#v, %v)", listed, err)
	}
	rotatedSecret := "adm_abcdefghijklmnopqrstuvwxyz012345"
	rotatedAt := time.Now().UTC()
	rotated, err := st.RotateAdminAPIToken(ctx, token.ID, tokenHash(rotatedSecret), rotatedSecret[:8], rotatedSecret[len(rotatedSecret)-4:], rotatedAt)
	if err != nil || !rotated {
		t.Fatalf("rotate admin API token = (%t, %v)", rotated, err)
	}
	if old, _, err := st.GetAdminAPITokenByToken(ctx, secret); err != nil || old != nil {
		t.Fatalf("old admin token lookup = (%#v, %v), want revoked", old, err)
	}
	got, owner, err = st.GetAdminAPITokenByToken(ctx, rotatedSecret)
	if err != nil || got == nil || owner == nil || !got.CreatedAt.Equal(rotatedAt) {
		t.Fatalf("rotated token lookup = (%#v, %#v, %v)", got, owner, err)
	}
	if err := st.DeleteAdminAPIToken(ctx, token.ID); err != nil {
		t.Fatalf("revoke admin API token: %v", err)
	}
	got, owner, err = st.GetAdminAPITokenByToken(ctx, rotatedSecret)
	if err != nil || got != nil || owner != nil {
		t.Fatalf("revoked token lookup = (%#v, %#v, %v), want no token", got, owner, err)
	}
}

func TestPasswordResetTokenIsHashedSingleUseAndAtomic(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	user := &model.User{ID: 0, Username: "resetuser", Email: "reset@example.org", PasswordHash: "old-hash"}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := st.CreatePasswordResetToken(ctx, model.UserIDString(user.ID), "only-the-token-hash", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	valid, err := st.PasswordResetTokenValid(ctx, "only-the-token-hash", now)
	if err != nil || !valid {
		t.Fatalf("PasswordResetTokenValid = (%v, %v), want (true, nil)", valid, err)
	}
	updated, err := st.CompletePasswordReset(ctx, "only-the-token-hash", now, "new-hash")
	if err != nil || !updated {
		t.Fatalf("CompletePasswordReset = (%v, %v), want (true, nil)", updated, err)
	}
	stored, err := st.GetUser(ctx, model.UserIDString(user.ID))
	if err != nil || stored.PasswordHash != "new-hash" || stored.PasswordChangedAt == nil || !stored.PasswordChangedAt.Equal(now) || stored.MustChangePassword {
		t.Fatalf("stored password hash = %q, err=%v", stored.PasswordHash, err)
	}
	updated, err = st.CompletePasswordReset(ctx, "only-the-token-hash", now, "another-hash")
	if err != nil || updated {
		t.Fatalf("reused token result = (%v, %v), want (false, nil)", updated, err)
	}
	valid, err = st.PasswordResetTokenValid(ctx, "only-the-token-hash", now)
	if err != nil || valid {
		t.Fatalf("consumed PasswordResetTokenValid = (%v, %v), want (false, nil)", valid, err)
	}
}

func TestCountAdmins(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	n0, err := st.CountAdmins(ctx)
	if err != nil {
		t.Fatalf("CountAdmins: %v", err)
	}
	if n0 != 0 {
		t.Errorf("initial count = %d, want 0", n0)
	}

	if err := st.CreateAdmin(ctx, &model.Admin{Username: "admin1", Password: "h", Role: "admin", Enabled: true}); err != nil {
		t.Fatalf("CreateAdmin: %v", err)
	}
	n1, err := st.CountAdmins(ctx)
	if err != nil {
		t.Fatalf("CountAdmins after insert: %v", err)
	}
	if n1 != 1 {
		t.Errorf("count after insert = %d, want 1", n1)
	}
}

func TestSetGetSetupComplete(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	initial, err := st.GetSetupComplete(ctx)
	if err != nil {
		t.Fatalf("GetSetupComplete: %v", err)
	}
	// Default should be false (not set up yet).
	if initial {
		t.Error("initial setup should not be complete")
	}

	if err := st.SetSetupComplete(ctx, true); err != nil {
		t.Fatalf("SetSetupComplete: %v", err)
	}
	after, _ := st.GetSetupComplete(ctx)
	if !after {
		t.Error("setup should be complete after SetSetupComplete(true)")
	}
}

// ---- UpdateUser test ----------------------------------------------------

func TestUpdateUser(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "oldname", Email: "old@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	u.Username = "newname"
	changedAt := time.Now().UTC().Truncate(time.Second)
	u.PasswordChangedAt = &changedAt
	u.MustChangePassword = true
	if err := st.UpdateUser(ctx, u); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	got, _ := st.GetUser(ctx, model.UserIDString(u.ID))
	if got == nil || got.Username != "newname" || !got.MustChangePassword || got.PasswordChangedAt == nil || !got.PasswordChangedAt.Equal(changedAt) {
		t.Errorf("user after update = %+v, want updated name and password state", got)
	}
}

// ---- Device CRUD tests ---------------------------------------------------

func TestCreateGetDevice(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "grace", Email: "grace@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	d := &model.Device{ID: "dev-1", UserID: "u11", Name: "Laptop", LastSeen: time.Now()}
	if err := st.CreateDevice(ctx, d); err != nil {
		t.Fatalf("CreateDevice: %v", err)
	}

	got, err := st.GetDevice(ctx, "dev-1")
	if err != nil {
		t.Fatalf("GetDevice: %v", err)
	}
	if got == nil || got.Name != "Laptop" {
		t.Errorf("expected device Laptop, got %+v", got)
	}
}

func TestGetUserDevices(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "henry", Email: "henry@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	for i, name := range []string{"Phone", "Tablet"} {
		if err := st.CreateDevice(ctx, &model.Device{
			ID:       "dev-" + name,
			UserID:   "u12",
			Name:     name,
			LastSeen: time.Now().Add(time.Duration(i) * time.Hour),
		}); err != nil {
			t.Fatal(err)
		}
	}

	devices, err := st.GetUserDevices(ctx, "u12")
	if err != nil {
		t.Fatalf("GetUserDevices: %v", err)
	}
	if len(devices) != 2 {
		t.Errorf("expected 2 devices, got %d", len(devices))
	}
}

func TestDeleteDevice(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "ida", Email: "ida@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateDevice(ctx, &model.Device{ID: "dev-del", UserID: "u13", Name: "Old"}); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteDevice(ctx, "dev-del"); err != nil {
		t.Fatalf("DeleteDevice: %v", err)
	}
	got, _ := st.GetDevice(ctx, "dev-del")
	if got != nil {
		t.Error("device should be gone after delete")
	}
}

// ---- APIToken CRUD tests ------------------------------------------------

func TestCreateGetAPIToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "jack", Email: "jack@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	expiresAt := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	tok := &model.APIToken{ID: "tok-1", UserID: "u14", Token: tokenHash("usr_abc123"), TokenPrefix: "usr_abc", Name: "Test Token", Scope: "read-write", ExpiresAt: &expiresAt}
	if err := st.CreateAPIToken(ctx, tok); err != nil {
		t.Fatalf("CreateAPIToken: %v", err)
	}

	got, err := st.GetAPIToken(ctx, tok.ID)
	if err != nil {
		t.Fatalf("GetAPIToken: %v", err)
	}
	if got == nil || got.Name != "Test Token" || got.Scope != "read-write" || got.ExpiresAt == nil || !got.ExpiresAt.Equal(expiresAt) {
		t.Errorf("expected token 'Test Token', got %+v", got)
	}
}

func TestGetAPITokenByToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "kate", Email: "kate@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAPIToken(ctx, &model.APIToken{ID: "tok-2", UserID: "u15", Token: tokenHash("usr_xyz999"), TokenPrefix: "usr_xyz", Name: "K"}); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetAPITokenByToken(ctx, "usr_xyz999")
	if err != nil {
		t.Fatalf("GetAPITokenByToken: %v", err)
	}
	if got == nil || got.Name != "K" {
		t.Errorf("expected migrated token K, got %+v", got)
	}
}

func TestMigrateLegacyAPITokensHashesSecrets(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE name='unified_api_tokens'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `DROP TABLE IF EXISTS api_tokens`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TABLE api_tokens (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, token TEXT NOT NULL, name TEXT, last_used TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO api_tokens (id, user_id, token, name) VALUES ('legacy-id', 'legacy-user', 'key_legacysecret', 'legacy')`); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateAPITokenStorage(); err != nil {
		t.Fatalf("migrate legacy tokens: %v", err)
	}
	if err := st.migrateUnifiedTokenStore(); err != nil {
		t.Fatalf("migrate legacy tokens into unified storage: %v", err)
	}
	got, err := st.GetAPITokenByToken(ctx, "key_legacysecret")
	if err != nil || got == nil || got.ID == "" {
		t.Fatalf("legacy token lookup = %#v, %v", got, err)
	}
	var raw string
	if err := st.db.QueryRowContext(ctx, `SELECT token_hash FROM tokens WHERE id = ? AND owner_type='user'`, got.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw == "key_legacysecret" || raw != tokenHash("key_legacysecret") {
		t.Fatalf("migrated token value = %q, expected SHA-256", raw)
	}
}

func TestMigrateLegacySessionsHashesSecrets(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE name = 'session_token_hashes'`); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateUser(ctx, &model.User{ID: 0, Username: "legacy-user", Email: "legacy@example.com", PasswordHash: "hash"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO sessions (id, user_id, data, expires_at) VALUES ('legacy-session', 'u', '{}', ? )`, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateSessionStorage(); err != nil {
		t.Fatalf("migrate legacy sessions: %v", err)
	}
	var stored string
	if err := st.db.QueryRowContext(ctx, `SELECT id FROM sessions WHERE user_id = 'u'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != tokenHash("legacy-session") {
		t.Fatalf("migrated session ID = %q, expected SHA-256", stored)
	}
}

func TestGetUserAPITokens(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "leo", Email: "leo@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAPIToken(ctx, &model.APIToken{ID: "t1", UserID: "u16", Token: tokenHash("usr_1"), TokenPrefix: "usr_1", Name: "A"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAPIToken(ctx, &model.APIToken{ID: "t2", UserID: "u16", Token: tokenHash("usr_2"), TokenPrefix: "usr_2", Name: "B"}); err != nil {
		t.Fatal(err)
	}

	tokens, err := st.GetUserAPITokens(ctx, "u16")
	if err != nil {
		t.Fatalf("GetUserAPITokens: %v", err)
	}
	if len(tokens) != 2 {
		t.Errorf("expected 2 tokens, got %d", len(tokens))
	}
}

func TestUnifiedAPITokensSupportAllOwnerTypesAndLifecycle(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	orgExpiry := now.Add(72 * time.Hour)
	for _, token := range []*model.APIToken{
		{ID: "unified-admin", OwnerType: "admin", OwnerID: "7", Token: tokenHash("adm_unified_admin"), TokenPrefix: "adm_uni", Name: "operator", Scope: "global", CreatedAt: now},
		{ID: "unified-user", OwnerType: "user", OwnerID: "11", Token: tokenHash("usr_unified_user"), TokenPrefix: "usr_uni", Name: "laptop", Scope: "read-write", CreatedAt: now},
		{ID: "unified-org", OwnerType: "org", OwnerID: "23", Token: tokenHash("org_unified_org"), TokenPrefix: "org_uni", TokenLast4: "_org", Name: "automation", Scope: "read", ExpiresAt: &orgExpiry, CreatedAt: now},
	} {
		if err := st.CreateOwnedAPIToken(ctx, token); err != nil {
			t.Fatalf("create %s token: %v", token.OwnerType, err)
		}
	}
	all, err := st.ListOwnedAPITokens(ctx)
	if err != nil || len(all) != 3 {
		t.Fatalf("list all owner tokens = %d, %v; want 3", len(all), err)
	}
	orgTokens, err := st.GetOwnedAPITokens(ctx, "org", "23")
	if err != nil || len(orgTokens) != 1 || orgTokens[0].OwnerType != "org" || orgTokens[0].OwnerID != "23" {
		t.Fatalf("list org tokens = %#v, %v", orgTokens, err)
	}
	orgTokenID := orgTokens[0].ID
	rotatedHash := tokenHash("org_rotated_token")
	rotatedExpiry := now.Add(24 * time.Hour)
	rotated, err := st.RotateOwnedAPIToken(ctx, "org", "23", orgTokenID, rotatedHash, "org_rot", "ated", &rotatedExpiry, now.Add(time.Minute))
	if err != nil || !rotated {
		t.Fatalf("rotate org token = %t, %v", rotated, err)
	}
	if old, err := st.GetAPITokenByToken(ctx, "org_unified_org"); err != nil || old != nil {
		t.Fatalf("org token must not resolve as a user token: %#v, %v", old, err)
	}
	if old, err := st.GetOwnedAPIToken(ctx, orgTokenID); err != nil || old == nil || old.Token != rotatedHash || old.TokenPrefix != "org_rot" || old.ExpiresAt == nil || !old.ExpiresAt.Equal(rotatedExpiry) {
		t.Fatalf("rotated org token = %#v, %v", old, err)
	}
	revoked, err := st.DeleteOwnedAPIToken(ctx, "org", "23", orgTokenID)
	if err != nil || !revoked {
		t.Fatalf("revoke org token = %t, %v", revoked, err)
	}
	expires := now.Add(-time.Minute)
	expiredToken := &model.APIToken{ID: "unified-expired", OwnerType: "user", OwnerID: "11", Token: tokenHash("usr_expired"), TokenPrefix: "usr_exp", Name: "expired", ExpiresAt: &expires, CreatedAt: now.Add(-time.Hour)}
	if err := st.CreateOwnedAPIToken(ctx, expiredToken); err != nil {
		t.Fatalf("create expired token: %v", err)
	}
	if err := st.DeleteExpiredAPITokens(ctx, now); err != nil {
		t.Fatalf("delete expired tokens: %v", err)
	}
	if expired, err := st.GetOwnedAPIToken(ctx, expiredToken.ID); err != nil || expired != nil {
		t.Fatalf("expired token after cleanup = %#v, %v", expired, err)
	}
}

func TestUnifiedLoginTokensRemainIndependentAndNamedUniquely(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	first := &model.APIToken{ID: "login-first", OwnerType: "user", OwnerID: "12", Name: "login-1234abcd", Token: tokenHash("usr_login_first"), TokenPrefix: "usr_log", Scope: "read-write", CreatedAt: now}
	second := &model.APIToken{ID: "login-second", OwnerType: "user", OwnerID: "12", Name: "login-5678abcd", Token: tokenHash("usr_login_second"), TokenPrefix: "usr_log", Scope: "read-write", CreatedAt: now.Add(time.Second)}
	if err := st.CreateLoginAPIToken(ctx, first); err != nil {
		t.Fatalf("create first login token: %v", err)
	}
	if err := st.CreateLoginAPIToken(ctx, second); err != nil {
		t.Fatalf("create concurrent login token: %v", err)
	}
	if old, err := st.GetAPITokenByToken(ctx, "usr_login_first"); err != nil || old == nil || old.Name != first.Name {
		t.Fatalf("first login token lookup = %#v, %v; want active", old, err)
	}
	if current, err := st.GetAPITokenByToken(ctx, "usr_login_second"); err != nil || current == nil || current.ID != second.ID || current.Name != second.Name {
		t.Fatalf("current login token = %#v, %v", current, err)
	}
	userTokens, err := st.GetOwnedAPITokens(ctx, "user", "12")
	if err != nil || len(userTokens) != 2 {
		t.Fatalf("user login token inventory = %#v, %v; want both rows", userTokens, err)
	}
	admin := &model.Admin{Username: "login-token-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	adminID := fmt.Sprint(admin.ID)
	adminFirst := &model.APIToken{ID: "admin-login-first", OwnerType: "admin", OwnerID: adminID, Name: "login-1111abcd", Token: tokenHash("adm_login_first"), TokenPrefix: "adm_log", Scope: "global", CreatedAt: now}
	adminSecond := &model.APIToken{ID: "admin-login-second", OwnerType: "admin", OwnerID: adminID, Name: "login-2222abcd", Token: tokenHash("adm_login_second"), TokenPrefix: "adm_log", Scope: "global", CreatedAt: now.Add(time.Second)}
	if err := st.CreateLoginAPIToken(ctx, adminFirst); err != nil {
		t.Fatalf("create first admin login token: %v", err)
	}
	if err := st.CreateLoginAPIToken(ctx, adminSecond); err != nil {
		t.Fatalf("create concurrent admin login token: %v", err)
	}
	if old, _, err := st.GetAdminAPITokenByToken(ctx, "adm_login_first"); err != nil || old == nil || old.Name != adminFirst.Name {
		t.Fatalf("first admin login token lookup = %#v, %v; want active", old, err)
	}
	if current, owner, err := st.GetAdminAPITokenByToken(ctx, "adm_login_second"); err != nil || current == nil || current.ID != adminSecond.ID || current.Name != adminSecond.Name || owner == nil || owner.ID != admin.ID {
		t.Fatalf("current admin login token = %#v, %#v, %v", current, owner, err)
	}
}

func TestMigrateLegacyTokenTablesIntoUnifiedTokens(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	if _, err := st.db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE name='unified_api_tokens'`); err != nil {
		t.Fatal(err)
	}
	admin := &model.Admin{Username: "unified-migration-admin", Password: "hash", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TABLE api_tokens(id TEXT PRIMARY KEY,user_id INTEGER NOT NULL,token_hash TEXT UNIQUE NOT NULL,token_prefix TEXT NOT NULL,name TEXT,scope TEXT NOT NULL DEFAULT 'global',expires_at TIMESTAMP,last_used TIMESTAMP,created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `CREATE TABLE admin_api_tokens(id TEXT PRIMARY KEY,admin_id INTEGER NOT NULL,token_hash TEXT UNIQUE NOT NULL,token_prefix TEXT NOT NULL,name TEXT NOT NULL,scope TEXT NOT NULL,expires_at TIMESTAMP,last_used TIMESTAMP,created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO api_tokens(id,user_id,token_hash,token_prefix,name,scope) VALUES('legacy-user-token',31,?,'usr_old','old user','read')`, tokenHash("usr_old_token")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO admin_api_tokens(id,admin_id,token_hash,token_prefix,name,scope) VALUES('legacy-admin-token',?,?,'adm_old','old admin','global')`, admin.ID, tokenHash("adm_old_token")); err != nil {
		t.Fatal(err)
	}
	if err := st.migrateUnifiedTokenStore(); err != nil {
		t.Fatalf("migrate unified tokens: %v", err)
	}
	userToken, err := st.GetAPITokenByToken(ctx, "usr_old_token")
	if err != nil || userToken == nil || userToken.OwnerType != "user" || userToken.OwnerID != "31" {
		t.Fatalf("migrated user token = %#v, %v", userToken, err)
	}
	adminToken, owner, err := st.GetAdminAPITokenByToken(ctx, "adm_old_token")
	if err != nil || adminToken == nil || owner == nil || owner.ID != admin.ID || adminToken.OwnerType != "admin" {
		t.Fatalf("migrated admin token = %#v, %#v, %v", adminToken, owner, err)
	}
	var tables int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='tokens'`).Scan(&tables); err != nil || tables != 1 {
		t.Fatalf("unified tokens table count = %d, %v", tables, err)
	}
}

func TestDeleteAPIToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "mia", Email: "mia@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	token := &model.APIToken{ID: "tok-del", UserID: "u17", Token: "key_del"}
	if err := st.CreateAPIToken(ctx, token); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteAPIToken(ctx, token.ID); err != nil {
		t.Fatalf("DeleteAPIToken: %v", err)
	}
	got, _ := st.GetAPIToken(ctx, token.ID)
	if got != nil {
		t.Error("token should be gone after delete")
	}
}

// ---- AdminSession tests -------------------------------------------------

func TestCreateGetAdminSession(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	sess := &model.AdminSession{
		ID:        "asess-1",
		AdminID:   a.ID,
		IPAddress: "127.0.0.1",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := st.CreateAdminSession(ctx, sess); err != nil {
		t.Fatalf("CreateAdminSession: %v", err)
	}

	got, err := st.GetAdminSession(ctx, "asess-1")
	if err != nil {
		t.Fatalf("GetAdminSession: %v", err)
	}
	if got == nil || got.IPAddress != "127.0.0.1" {
		t.Errorf("expected session, got %+v", got)
	}
}

func TestDeleteAdminSession(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin2", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	sess := &model.AdminSession{
		ID:        "asess-del",
		AdminID:   a.ID,
		IPAddress: "10.0.0.1",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := st.CreateAdminSession(ctx, sess); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteAdminSession(ctx, "asess-del"); err != nil {
		t.Fatalf("DeleteAdminSession: %v", err)
	}
	got, _ := st.GetAdminSession(ctx, "asess-del")
	if got != nil {
		t.Error("admin session should be gone after delete")
	}
}

func TestDeleteExpiredAdminSessions(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin3", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	sess := &model.AdminSession{
		ID:        "asess-exp",
		AdminID:   a.ID,
		IPAddress: "10.0.0.2",
		ExpiresAt: time.Now().Add(-time.Hour), // already expired
	}
	if err := st.CreateAdminSession(ctx, sess); err != nil {
		t.Fatal(err)
	}

	if err := st.DeleteExpiredAdminSessions(ctx); err != nil {
		t.Fatalf("DeleteExpiredAdminSessions: %v", err)
	}
	got, _ := st.GetAdminSession(ctx, "asess-exp")
	if got != nil {
		t.Error("expired admin session should have been deleted")
	}
}

func TestUpdateAdminSessionActivity(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin4", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	sess := &model.AdminSession{
		ID:        "asess-act",
		AdminID:   a.ID,
		IPAddress: "10.0.0.3",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := st.CreateAdminSession(ctx, sess); err != nil {
		t.Fatal(err)
	}

	// Should not error.
	if err := st.UpdateAdminSessionActivity(ctx, "asess-act"); err != nil {
		t.Fatalf("UpdateAdminSessionActivity: %v", err)
	}
}

// ---- UpdateAdminFailedAttempts / LockAdmin tests --------------------------

func TestUpdateAdminFailedAttempts(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin5", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	if err := st.UpdateAdminFailedAttempts(ctx, a.ID, 3); err != nil {
		t.Fatalf("UpdateAdminFailedAttempts: %v", err)
	}
}

func TestLockAdmin(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	a := &model.Admin{Username: "sadmin6", Password: "h", Role: "admin", Enabled: true}
	if err := st.CreateAdmin(ctx, a); err != nil {
		t.Fatal(err)
	}

	lockUntil := time.Now().Add(15 * time.Minute)
	if err := st.LockAdmin(ctx, a.ID, lockUntil); err != nil {
		t.Fatalf("LockAdmin: %v", err)
	}
}

// ---- UpdateSpeedTest tests ----------------------------------------------

func TestUpdateSpeedTest(t *testing.T) {
	// UpdateSpeedTest only updates share_code and share_views (not download speed etc).
	st := newTestStore(t)
	ctx := context.Background()

	test := &model.SpeedTest{
		ID:           "t-upd",
		Timestamp:    time.Now(),
		DownloadMbps: 50.0,
		ClientIPHash: "h",
		ShareCode:    "OLD",
	}
	if err := st.CreateSpeedTest(ctx, test); err != nil {
		t.Fatal(err)
	}
	test.ShareCode = "NEW"
	test.ShareViews = 5

	if err := st.UpdateSpeedTest(ctx, test); err != nil {
		t.Fatalf("UpdateSpeedTest: %v", err)
	}
	got, _ := st.GetSpeedTestByShareCode(ctx, "NEW")
	if got == nil {
		t.Error("expected to find test by updated share code 'NEW'")
	}
}

// ---- GetDeviceSpeedTests tests ------------------------------------------

func TestGetDeviceSpeedTests(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	tests, err := st.GetDeviceSpeedTests(ctx, "nonexistent", 10, 0)
	if err != nil {
		t.Fatalf("GetDeviceSpeedTests: %v", err)
	}
	_ = tests // may be nil for empty result
}

// ---- UpdateAPIToken test ------------------------------------------------

func TestUpdateAPIToken(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()

	u := &model.User{ID: 0, Username: "nina", Email: "nina@x.com", PasswordHash: "h"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	tok := &model.APIToken{ID: "tok-upd", UserID: "u18", Token: "key_upd", Name: "Original"}
	if err := st.CreateAPIToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	tok.Name = "Updated"
	if err := st.UpdateAPIToken(ctx, tok); err != nil {
		t.Fatalf("UpdateAPIToken: %v", err)
	}
}

// ---- Close test ---------------------------------------------------------

func TestClose(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestSecurityReportPersistenceStatusAndRetention(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	credit := "researcher"
	report := SecurityReportRecord{
		TrackingID: "sec_0123456789abcdef", IDWindow: 10, Severity: "high", Component: "API", Status: "received",
		BodyEnc: []byte{1, 2, 3}, BodyAlg: "aes-256-gcm", ContactEnc: []byte{4, 5, 6}, CreditPreference: "handle",
		CreditName: &credit, TokenHash: "token-hash", CreatedAt: now, UpdatedAt: now,
	}
	if err := st.CreateSecurityReport(ctx, report); err != nil {
		t.Fatalf("create security report: %v", err)
	}
	stored, err := st.GetSecurityReport(ctx, report.TrackingID)
	if err != nil || stored == nil || string(stored.BodyEnc) != string(report.BodyEnc) || stored.Component != report.Component {
		t.Fatalf("get security report: %#v, %v", stored, err)
	}
	if _, err := st.ConsumeSecurityStatusToken(ctx, report.TrackingID, report.TokenHash, now.Format("2006-01-02")); err != nil {
		t.Fatalf("consume report status token: %v", err)
	}
	if repeated, err := st.ConsumeSecurityStatusToken(ctx, report.TrackingID, report.TokenHash, now.Format("2006-01-02")); err != nil || repeated != nil {
		t.Fatalf("same-day status token reuse: %#v, %v", repeated, err)
	}
	record := *stored
	record.Status = "disclosed"
	record.Severity = "critical"
	closed := now.Add(time.Minute)
	record.ClosedAt = &closed
	record.UpdatedAt = closed
	if err := st.UpdateSecurityReport(ctx, record, "received"); err != nil {
		t.Fatalf("update security report: %v", err)
	}
	var thanksCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?`, report.TrackingID).Scan(&thanksCount); err != nil || thanksCount != 1 {
		t.Fatalf("security thanks row count = %d, %v", thanksCount, err)
	}
	if err := st.UpdateSecurityReport(ctx, record, "received"); err != nil {
		t.Fatalf("idempotent report update: %v", err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?`, report.TrackingID).Scan(&thanksCount); err != nil || thanksCount != 1 {
		t.Fatalf("duplicate security thanks row count = %d, %v", thanksCount, err)
	}
	deleted, err := st.CleanupSecurityReports(ctx, now.Add(time.Hour))
	if err != nil || deleted != 1 {
		t.Fatalf("cleanup removed %d reports, %v", deleted, err)
	}
	var preserved int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE tracking_id = ?`, report.TrackingID).Scan(&preserved); err != nil || preserved != 1 {
		t.Fatalf("cleanup should preserve hall-of-fame entry: %d, %v", preserved, err)
	}
	thanks, err := st.ListSecurityThanks(ctx)
	if err != nil || len(thanks) != 1 || thanks[0].Credit != "researcher" || thanks[0].Severity != "critical" {
		t.Fatalf("list security thanks: %#v, %v", thanks, err)
	}
	if thanks[0].Handle != "researcher" || !thanks[0].Visible || thanks[0].TrackingID != report.TrackingID {
		t.Fatalf("disclosed handle metadata was not preserved: %#v", thanks[0])
	}
	all, err := st.ListSecurityThanksAdmin(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("list admin security thanks: %#v, %v", all, err)
	}
	all[0].Credit, all[0].Handle, all[0].Visible = "Updated credit", "@updated", false
	if err := st.UpdateSecurityThanks(ctx, all[0]); err != nil {
		t.Fatalf("update admin security thanks: %v", err)
	}
	public, err := st.ListSecurityThanks(ctx)
	if err != nil || len(public) != 0 {
		t.Fatalf("hidden acknowledgment appeared publicly: %#v, %v", public, err)
	}
	all, err = st.ListSecurityThanksAdmin(ctx)
	if err != nil || len(all) != 1 || all[0].Credit != "Updated credit" || all[0].Handle != "@updated" || all[0].Visible {
		t.Fatalf("admin acknowledgment update was not persisted: %#v, %v", all, err)
	}
}

func TestGetOrCreateInstallationSecretPersistsValidBase64Secret(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	first, err := st.GetOrCreateInstallationSecret(ctx)
	if err != nil || len(first) != 32 {
		t.Fatalf("create installation secret length=%d err=%v", len(first), err)
	}
	second, err := st.GetOrCreateInstallationSecret(ctx)
	if err != nil || string(first) != string(second) {
		t.Fatalf("installation secret did not persist: %x / %x err=%v", first, second, err)
	}
}

func TestConcurrentAppSecretCreationReturnsOneSharedValue(t *testing.T) {
	st := newTestStore(t)
	const callers = 16
	results := make(chan []byte, callers)
	errors := make(chan error, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	start := make(chan struct{})
	for range callers {
		go func() {
			ready.Done()
			<-start
			secret, err := st.GetOrCreateAppSecret(context.Background(), "installation_secret")
			if err != nil {
				errors <- err
				return
			}
			results <- secret
		}()
	}
	ready.Wait()
	close(start)
	var first []byte
	for range callers {
		select {
		case err := <-errors:
			t.Fatalf("concurrent app secret creation failed: %v", err)
		case secret := <-results:
			if len(secret) != 32 {
				t.Fatalf("secret length = %d, want 32", len(secret))
			}
			if first == nil {
				first = secret
				continue
			}
			if string(secret) != string(first) {
				t.Fatal("concurrent app secret creation returned different values")
			}
		}
	}
}

func TestExternalIdentityPersistenceAndLookup(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	lastSync := time.Date(2026, time.November, 27, 12, 30, 0, 0, time.UTC)
	user := &model.User{
		Username: "external-user", Email: "external@example.test", PasswordHash: "",
		Source: "oidc:example", ExternalID: "subject-123", Groups: []string{"users", "speedtest"}, LastSync: &lastSync,
		CreatedAt: lastSync,
	}
	if err := st.CreateUser(ctx, user); err != nil {
		t.Fatalf("create external user: %v", err)
	}
	loadedUser, err := st.GetUserByExternalIdentity(ctx, user.Source, user.ExternalID)
	if err != nil || loadedUser == nil {
		t.Fatalf("lookup external user = %#v, %v", loadedUser, err)
	}
	if loadedUser.ID != user.ID || loadedUser.ExternalID != user.ExternalID || loadedUser.Source != user.Source || len(loadedUser.Groups) != 2 || loadedUser.LastSync == nil || !loadedUser.LastSync.Equal(lastSync) {
		t.Fatalf("external user identity fields did not round trip: %#v", loadedUser)
	}
	duplicateUser := &model.User{Username: "another-external-user", Email: "another@example.test", Source: user.Source, ExternalID: user.ExternalID, CreatedAt: lastSync}
	if err := st.CreateUser(ctx, duplicateUser); err == nil {
		t.Fatal("duplicate user source and external ID was accepted")
	}

	admin := &model.Admin{
		Username: "external-admin", Password: "hash", Role: "admin", Enabled: true,
		Source: "ldap:example", ExternalID: "entry-456", Groups: []string{"operators"}, LastSync: &lastSync,
	}
	if err := st.CreateAdmin(ctx, admin); err != nil {
		t.Fatalf("create external admin: %v", err)
	}
	loadedAdmin, err := st.GetAdminByExternalIdentity(ctx, admin.Source, admin.ExternalID)
	if err != nil || loadedAdmin == nil {
		t.Fatalf("lookup external admin = %#v, %v", loadedAdmin, err)
	}
	if loadedAdmin.ID != admin.ID || loadedAdmin.ExternalID != admin.ExternalID || loadedAdmin.Source != admin.Source || len(loadedAdmin.Groups) != 1 || loadedAdmin.LastSync == nil || !loadedAdmin.LastSync.Equal(lastSync) {
		t.Fatalf("external admin identity fields did not round trip: %#v", loadedAdmin)
	}
	if err := st.UpdateAdminExternalSync(ctx, admin.ID, []string{"operators", "reviewers"}, lastSync.Add(time.Hour)); err != nil {
		t.Fatalf("update external admin sync: %v", err)
	}
	loadedAdmin, err = st.GetAdminByExternalIdentity(ctx, admin.Source, admin.ExternalID)
	if err != nil || loadedAdmin == nil || len(loadedAdmin.Groups) != 2 || loadedAdmin.LastSync == nil || !loadedAdmin.LastSync.Equal(lastSync.Add(time.Hour)) {
		t.Fatalf("updated external admin sync did not round trip: %#v, %v", loadedAdmin, err)
	}
	duplicateAdmin := &model.Admin{Username: "another-external-admin", Password: "hash", Role: "admin", Enabled: true, Source: admin.Source, ExternalID: admin.ExternalID}
	if err := st.CreateAdmin(ctx, duplicateAdmin); err == nil {
		t.Fatal("duplicate admin source and external ID was accepted")
	}
}

func TestExternalIdentityMigrationAddsLegacyAdminColumns(t *testing.T) {
	st := newTestStore(t)
	for _, statement := range []string{
		`DROP INDEX idx_admins_source_external_id`,
		`ALTER TABLE admins DROP COLUMN last_sync`,
		`ALTER TABLE admins DROP COLUMN groups`,
		`ALTER TABLE admins DROP COLUMN external_id`,
		`ALTER TABLE admins DROP COLUMN source`,
	} {
		if _, err := st.db.Exec(statement); err != nil {
			t.Fatalf("prepare legacy admin schema with %q: %v", statement, err)
		}
	}
	if _, err := st.db.Exec(`INSERT INTO admins(username,password,role,enabled) VALUES('legacy-admin','hash','admin',1)`); err != nil {
		t.Fatalf("insert legacy admin: %v", err)
	}
	if err := st.migrateExternalIdentity(); err != nil {
		t.Fatalf("migrate legacy external identity columns: %v", err)
	}
	legacy, err := st.GetAdminByUsername(context.Background(), "legacy-admin")
	if err != nil || legacy == nil || legacy.Source != "local" || len(legacy.Groups) != 0 || legacy.ExternalID != "" || legacy.LastSync != nil {
		t.Fatalf("legacy local admin migration result = %#v, %v", legacy, err)
	}
}

func TestSQLiteStoreSeparatesServerDatabaseAndMigratesLegacyTables(t *testing.T) {
	dbDir := t.TempDir()
	usersPath := filepath.Join(dbDir, "users.db")
	legacy, err := sql.Open("sqlite", usersPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`CREATE TABLE rate_limit_counters (key TEXT PRIMARY KEY, events_json TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO rate_limit_counters(key,events_json,updated_at) VALUES('legacy-key','[]','2026-01-01T00:00:00Z')`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`CREATE TABLE app_secrets (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMP NOT NULL)`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`INSERT INTO app_secrets(name,value,updated_at) VALUES('legacy-secret','preserved','2026-01-01T00:00:00Z')`); err != nil {
		_ = legacy.Close()
		t.Fatal(err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := NewSQLiteStore(usersPath)
	if err != nil {
		t.Fatalf("open split store: %v", err)
	}
	assertSplitStore := func() {
		t.Helper()
		var count int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='rate_limit_counters'`).Scan(&count); err != nil || count != 0 {
			t.Fatalf("legacy server table remains in users.db: count=%d err=%v", count, err)
		}
		if err := st.server().QueryRow(`SELECT COUNT(*) FROM rate_limit_counters WHERE key='legacy-key'`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("legacy rate-limit row missing from server.db: count=%d err=%v", count, err)
		}
		var value string
		if err := st.server().QueryRow(`SELECT value FROM app_secrets WHERE name='legacy-secret'`).Scan(&value); err != nil || value != "preserved" {
			t.Fatalf("legacy application secret = %q, err=%v", value, err)
		}
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("user table missing from users.db: count=%d err=%v", count, err)
		}
	}
	assertSplitStore()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = NewSQLiteStore(usersPath)
	if err != nil {
		t.Fatalf("reopen split store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	assertSplitStore()
}

func TestTokenLastFourFreshAndUpgradeMigration(t *testing.T) {
	st, err := NewSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	token := &model.APIToken{OwnerType: "user", OwnerID: "501", ID: "last-four-token", Token: tokenHash("new-token-hash"), TokenPrefix: "usr_abcd", TokenLast4: "wxyz", Name: "masked", Scope: "read"}
	if err := st.CreateOwnedAPIToken(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	stored, err := st.GetOwnedAPIToken(context.Background(), token.ID)
	if err != nil || stored == nil || stored.TokenLast4 != "wxyz" {
		t.Fatalf("fresh token last-four metadata = %+v, err=%v", stored, err)
	}
	if _, err := st.db.Exec(`ALTER TABLE tokens DROP COLUMN token_last4`); err != nil {
		t.Fatalf("prepare legacy token schema: %v", err)
	}
	if err := ensureSQLiteColumns(st.db, "tokens", []struct{ name, definition string }{{"token_last4", "TEXT NOT NULL DEFAULT ''"}}); err != nil {
		t.Fatalf("upgrade legacy token schema: %v", err)
	}
	var last4 string
	if err := st.db.QueryRow(`SELECT token_last4 FROM tokens WHERE id=?`, token.ID).Scan(&last4); err != nil || last4 != "" {
		t.Fatalf("upgraded legacy token last-four default = %q, err=%v", last4, err)
	}
}

func TestMigrateLegacyInvitesPreservesLifecycleAndIsIdempotent(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	for _, statement := range []string{
		`CREATE TABLE admin_invites (code_hash TEXT NOT NULL UNIQUE,max_uses INTEGER NOT NULL,use_count INTEGER NOT NULL,expires_at TIMESTAMP NOT NULL,created_by INTEGER NOT NULL,created_at TIMESTAMP NOT NULL)`,
		`CREATE TABLE user_invites (code_hash TEXT NOT NULL UNIQUE,role TEXT NOT NULL,max_uses INTEGER NOT NULL,use_count INTEGER NOT NULL,expires_at TIMESTAMP NOT NULL,created_by INTEGER NOT NULL,created_at TIMESTAMP NOT NULL)`,
	} {
		if _, err := st.db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("create legacy invite schema: %v", err)
		}
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO admin_invites(code_hash,max_uses,use_count,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)`, "legacy-used", 1, 1, now.Add(time.Hour), 7, now); err != nil {
		t.Fatalf("insert legacy used invite: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO admin_invites(code_hash,max_uses,use_count,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)`, "legacy-expired", 3, 0, now.Add(-time.Hour), 7, now); err != nil {
		t.Fatalf("insert legacy expired invite: %v", err)
	}
	if _, err := st.db.ExecContext(ctx, `INSERT INTO user_invites(code_hash,role,max_uses,use_count,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?,?)`, "legacy-unbound-user", "user", 3, 0, now.Add(time.Hour), 7, now); err != nil {
		t.Fatalf("insert legacy unbound user invite: %v", err)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := st.migrateInviteLifecycle(); err != nil {
			t.Fatalf("migrate legacy invites (attempt %d): %v", attempt+1, err)
		}
	}
	want := map[string]string{"legacy-used": "used", "legacy-expired": "expired", "legacy-unbound-user": "revoked"}
	for codeHash, status := range want {
		var actual string
		if err := st.db.QueryRowContext(ctx, `SELECT status FROM invites WHERE code_hash=?`, codeHash).Scan(&actual); err != nil || actual != status {
			t.Errorf("migrated invite %q status = %q, err=%v; want %q", codeHash, actual, err, status)
		}
	}
	var migrated int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE code_hash LIKE 'legacy-%'`).Scan(&migrated); err != nil || migrated != len(want) {
		t.Errorf("migrated row count = %d, err=%v; want %d", migrated, err, len(want))
	}
}

func TestExpireInvitesProcessesMultipleBoundedBatches(t *testing.T) {
	st := newBareTestStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	cutoff := now.Unix()
	err := st.WriteUser(ctx, func(tx sqlTransaction) error {
		for i := 0; i < 501; i++ {
			if _, err := tx.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('server_admin',?,'admin',1,0,'active',?,1,?)`, fmt.Sprintf("expired-%d", i), cutoff, cutoff-60); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO invites(kind,code_hash,role,max_uses,use_count,status,expires_at,created_by,created_at) VALUES('server_admin','not-expired','admin',1,0,'active',?,1,?)`, cutoff+60, cutoff-60)
		return err
	})
	if err != nil {
		t.Fatalf("seed expired invites: %v", err)
	}
	if err := st.ExpireInvites(ctx, now); err != nil {
		t.Fatalf("ExpireInvites(): %v", err)
	}
	var expired, active int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE status='expired'`).Scan(&expired); err != nil || expired != 501 {
		t.Fatalf("expired invite count = %d, err=%v; want 501", expired, err)
	}
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE status='active'`).Scan(&active); err != nil || active != 1 {
		t.Fatalf("active invite count = %d, err=%v; want 1", active, err)
	}
}
