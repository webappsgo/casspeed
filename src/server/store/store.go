package store

import (
	"context"
	"time"

	"github.com/casapps/casspeed/src/server/model"
)

type Store interface {
	CaptchaChallengeStore
	Close() error

	CreateUser(ctx context.Context, user *model.User) error
	GetUser(ctx context.Context, id string) (*model.User, error)
	GetUserByUsername(ctx context.Context, username string) (*model.User, error)
	GetUserByEmail(ctx context.Context, email string) (*model.User, error)
	UpdateUser(ctx context.Context, user *model.User) error
	UpdateUserLastLogin(ctx context.Context, userID string, at time.Time) error
	DeleteUser(ctx context.Context, id string) error

	CreateDevice(ctx context.Context, device *model.Device) error
	GetDevice(ctx context.Context, id string) (*model.Device, error)
	GetUserDevices(ctx context.Context, userID string) ([]*model.Device, error)
	UpdateDevice(ctx context.Context, device *model.Device) error
	DeleteDevice(ctx context.Context, id string) error

	CreateSpeedTest(ctx context.Context, test *model.SpeedTest) error
	GetSpeedTest(ctx context.Context, id string) (*model.SpeedTest, error)
	GetSpeedTestByShareCode(ctx context.Context, shareCode string) (*model.SpeedTest, error)
	GetUserSpeedTests(ctx context.Context, userID string, limit, offset int) ([]*model.SpeedTest, error)
	GetDeviceSpeedTests(ctx context.Context, deviceID string, limit, offset int) ([]*model.SpeedTest, error)
	UpdateSpeedTest(ctx context.Context, test *model.SpeedTest) error
	DeleteSpeedTest(ctx context.Context, id string) error
	DeleteAnonymousSpeedTestsBefore(ctx context.Context, cutoff time.Time) error
	IncrementShareViews(ctx context.Context, shareCode string) error
	CountSpeedTests(ctx context.Context) (int, error)
	CountUsers(ctx context.Context) (int, error)

	CreateAPIToken(ctx context.Context, token *model.APIToken) error
	GetAPIToken(ctx context.Context, id string) (*model.APIToken, error)
	GetAPITokenByToken(ctx context.Context, token string) (*model.APIToken, error)
	GetUserAPITokens(ctx context.Context, userID string) ([]*model.APIToken, error)
	UpdateAPIToken(ctx context.Context, token *model.APIToken) error
	DeleteAPIToken(ctx context.Context, id string) error
	DeleteExpiredAPITokens(ctx context.Context, now time.Time) error
	CreatePasswordResetToken(ctx context.Context, userID, tokenHash string, expiresAt time.Time) error
	PasswordResetTokenValid(ctx context.Context, tokenHash string, now time.Time) (bool, error)
	CompletePasswordReset(ctx context.Context, tokenHash string, now time.Time, passwordHash string) (bool, error)
	DeleteExpiredPasswordResetTokens(ctx context.Context, now time.Time) error

	CreateSession(ctx context.Context, session *model.Session) error
	GetSession(ctx context.Context, id string) (*model.Session, error)
	DeleteSession(ctx context.Context, id string) error
	DeleteExpiredSessions(ctx context.Context) error
	DeleteUserSessions(ctx context.Context, userID string) error

	// Admin methods
	GetAdminByUsername(ctx context.Context, username string) (*model.Admin, error)
	GetAdminByAPITokenHash(ctx context.Context, tokenHash string) (*model.Admin, error)
	CreateAdmin(ctx context.Context, admin *model.Admin) error
	UpdateAdminLastLogin(ctx context.Context, adminID int) error
	UpdateAdminAPITokenHash(ctx context.Context, adminID int, tokenHash string) error
	UpdateAdminFailedAttempts(ctx context.Context, adminID int, attempts int) error
	LockAdmin(ctx context.Context, adminID int, until time.Time) error
	CountAdmins(ctx context.Context) (int, error)

	// Admin session methods
	CreateAdminSession(ctx context.Context, session *model.AdminSession) error
	GetAdminSession(ctx context.Context, id string) (*model.AdminSession, error)
	UpdateAdminSessionActivity(ctx context.Context, id string) error
	DeleteAdminSession(ctx context.Context, id string) error
	DeleteExpiredAdminSessions(ctx context.Context) error

	// Setup status
	GetSetupComplete(ctx context.Context) (bool, error)
	SetSetupComplete(ctx context.Context, complete bool) error
}

// DatabaseIntegrityChecker runs driver-specific scheduled integrity checks.
type DatabaseIntegrityChecker interface {
	CheckDatabaseIntegrity(context.Context) error
}

// UserRoleStore persists regular-user roles and stable role identifiers.
type UserRoleStore interface {
	InitializeUserRoles(context.Context, []model.ServerRole) error
	ListUserRoles(context.Context) ([]model.ServerRole, error)
	CreateUserRole(context.Context, *model.ServerRole) error
	UpdateUserRole(context.Context, *model.ServerRole) error
	DeleteUserRoleAndReassign(context.Context, int64, int64) error
}

type APILoginFingerprintStore interface {
	TrackAPILoginFingerprint(context.Context, string, string, string, time.Time) (bool, error)
}

// OIDCBackchannelLogoutStore reads and removes only sessions belonging to one OIDC provider.
type OIDCBackchannelLogoutStore interface {
	ListOIDCBackchannelSessions(context.Context, string, string, bool) ([]string, []string, error)
	DeleteOIDCBackchannelSessions(context.Context, []string, []string) error
}

// LegacyAppSecretImporter imports pre-database rotation values without
// replacing secrets already present in the authoritative store.
type LegacyAppSecretImporter interface {
	ImportLegacyAppSecrets(context.Context, map[string]string) error
}

// UserDataRequestStore persists self-service data rights requests.
type UserDataRequestStore interface {
	CountOpenUserDataRequests(context.Context) (int, error)
	CreateUserDataRequest(context.Context, *model.UserDataRequest) error
	GetUserDataRequest(context.Context, string, string) (*model.UserDataRequest, error)
	GetActiveUserDataRequest(context.Context, string, string) (*model.UserDataRequest, error)
	RecoverStaleUserDataExports(context.Context, time.Time) ([]*model.UserDataRequest, error)
	ClaimQueuedUserDataExports(context.Context, time.Time, string) ([]*model.UserDataRequest, error)
	SetUserDataExportReady(context.Context, string, string, int64, time.Time, time.Time) error
	SetUserDataExportFailed(context.Context, string, string) error
	ExpireUserDataExports(context.Context, time.Time) ([]*model.UserDataRequest, error)
	ListUserDataExportIDs(context.Context, string) ([]string, error)
	ExpireUserDataExportsForUser(context.Context, string) error
	DeleteTerminalUserDataRequests(context.Context, time.Time) error
	CancelUserDataDeletion(context.Context, string, string) (bool, error)
	ClaimDueUserDataDeletions(context.Context, time.Time, string) ([]*model.UserDataRequest, error)
	CompleteUserDataDeletion(context.Context, string, string) (int, int, error)
	FailUserDataDeletion(context.Context, string, string) error
	GetUserDataRequestByID(context.Context, string) (*model.UserDataRequest, error)
}

// UserDataExportResourcesStore returns the safe resource columns declared by
// the ownership registry for one authenticated account.
type UserDataExportResourcesStore interface {
	ListUserDataExportResources(context.Context, string) (map[string][]map[string]any, error)
}

type PrivacyCleanupOutboxEntry struct {
	ID            string
	RequestID     string
	SubjectRef    string
	RegistryEntry string
	CleanupAction string
	ReferenceEnc  string
	Attempts      int
}

type UserDataCleanupStore interface {
	CompleteUserDataDeletionWithCleanup(context.Context, string, string, func(string, string) (string, error)) (int, int, error)
	ClaimDuePrivacyCleanup(context.Context, time.Time, string, int) ([]PrivacyCleanupOutboxEntry, error)
	CompletePrivacyCleanup(context.Context, string) error
	RetryPrivacyCleanup(context.Context, string, time.Time, string) error
	DeleteRegisteredServerUserData(context.Context, string, string) error
}

// UserDataStatusCapabilityStore issues and consumes one-use deletion status credentials.
type UserDataStatusCapabilityStore interface {
	CreateUserDataRequestWithStatusCapability(context.Context, *model.UserDataRequest, string, time.Time) error
	ConsumeUserDataStatusCapability(context.Context, string, string, string, time.Time) (bool, error)
	GetUserDataRequestByID(context.Context, string) (*model.UserDataRequest, error)
}

type UserDataSubjectStore interface {
	GetOrCreateUserDataSubjectID(context.Context, string) (string, error)
}

type UserDataActivityExportStore interface {
	ListUserLoginActivityForExport(context.Context, string) ([]UserLoginActivity, error)
	ListUserAPIDailyActivityForExport(context.Context, string) ([]UserDailyAPIActivity, error)
}

// SecurityThanksAdminStore provides operator access to disclosed acknowledgments.
type SecurityThanksAdminStore interface {
	ListSecurityThanksAdmin(context.Context) ([]SecurityThanksRecord, error)
	UpdateSecurityThanks(context.Context, SecurityThanksRecord) error
}

// SecurityThanksRecord is a public, non-sensitive disclosed-credit entry.
type SecurityThanksRecord struct {
	TrackingID  string
	Credit      string
	Handle      string
	Visible     bool
	Severity    string
	DisclosedOn time.Time
}

// ClusterNodeStore persists cluster membership, identity and one-use join tokens.
type ClusterNodeStore interface {
	ListClusterNodes(context.Context, time.Time) ([]ClusterNode, error)
	GetClusterNode(context.Context, string, time.Time) (*ClusterNode, error)
	UpsertClusterNode(context.Context, ClusterNode) error
	UpdateClusterNodeHeartbeat(context.Context, ClusterNode) (bool, error)
	DeleteClusterNode(context.Context, string) (bool, error)
	CreateClusterJoinToken(context.Context, ClusterJoinToken) error
	ValidateClusterJoinToken(context.Context, string, string, string, string, time.Time) (string, error)
	ConsumeClusterJoinToken(context.Context, string, string, string, string, string, time.Time) (string, error)
	GetConsumedClusterJoinTokenID(context.Context, string) (string, error)
	CompleteClusterJoin(context.Context, string, ClusterNode) error
	RollbackClusterJoinRegistration(context.Context, string, string) error
}

// SharedClusterNodeStore marks an implementation backed by the configured
// shared remote database rather than a node-local database.
type SharedClusterNodeStore interface {
	ClusterNodeStore
	IsSharedClusterStore() bool
}

type ClusterNodeRevocationStore interface {
	DeleteClusterNodeWithRevocations(context.Context, string, time.Time) (bool, error)
	PruneClusterNodeWithRevocations(context.Context, string, time.Time, time.Time) (bool, error)
	HasClusterNodeRevocation(context.Context, string) (bool, error)
}

type ClusterNode struct {
	ID                        string
	Hostname                  string
	IPAddress                 string
	PublicURL                 string
	DisplayName               string
	Version                   string
	CommitHash                string
	Status                    string
	LastHeartbeat             time.Time
	JoinedAt                  time.Time
	SystemInfo                string
	InstallationSecretVersion int
	EncryptionKeyVersion      int
	CookieSigningKeyVersion   int
	CSRFTokenSecretVersion    int
	LearnedOriginsVersion     time.Time
}

type ClusterJoinToken struct {
	ID           string
	TokenHash    string
	CreatedBy    string
	Hostname     string
	Label        string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	UsedAt       *time.Time
	UsedBy       string
	LockoutUntil *time.Time
}

// ExternalIdentityStore resolves accounts by a provider-scoped stable identity.
// It is separate from Store so third-party and test stores can add it incrementally.
type ExternalIdentityStore interface {
	GetUserByExternalIdentity(context.Context, string, string) (*model.User, error)
	GetAdminByExternalIdentity(context.Context, string, string) (*model.Admin, error)
	UpdateAdminExternalSync(context.Context, int, []string, time.Time) error
}

type SAMLIdentityAccount struct {
	Kind         string
	ID           string
	SessionIndex string
}

type SAMLIdentitySessionStore interface {
	SAMLIdentityAccounts(context.Context, string, string, string) ([]SAMLIdentityAccount, error)
}

type SAMLLogoutSessionStore interface {
	DeleteUserSAMLSession(context.Context, string, string, string) error
	DeleteAdminSAMLSession(context.Context, string, string, string) error
}

// ExternalAuthTransactionStore persists short-lived provider transactions.
// RequestID, State, and Code are accepted as raw values and hashed before storage.
// NonceCiphertext, PKCEVerifierCiphertext, and ResultCiphertext must already be encrypted by the caller.
type ExternalAuthTransactionStore interface {
	CreateExternalAuthTransaction(context.Context, *model.ExternalAuthTransaction) error
	GetExternalAuthTransaction(context.Context, string, time.Time) (*model.ExternalAuthTransaction, error)
	SetExternalAuthTransactionPreAuth(context.Context, string, string, string, time.Time) (bool, error)
	CompleteExternalAuthTransaction(context.Context, string, string, string, string, time.Time) (bool, error)
	FailExternalAuthTransaction(context.Context, string, time.Time) (bool, error)
	ConsumeExternalAuthTransaction(context.Context, string, string, time.Time) (*model.ExternalAuthTransaction, bool, error)
	DeleteExpiredExternalAuthTransactions(context.Context, time.Time) error
}

// UserLifecycleStore provides administrative discovery and one-use account activation.
type UserLifecycleStore interface {
	ListUsers(context.Context, int, int, string) ([]*model.User, int, error)
	CreateUserActivationToken(context.Context, string, string, time.Time) error
	ValidateUserActivationToken(context.Context, string, time.Time) (bool, error)
	CompleteUserActivationToken(context.Context, string, time.Time, string) (bool, error)
}

type UserConsentRecord struct {
	Category      string
	Granted       bool
	PolicyVersion string
	Source        string
	OccurredAt    time.Time
}

type UserConsentStore interface {
	AppendUserConsents(context.Context, string, []UserConsentRecord) error
	ListUserConsents(context.Context, string) ([]UserConsentRecord, error)
}

// UserReauthenticationStore persists expiring single-use identity proofs.
type UserReauthenticationStore interface {
	SaveUserReauthenticationProof(context.Context, *model.UserReauthenticationProof) error
	ConsumeUserReauthenticationProof(context.Context, string, string, string, time.Time) (bool, error)
}

// UserAccountLockoutStore persists rolling login failures and active user lockouts.
type UserAccountLockoutStore interface {
	GetUserAccountLockout(context.Context, string, time.Time) (*model.UserAccountLockout, error)
	RecordUserLoginFailure(context.Context, string, time.Time) (*model.UserAccountLockout, error)
	ClearUserLoginFailures(context.Context, string) error
	ListLockedUserAccounts(context.Context, time.Time) ([]*model.UserAccountLockout, error)
	UnlockUserAccount(context.Context, string) error
}

// UserAccountLockoutPolicyStore records failures using configured thresholds.
type UserAccountLockoutPolicyStore interface {
	RecordUserLoginFailureWithPolicy(context.Context, string, time.Time, int, time.Duration, time.Duration, int, time.Duration, time.Duration, int, time.Duration) (*model.UserAccountLockout, error)
}

// AdminAccountLockoutStore provides operator management for locked admin accounts.
type AdminAccountLockoutStore interface {
	ListLockedAdminAccounts(context.Context, time.Time) ([]*model.Admin, error)
	UnlockAdminAccount(context.Context, int) error
}

// SetupCompletionStore creates the primary admin and records first-run setup completion.
type SetupCompletionStore interface {
	CompleteSetup(context.Context, *model.Admin, *model.AdminTOTPSecret) error
}

// SetupProgressStore persists encrypted setup wizard state by setup-token hash.
type SetupProgressStore interface {
	GetSetupProgress(context.Context, string) (string, error)
	SaveSetupProgress(context.Context, string, string) error
	DeleteSetupProgress(context.Context, string) error
}

// SetupPendingAdminStore reserves the primary account without enabling login.
type SetupPendingAdminStore interface {
	CreatePendingSetupAdmin(context.Context, *model.Admin) error
}

// UserInviteStore manages single-use, username-bound registration invitations.
type UserInviteStore interface {
	CreateUserInvite(context.Context, *model.UserInvite) error
	GetUserInvite(context.Context, int64) (*model.UserInvite, error)
	GetUserInviteByCode(context.Context, string, time.Time) (*model.UserInvite, error)
	ListUserInvites(context.Context) ([]*model.UserInvite, error)
	RevokeUserInvite(context.Context, int64) (bool, error)
	CompleteUserInvite(context.Context, string, time.Time, *model.User) error
}

// AdminUsernameStore resolves a server administrator's own display username by ID.
type AdminUsernameStore interface {
	GetAdminUsername(context.Context, int) (string, error)
}

// AdminDirectoryStore lists enabled administrator recipients for server events.
type AdminDirectoryStore interface {
	ListEnabledAdminIDs(context.Context) ([]int, error)
}

// AdminSessionVisibilityStore exposes usernames with active sessions, without session details.
type AdminSessionVisibilityStore interface {
	ListActiveAdminUsernames(context.Context, time.Time) ([]string, error)
}

// AdminOwnSessionStore lists only the requesting administrator's sessions.
type AdminOwnSessionStore interface {
	ListAdminSessions(context.Context, int) ([]*model.AdminSession, error)
}

// AdminAPITokenStore persists named, revocable administrator bearer tokens.
type AdminAPITokenStore interface {
	CreateAdminAPIToken(context.Context, *model.APIToken) error
	GetAdminAPIToken(context.Context, string) (*model.APIToken, error)
	GetAdminAPITokenByToken(context.Context, string) (*model.APIToken, *model.Admin, error)
	ListAdminAPITokens(context.Context) ([]*model.APIToken, error)
	RotateAdminAPIToken(context.Context, string, string, string, string, time.Time) (bool, error)
	DeleteAdminAPIToken(context.Context, string) error
}

// UnifiedAPITokenStore exposes owner-scoped operations over the shared tokens table.
type UnifiedAPITokenStore interface {
	CreateOwnedAPIToken(context.Context, *model.APIToken) error
	CreateLoginAPIToken(context.Context, *model.APIToken) error
	GetOwnedAPIToken(context.Context, string) (*model.APIToken, error)
	GetOwnedAPITokens(context.Context, string, string) ([]*model.APIToken, error)
	ListOwnedAPITokens(context.Context) ([]*model.APIToken, error)
	DeleteOwnedAPIToken(context.Context, string, string, string) (bool, error)
	RotateOwnedAPIToken(context.Context, string, string, string, string, string, string, *time.Time, time.Time) (bool, error)
}

// AdminProfileTokenStore adopts an existing owned administrator token atomically.
type AdminProfileTokenStore interface {
	AdoptAdminProfileToken(context.Context, string, string, string, time.Time) (bool, error)
}

// AdminManagementStore provides the limited lifecycle operations exposed to administrators.
type AdminManagementStore interface {
	SetAdminEnabled(context.Context, string, bool) (bool, error)
	DeleteAdmin(context.Context, string) (bool, error)
}

type AdminSessionRevocationStore interface {
	DeleteAdminSessionsByAdminID(context.Context, int) error
}

type AdminSessionAuthRevocationStore interface {
	DeleteAdminSessionsByAuthMethod(context.Context, string) error
}

// AdminInviteStore creates and atomically consumes administrator invitations.
type AdminInviteStore interface {
	CreateAdminInvite(context.Context, *model.AdminInvite) error
	ListAdminInvites(context.Context, int64, time.Time) ([]*model.AdminInvite, error)
	RevokeAdminInvite(context.Context, int64, int64, time.Time) (bool, error)
	GetAdminInviteByCode(context.Context, string, time.Time) (*model.AdminInvite, error)
	CompleteAdminInvite(context.Context, string, time.Time, *model.Admin) (bool, error)
}

// CaptchaChallengeStore persists one-use answer hashes without storing answers.
type CaptchaChallengeStore interface {
	CreateCaptchaChallenge(context.Context, string, string, time.Time) error
	ConsumeCaptchaChallenge(context.Context, string) (string, time.Time, error)
	DeleteExpiredCaptchaChallenges(context.Context, time.Time) error
}

type ExpiredMFACleanupStore interface {
	CleanupExpiredMFA(context.Context, time.Time) error
}

type ExpiredInviteCleanupStore interface {
	ExpireInvites(context.Context, time.Time) error
}

// UserNotificationStore persists notification history scoped to a regular user.
type UserNotificationStore interface {
	CreateUserNotification(context.Context, *model.Notification) error
	GetUserNotifications(context.Context, string, int) ([]*model.Notification, error)
	CountUnreadUserNotifications(context.Context, string) (int, error)
	MarkUserNotificationRead(context.Context, string, string, time.Time) error
	MarkAllUserNotificationsRead(context.Context, string, time.Time) error
	ClearUserNotifications(context.Context, string) error
}

// AdminNotificationStore persists notifications per administrator with bounded history.
type AdminNotificationStore interface {
	CreateAdminNotification(context.Context, *model.AdminNotification) error
	GetAdminNotifications(context.Context, int, int, bool) ([]*model.AdminNotification, error)
	CountUnreadAdminNotifications(context.Context, int) (int, error)
	MarkAdminNotificationRead(context.Context, int, string, time.Time) (bool, error)
	MarkAllAdminNotificationsRead(context.Context, int, time.Time) error
	ClearAdminNotifications(context.Context, int) error
	GetAdminNotificationPreferences(context.Context, int) (model.AdminNotificationPreferences, error)
	UpdateAdminNotificationPreferences(context.Context, int, model.AdminNotificationPreferences) error
}

// BreachNotification is an internal worker queue item; its user ID is never an API field.
type BreachNotification struct {
	BreachID string
	UserID   string
	Status   string
	QueuedAt time.Time
}

// BreachNotificationStore stores recipient status and exposes only aggregate counts to handlers.
type BreachNotificationStore interface {
	QueueBreachNotifications(context.Context, string, []string, time.Time) (int, error)
	ListQueuedBreachNotifications(context.Context, string, int) ([]BreachNotification, error)
	UpdateBreachNotification(context.Context, string, string, string, time.Time, string) error
	CountBreachNotifications(context.Context, string) (map[string]int, error)
	ListBreachNotificationBreachIDs(context.Context, string, int) ([]string, error)
}

// AdminPreferenceStore persists an administrator's own scalar preferences.
type AdminPreferenceStore interface {
	GetAdminPreference(context.Context, int, string) (string, error)
	SetAdminPreference(context.Context, int, string, string) error
}

// UserSettingsStore persists account preferences for a regular user.
type UserSettingsStore interface {
	GetOrCreateUserSettings(context.Context, string) (*model.UserSettings, error)
	UpdateUserSettings(context.Context, *model.UserSettings) error
}

type UserSettingsReader interface {
	GetUserSettings(context.Context, string) (*model.UserSettings, error)
}

// UserSessionStore exposes owner-scoped session listing for account settings.
type UserSessionStore interface {
	ListUserSessions(context.Context, string) ([]*model.Session, error)
	RevokeUserSession(context.Context, string, string) error
}

type UserSessionRotator interface {
	RotateUserSession(context.Context, string, *model.Session) error
}

type AdminSessionRotator interface {
	RotateAdminSession(context.Context, string, *model.AdminSession) error
}

type AdminPasswordLifecycleStore interface {
	GetAdminByID(context.Context, int) (*model.Admin, error)
	ChangeAdminPassword(context.Context, int, string, time.Time, int) error
}

// PrimaryAdminRecoveryStore applies root-authorized recovery mutations to users.db.
type PrimaryAdminRecoveryStore interface {
	GetPrimaryAdmin(context.Context) (*model.Admin, error)
	RecoverPrimaryAdminCredentials(context.Context, int, string, time.Time, int, *model.APIToken) error
	RecoverPrimaryAdminMFA(context.Context, int) error
}

type PasswordResetLifecycleStore interface {
	CompletePasswordResetWithHistory(context.Context, string, time.Time, string, int) (bool, error)
}

type PasswordSessionLifecycleStore interface {
	ChangeUserPasswordAndRotateSession(context.Context, string, string, time.Time, int, string, *model.Session) error
	ChangeAdminPasswordAndRotateSession(context.Context, int, string, time.Time, int, string, *model.AdminSession) error
}

// UserSessionRevoker atomically ends every session belonging to one user and
// reports how many unexpired sessions were ended.
type UserSessionRevoker interface {
	RevokeAllUserSessions(context.Context, string) (int64, error)
}

// RateCounterStore persists the in-process fallback windows used while an external cache is unavailable.
type RateCounterStore interface {
	LoadRateCounters(context.Context) (map[string][]time.Time, error)
	SaveRateCounters(context.Context, map[string][]time.Time) error
}

// EmailVerificationStore persists hashed single-use verification tokens.
type EmailVerificationStore interface {
	CreateEmailVerification(context.Context, string, string, time.Time) error
	CreatePendingEmailVerification(context.Context, string, string, string, string, time.Time) error
	CreatePendingAdminEmailVerification(context.Context, int, string, string, string, time.Time) error
	ValidateEmailVerification(context.Context, string, time.Time) (bool, error)
	VerifyEmailAddress(context.Context, string, time.Time) (bool, error)
}

// AdminProfileStore updates the authenticated administrator's own profile fields.
type AdminProfileStore interface {
	UpdateAdminProfile(context.Context, *model.Admin) error
}

// UserTOTPStore persists encrypted TOTP setup and one-time recovery code hashes.
type UserTOTPStore interface {
	GetUserTOTP(context.Context, string) (*model.TOTPSecret, error)
	SaveUserTOTP(context.Context, *model.TOTPSecret) error
	DeleteUserTOTP(context.Context, string) error
	ConsumeUserRecoveryCode(context.Context, string, string) (int, bool, error)
}

// AdminTOTPStore persists encrypted TOTP setup and hashed recovery codes for admins.
type AdminTOTPStore interface {
	GetAdminTOTP(context.Context, int) (*model.AdminTOTPSecret, error)
	SaveAdminTOTP(context.Context, *model.AdminTOTPSecret) error
	DeleteAdminTOTP(context.Context, int) error
	ConsumeAdminRecoveryCode(context.Context, int, string) (int, bool, error)
}

// PartialSessionStore persists one-time short-lived MFA challenges.
type PartialSessionStore interface {
	CreatePartialSession(context.Context, *model.PartialSession) error
	GetPartialSession(context.Context, string, time.Time) (*model.PartialSession, error)
	ConsumePartialSession(context.Context, string, time.Time) (*model.PartialSession, error)
}

// PasskeyStore persists owner-scoped WebAuthn credentials and expiring ceremony state.
type PasskeyStore interface {
	SavePasskey(context.Context, *model.Passkey) error
	GetPasskeys(context.Context, string, string) ([]*model.Passkey, error)
	GetPasskey(context.Context, string) (*model.Passkey, error)
	DeletePasskey(context.Context, string, string, string) error
	UpdatePasskey(context.Context, *model.Passkey) error
	CreateWebAuthnChallenge(context.Context, *model.WebAuthnChallenge) error
	GetWebAuthnChallenge(context.Context, string, time.Time) (*model.WebAuthnChallenge, error)
	ConsumeWebAuthnChallenge(context.Context, string, time.Time) (*model.WebAuthnChallenge, error)
	CreatePendingRecoveryKeySet(context.Context, string, string, []string) error
	ConsumePasskeyRecoveryCode(context.Context, string, string, string) (int, bool, error)
}

// PendingPasskeyStore atomically creates a pending credential and its one-time
// recovery-key acknowledgement set.
type PendingPasskeyStore interface {
	SavePendingPasskey(context.Context, *model.Passkey, []string) error
}

// RecoveryAcknowledgementStore atomically activates one pending credential and
// its shared recovery-key set from a single-use acknowledgement.
type RecoveryAcknowledgementStore interface {
	AcknowledgeRecoveryKeys(context.Context, string, string, string, time.Time) (string, error)
}

type RecoveryKeyCountStore interface {
	CountActiveRecoveryKeys(context.Context, string, string) (int, error)
}
