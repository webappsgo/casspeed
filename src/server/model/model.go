package model

import (
	"fmt"
	"strconv"
	"time"
)

// UserIDString returns the stored user key without changing its representation.
func UserIDString(id any) string {
	switch value := id.(type) {
	case string:
		return value
	case []byte:
		return string(value)
	case int:
		return strconv.Itoa(value)
	case int64:
		return strconv.FormatInt(value, 10)
	case nil:
		return ""
	default:
		return fmt.Sprint(value)
	}
}

type User struct {
	ID                        any        `json:"id"`
	RoleID                    int64      `json:"-"`
	Username                  string     `json:"username"`
	Email                     string     `json:"email"`
	EmailVerified             bool       `json:"email_verified"`
	NotificationEmail         string     `json:"notification_email,omitempty"`
	NotificationEmailVerified bool       `json:"notification_email_verified"`
	DisplayName               string     `json:"display_name"`
	Bio                       string     `json:"bio"`
	Location                  string     `json:"location"`
	Website                   string     `json:"website"`
	AvatarURL                 string     `json:"avatar_url,omitempty"`
	AvatarType                string     `json:"avatar_type"`
	Timezone                  string     `json:"timezone"`
	Language                  string     `json:"language"`
	Visibility                string     `json:"visibility"`
	PasswordHash              string     `json:"-"`
	PasswordChangedAt         *time.Time `json:"-"`
	MustChangePassword        bool       `json:"-"`
	AccountStatus             string     `json:"-"`
	ShareShowUsername         bool       `json:"share_show_username"`
	Role                      string     `json:"-"`
	Source                    string     `json:"-"`
	ExternalID                string     `json:"-"`
	SAMLNameID                string     `json:"-"`
	SAMLSessionIndex          string     `json:"-"`
	Groups                    []string   `json:"-"`
	LastSync                  *time.Time `json:"-"`
	Approved                  bool       `json:"-"`
	Disabled                  bool       `json:"-"`
	TOTPSecret                string     `json:"-"`
	TOTPEnabled               bool       `json:"-"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"-"`
	LastLogin                 *time.Time `json:"-"`
}

// ServerRole is a regular-user role persisted in users.db.
type ServerRole struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	BuiltIn     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// UserDataRequest tracks a self-service export or account deletion request.
type UserDataRequest struct {
	ID        string     `json:"request_id"`
	UserID    string     `json:"-"`
	SubjectID string     `json:"-"`
	Kind      string     `json:"kind"`
	Status    string     `json:"status"`
	ErrorCode string     `json:"error_code,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	DueAt     *time.Time `json:"due_at,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
	FileSize  int64      `json:"file_size,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	ClaimedAt *time.Time `json:"-"`
	ClaimedBy string     `json:"-"`
	Attempts  int        `json:"-"`
}

// UserAccountLockout reports an active user login lock without exposing credentials.
type UserAccountLockout struct {
	UserID         string     `json:"user_id"`
	Username       string     `json:"username"`
	LockType       string     `json:"lock_type"`
	LockedAt       time.Time  `json:"locked_at"`
	LockedUntil    *time.Time `json:"locked_until,omitempty"`
	FailedAttempts int        `json:"failed_attempts"`
}

// UserSettings stores privacy, notification, and appearance preferences.
type UserSettings struct {
	UserID            string          `json:"user_id,omitempty"`
	ShowEmail         bool            `json:"show_email"`
	NotificationWebUI map[string]bool `json:"webui"`
	NotificationEmail map[string]bool `json:"email"`
	EmailSecurity     bool            `json:"email_security"`
	EmailSession      bool            `json:"email_session"`
	EmailMentions     bool            `json:"email_mentions"`
	EmailUpdates      bool            `json:"email_updates"`
	EmailNewsletter   bool            `json:"email_newsletter"`
	EmailDigest       string          `json:"email_digest"`
	PushEnabled       bool            `json:"push_enabled"`
	PushMentions      bool            `json:"push_mentions"`
	Theme             string          `json:"theme"`
	FontSize          string          `json:"font_size"`
	ReduceMotion      bool            `json:"reduce_motion"`
	DateFormat        string          `json:"date_format"`
	TimeFormat        string          `json:"time_format"`
}

type Device struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Name      string    `json:"name"`
	LastSeen  time.Time `json:"last_seen"`
	CreatedAt time.Time `json:"created_at"`
}

type SpeedTest struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id,omitempty"`
	DeviceID       string    `json:"device_id,omitempty"`
	Timestamp      time.Time `json:"timestamp"`
	DownloadMbps   float64   `json:"download_mbps"`
	UploadMbps     float64   `json:"upload_mbps"`
	PingMs         float64   `json:"ping_ms"`
	JitterMs       float64   `json:"jitter_ms"`
	PacketLoss     float64   `json:"packet_loss"`
	ClientIPHash   string    `json:"-"`
	UserAgent      string    `json:"user_agent"`
	ServerID       string    `json:"server_id"`
	ShareCode      string    `json:"share_code,omitempty"`
	ShareViews     int       `json:"share_views"`
	OwnerTokenHash string    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
}

type APIToken struct {
	ID          string     `json:"id"`
	OwnerType   string     `json:"owner_type"`
	OwnerID     string     `json:"owner_id"`
	UserID      string     `json:"-"`
	Token       string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"-"`
	Name        string     `json:"name"`
	Scope       string     `json:"scope"`
	AgentID     string     `json:"agent_id,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsed    time.Time  `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Session struct {
	ID                 string    `json:"id"`
	UserID             string    `json:"user_id"`
	Data               string    `json:"-"`
	MustChangePassword bool      `json:"-"`
	SAMLProvider       string    `json:"-"`
	SAMLNameID         string    `json:"-"`
	SAMLSessionIndex   string    `json:"-"`
	Source             string    `json:"-"`
	IDPSID             string    `json:"-"`
	IDPSub             string    `json:"-"`
	ExpiresAt          time.Time `json:"expires_at"`
	CreatedAt          time.Time `json:"created_at"`
}

// ExternalAuthTransaction stores short-lived browser/API identity-provider state.
// RequestID, State, and Code are transient inputs; stores hash them before persistence.
type ExternalAuthTransaction struct {
	RequestID              string     `json:"-"`
	ProviderKind           string     `json:"provider_kind"`
	ProviderName           string     `json:"provider_name"`
	State                  string     `json:"-"`
	NonceCiphertext        string     `json:"-"`
	PKCEVerifierCiphertext string     `json:"-"`
	Status                 string     `json:"status"`
	Code                   string     `json:"-"`
	ResultCiphertext       string     `json:"-"`
	CreatedAt              time.Time  `json:"created_at"`
	ExpiresAt              time.Time  `json:"expires_at"`
	CompletedAt            *time.Time `json:"completed_at,omitempty"`
	FailedAt               *time.Time `json:"failed_at,omitempty"`
	ConsumedAt             *time.Time `json:"-"`
}

const (
	ExternalAuthTransactionPending   = "pending"
	ExternalAuthTransactionCompleted = "completed"
	ExternalAuthTransactionFailed    = "failed"
)

// UserActivationToken represents a one-use activation link without retaining its secret.
type UserActivationToken struct {
	UserID    string
	TokenHash string
	ExpiresAt time.Time
}

// UserInvite stores metadata and the hash of an administrator-issued registration code.
type UserInvite struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"`
	CodeHash  string     `json:"-"`
	Username  string     `json:"username"`
	Role      string     `json:"role"`
	MaxUses   int        `json:"max_uses"`
	UseCount  int        `json:"use_count"`
	Status    string     `json:"status"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	CreatedBy int64      `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
}

// AdminInvite stores one-use or bounded administrator invitations without retaining their secrets.
type AdminInvite struct {
	ID           int64      `json:"id"`
	Kind         string     `json:"kind"`
	CodeHash     string     `json:"-"`
	UsernameHint string     `json:"username_hint,omitempty"`
	MaxUses      int        `json:"max_uses"`
	UseCount     int        `json:"use_count"`
	Status       string     `json:"status"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
	CreatedBy    int64      `json:"created_by"`
	CreatedAt    time.Time  `json:"created_at"`
}

// TOTPSecret stores an encrypted authenticator secret and hashed single-use recovery codes.
type TOTPSecret struct {
	UserID             string
	EncryptedSecret    string
	Enabled            bool
	RecoveryCodeHashes []string
	AcknowledgementID  string
	PendingAt          *time.Time
}

// AdminTOTPSecret stores encrypted TOTP data for one server administrator.
type AdminTOTPSecret struct {
	AdminID            int
	EncryptedSecret    string
	Enabled            bool
	RecoveryCodeHashes []string
	AcknowledgementID  string
	PendingAt          *time.Time
}

// PartialSession stores a short-lived post-password, pre-MFA authentication challenge.
type PartialSession struct {
	TokenHash        string
	UserID           string
	UserType         string
	AuthMethod       string
	Remember         bool
	SAMLProvider     string
	SAMLNameID       string
	SAMLSessionIndex string
	Source           string
	IDPSID           string
	IDPSub           string
	ExpiresAt        time.Time
}

// Passkey stores a WebAuthn credential and its owner-scoped display name.
type Passkey struct {
	ID                    string
	UserType              string
	UserID                string
	Name                  string
	CredentialJSON        string
	SignCount             uint32
	Transports            string
	AAGUID                string
	CreatedAt             time.Time
	LastUsed              *time.Time
	Active                bool
	AcknowledgementIDHash string
}

// RecoveryKey represents one hashed key in an account-shared recovery set.
type RecoveryKey struct {
	ID        int64
	UserType  string
	UserID    string
	SetID     string
	KeyHash   string
	State     string
	UsedAt    *time.Time
	CreatedAt time.Time
}

// RecoveryAcknowledgement binds one single-use hash to a pending credential
// and the recovery-key set activated with that credential.
type RecoveryAcknowledgement struct {
	IDHash         string
	UserType       string
	UserID         string
	CredentialKind string
	CredentialID   string
	SetID          string
	ExpiresAt      time.Time
	UsedAt         *time.Time
}

// PasskeyRecoveryCode stores one hashed, single-use recovery code for one account.
type PasskeyRecoveryCode struct {
	UserType string
	UserID   string
	CodeHash string
}

// WebAuthnChallenge stores short-lived ceremony state until it is consumed.
type WebAuthnChallenge struct {
	ID          string
	UserType    string
	UserID      string
	SessionJSON string
	Purpose     string
	Fingerprint string
	Origin      string
	RPID        string
	ExpiresAt   time.Time
}

// UserReauthenticationProof stores a short-lived, session-bound proof identifier.
type UserReauthenticationProof struct {
	ID          string
	UserID      string
	Fingerprint string
	ExpiresAt   time.Time
}

// Notification is a persistent message owned by one regular user.
type Notification struct {
	ID        string
	UserID    string
	Type      string
	Title     string
	Message   string
	Link      string
	ReadAt    *time.Time
	CreatedAt time.Time
}

// AdminNotification is an owner-scoped server notification; security events remain in the audit log.
type AdminNotification struct {
	ID        string     `json:"id"`
	AdminID   int        `json:"-"`
	Type      string     `json:"type"`
	Title     string     `json:"title"`
	Message   string     `json:"message"`
	Link      string     `json:"link"`
	ReadAt    *time.Time `json:"read_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type AdminNotificationPreference struct {
	WebUI bool `json:"webui"`
	Email bool `json:"email"`
}

type AdminNotificationPreferences map[string]AdminNotificationPreference

type Admin struct {
	ID                        int        `json:"id"`
	Username                  string     `json:"username"`
	Password                  string     `json:"-"`
	PasswordChangedAt         *time.Time `json:"-"`
	MustChangePassword        bool       `json:"-"`
	Email                     string     `json:"email,omitempty"`
	EmailVerified             bool       `json:"email_verified"`
	NotificationEmail         string     `json:"notification_email,omitempty"`
	NotificationEmailVerified bool       `json:"notification_email_verified"`
	Role                      string     `json:"role"`
	Enabled                   bool       `json:"enabled"`
	APITokenHash              string     `json:"-"`
	APITokenPrefix            string     `json:"-"`
	APITokenLast4             string     `json:"-"`
	Source                    string     `json:"-"`
	ExternalID                string     `json:"-"`
	SAMLNameID                string     `json:"-"`
	SAMLSessionIndex          string     `json:"-"`
	Groups                    []string   `json:"-"`
	LastSync                  *time.Time `json:"-"`
	CreatedAt                 time.Time  `json:"created_at"`
	UpdatedAt                 time.Time  `json:"updated_at"`
	LastLogin                 time.Time  `json:"last_login,omitempty"`
	FailedAttempts            int        `json:"-"`
	LockedUntil               time.Time  `json:"-"`
}

type AdminSession struct {
	ID                 string    `json:"id"`
	AdminID            int       `json:"admin_id"`
	AuthMethod         string    `json:"-"`
	MustChangePassword bool      `json:"-"`
	IPAddress          string    `json:"ip_address"`
	UserAgent          string    `json:"user_agent,omitempty"`
	SAMLProvider       string    `json:"-"`
	SAMLNameID         string    `json:"-"`
	SAMLSessionIndex   string    `json:"-"`
	Source             string    `json:"-"`
	IDPSID             string    `json:"-"`
	IDPSub             string    `json:"-"`
	CreatedAt          time.Time `json:"created_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	LastActive         time.Time `json:"last_active"`
}

type TorSettings struct {
	Binary                    string `json:"binary"`
	Expose                    bool   `json:"expose"`
	ContactEmail              string `json:"contact_email"`
	UseNetwork                bool   `json:"use_network"`
	AllowUserPreference       bool   `json:"allow_user_preference"`
	MaxCircuits               int    `json:"max_circuits"`
	StartupTimeout            int    `json:"startup_timeout"`
	CircuitTimeout            int    `json:"circuit_timeout"`
	BootstrapTimeout          int    `json:"bootstrap_timeout"`
	SafeLogging               bool   `json:"safe_logging"`
	MaxStreamsPerCircuit      int    `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `json:"close_circuit_on_stream_limit"`
	BandwidthRate             string `json:"bandwidth_rate"`
	BandwidthBurst            string `json:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `json:"max_monthly_bandwidth"`
	NumIntroPoints            int    `json:"num_intro_points"`
	VirtualPort               int    `json:"virtual_port"`
}

type I2PSettings struct {
	Enabled          bool   `json:"enabled"`
	Expose           bool   `json:"expose"`
	Binary           string `json:"binary"`
	SAMAddress       string `json:"sam_address"`
	VirtualPort      int    `json:"virtual_port"`
	InboundLength    int    `json:"inbound_length"`
	OutboundLength   int    `json:"outbound_length"`
	InboundQuantity  int    `json:"inbound_quantity"`
	OutboundQuantity int    `json:"outbound_quantity"`
	SignatureType    int    `json:"signature_type"`
	BootstrapTimeout int    `json:"bootstrap_timeout"`
}

type TorRuntimeStatus struct {
	State          string `json:"state"`
	BinaryPath     string `json:"binary_path"`
	BinaryVersion  string `json:"binary_version"`
	OnionAddress   string `json:"onion_address"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	CircuitsActive int    `json:"circuits_active"`
}

type TorSettingsView struct {
	UseNetwork                bool   `json:"use_network"`
	AllowUserPreference       bool   `json:"allow_user_preference"`
	MaxCircuits               int    `json:"max_circuits"`
	CircuitTimeout            int    `json:"circuit_timeout"`
	BootstrapTimeout          int    `json:"bootstrap_timeout"`
	SafeLogging               bool   `json:"safe_logging"`
	MaxStreamsPerCircuit      int    `json:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `json:"close_circuit_on_stream_limit"`
	BandwidthRate             string `json:"bandwidth_rate"`
	BandwidthBurst            string `json:"bandwidth_burst"`
	NumIntroPoints            int    `json:"num_intro_points"`
	VirtualPort               int    `json:"virtual_port"`
}

type TorStatusData struct {
	Status TorRuntimeStatus `json:"status"`
	Config TorSettingsView  `json:"config"`
}

type TorStatusEnvelope struct {
	OK   bool          `json:"ok"`
	Data TorStatusData `json:"data"`
}

type TorSettingsEnvelope struct {
	OK   bool        `json:"ok"`
	Data TorSettings `json:"data"`
}

type TorSettingsUpdateStatus struct {
	State string `json:"state"`
}

type TorValidationError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type TorValidationData struct {
	Valid  bool                 `json:"valid"`
	Errors []TorValidationError `json:"errors"`
}

type TorValidationEnvelope struct {
	OK   bool              `json:"ok"`
	Data TorValidationData `json:"data"`
}

type TorSettingsPatchData struct {
	Success *bool                    `json:"success,omitempty"`
	Message string                   `json:"message,omitempty"`
	Status  *TorSettingsUpdateStatus `json:"status,omitempty"`
	Valid   *bool                    `json:"valid,omitempty"`
	Errors  []TorValidationError     `json:"errors,omitempty"`
}

type TorSettingsPatchEnvelope struct {
	OK   bool                 `json:"ok"`
	Data TorSettingsPatchData `json:"data"`
}

type I2PRuntimeStatus struct {
	State          string `json:"state"`
	Provider       string `json:"provider"`
	BinaryPath     string `json:"binary_path"`
	SAMAddress     string `json:"sam_address"`
	EepsiteAddress string `json:"eepsite_address"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
}

type I2PStatusData struct {
	Status I2PRuntimeStatus `json:"status"`
	Config I2PSettings      `json:"config"`
}

type I2PStatusEnvelope struct {
	OK   bool          `json:"ok"`
	Data I2PStatusData `json:"data"`
}

type I2PSettingsEnvelope struct {
	OK   bool        `json:"ok"`
	Data I2PSettings `json:"data"`
}

type OverlayValidationEnvelope struct {
	OK    bool `json:"ok"`
	Valid bool `json:"valid"`
}

type OverlayActionEnvelope struct {
	OK             bool   `json:"ok"`
	State          string `json:"state,omitempty"`
	EepsiteAddress string `json:"eepsite_address,omitempty"`
}

type TorVanityStatus struct {
	State          string   `json:"state"`
	Prefix         string   `json:"prefix,omitempty"`
	Workers        int      `json:"workers,omitempty"`
	Attempts       uint64   `json:"attempts"`
	Rate           uint64   `json:"rate"`
	ElapsedSeconds int64    `json:"elapsed_seconds"`
	Candidates     []string `json:"candidates"`
}

type TorVanityStatusEnvelope struct {
	OK   bool            `json:"ok"`
	Data TorVanityStatus `json:"data"`
}

type TorVanityStartRequest struct {
	Prefix  string `json:"prefix"`
	Workers int    `json:"workers"`
}

type TorVanityApplyRequest struct {
	Address string `json:"address"`
}

type TorVanityApplyEnvelope struct {
	OK       bool   `json:"ok"`
	State    string `json:"state"`
	Hostname string `json:"hostname"`
}

type TorVanityImportEnvelope struct {
	OK       bool   `json:"ok"`
	Hostname string `json:"hostname"`
}
