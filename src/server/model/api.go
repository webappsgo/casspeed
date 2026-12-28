package model

import "time"

type APIDiscoveryEnvelope struct {
	OK   bool             `json:"ok"`
	Data APIDiscoveryData `json:"data"`
}

type APIDiscoveryData struct {
	Name            string                   `json:"name"`
	Version         string                   `json:"version"`
	API             APIDiscoveryVersion      `json:"api"`
	URLs            []string                 `json:"urls"`
	CLIVersions     map[string]BinaryVersion `json:"cli_versions"`
	CLIMinVersion   string                   `json:"cli_min_version"`
	AgentVersions   map[string]BinaryVersion `json:"agent_versions"`
	AgentMinVersion string                   `json:"agent_min_version"`
	I2P             string                   `json:"i2p,omitempty"`
	Onion           string                   `json:"onion,omitempty"`
}

type APIDiscoveryVersion struct {
	CurrentVersion string `json:"current_version"`
}

type BinaryVersion struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type SharedSpeedTestEnvelope struct {
	OK   bool                `json:"ok"`
	Data SharedSpeedTestData `json:"data"`
}

type SharedSpeedTestData struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	DownloadMbps float64   `json:"download_mbps"`
	UploadMbps   float64   `json:"upload_mbps"`
	PingMs       float64   `json:"ping_ms"`
	JitterMs     float64   `json:"jitter_ms"`
	PacketLoss   float64   `json:"packet_loss"`
}

type StartSpeedTestEnvelope struct {
	OK   bool               `json:"ok"`
	Data StartSpeedTestData `json:"data"`
}

type StartSpeedTestData struct {
	TestID          string `json:"test_id"`
	Status          string `json:"status"`
	DurationSeconds int    `json:"duration_seconds"`
	Threads         int    `json:"threads"`
	ChunkSize       int    `json:"chunk_size"`
}

type SpeedTestHistoryEnvelope struct {
	OK         bool                   `json:"ok"`
	Data       []SpeedTestHistoryItem `json:"data"`
	Pagination SpeedTestPagination    `json:"pagination"`
}

type SpeedTestHistoryItem struct {
	ID           string    `json:"id"`
	Timestamp    time.Time `json:"timestamp"`
	DownloadMbps float64   `json:"download_mbps"`
	UploadMbps   float64   `json:"upload_mbps"`
	PingMs       float64   `json:"ping_ms"`
	JitterMs     float64   `json:"jitter_ms"`
	PacketLoss   float64   `json:"packet_loss"`
	CreatedAt    time.Time `json:"created_at"`
}

type SpeedTestPagination struct {
	Limit   int  `json:"limit"`
	Offset  int  `json:"offset"`
	HasMore bool `json:"has_more"`
}

type UploadSpeedTestEnvelope struct {
	OK   bool                `json:"ok"`
	Data UploadSpeedTestData `json:"data"`
}

type UploadSpeedTestData struct {
	Bytes      int64 `json:"bytes"`
	DurationMS int64 `json:"duration_ms"`
}

type CreateSpeedTestShareEnvelope struct {
	OK   bool                     `json:"ok"`
	Data CreateSpeedTestShareData `json:"data"`
}

type CreateSpeedTestShareData struct {
	Code string `json:"code"`
	URL  string `json:"url"`
}

type SpeedTestProgress struct {
	Stage        string  `json:"stage"`
	Progress     float64 `json:"progress"`
	Speed        float64 `json:"speed"`
	Message      string  `json:"message"`
	TestID       string  `json:"test_id,omitempty"`
	ShareCode    string  `json:"share_code,omitempty"`
	DownloadMbps float64 `json:"download_mbps,omitempty"`
	UploadMbps   float64 `json:"upload_mbps,omitempty"`
	PingMs       float64 `json:"ping_ms,omitempty"`
	JitterMs     float64 `json:"jitter_ms,omitempty"`
	PacketLoss   float64 `json:"packet_loss,omitempty"`
}

type UserProfileEnvelope struct {
	OK   bool `json:"ok"`
	Data User `json:"data"`
}

type UserProfilePatchRequest struct {
	DisplayName       *string `json:"display_name,omitempty"`
	Bio               *string `json:"bio,omitempty"`
	Location          *string `json:"location,omitempty"`
	Website           *string `json:"website,omitempty"`
	Timezone          *string `json:"timezone,omitempty"`
	Language          *string `json:"language,omitempty"`
	Visibility        *string `json:"visibility,omitempty"`
	ShareShowUsername *bool   `json:"share_show_username,omitempty"`
}

type UserSettingsEnvelope struct {
	OK   bool             `json:"ok"`
	Data UserSettingsData `json:"data"`
}

type UserSettingsData struct {
	DisplayName string  `json:"display_name"`
	Bio         string  `json:"bio"`
	Location    string  `json:"location"`
	Website     string  `json:"website"`
	Timezone    *string `json:"timezone"`
}

type UserPrivacySettingsEnvelope struct {
	OK   bool                `json:"ok"`
	Data UserPrivacySettings `json:"data"`
}

type UserPrivacySettings struct {
	Visibility string `json:"visibility"`
	ShowEmail  bool   `json:"show_email"`
}

type UserPrivacySettingsPatchRequest struct {
	Visibility *string `json:"visibility,omitempty"`
	ShowEmail  *bool   `json:"show_email,omitempty"`
}

type UserConsentHistoryEnvelope struct {
	OK   bool                   `json:"ok"`
	Data UserConsentHistoryData `json:"data"`
}

type UserConsentHistoryData struct {
	Consents map[string]bool            `json:"consents"`
	History  []UserConsentHistoryRecord `json:"history"`
}

type UserConsentHistoryRecord struct {
	Category      string `json:"category"`
	Granted       bool   `json:"granted"`
	PolicyVersion string `json:"policy_version"`
	Source        string `json:"source"`
	OccurredAt    string `json:"occurred_at"`
}

type UserAppearanceSettingsEnvelope struct {
	OK   bool                   `json:"ok"`
	Data UserAppearanceSettings `json:"data"`
}

type UserAppearanceSettings struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
	ReduceMotion bool   `json:"reduce_motion"`
}

type UserAppearanceSettingsPatchRequest struct {
	Theme        *string `json:"theme,omitempty"`
	FontSize     *string `json:"font_size,omitempty"`
	DateFormat   *string `json:"date_format,omitempty"`
	TimeFormat   *string `json:"time_format,omitempty"`
	ReduceMotion *bool   `json:"reduce_motion,omitempty"`
}

type UserSettingsAccount struct {
	DisplayName string `json:"display_name"`
	Bio         string `json:"bio"`
	Location    string `json:"location"`
	Website     string `json:"website"`
	Timezone    string `json:"timezone"`
	Language    string `json:"language"`
}

type UserSettingsPrivacy struct {
	Visibility string `json:"visibility"`
	ShowEmail  bool   `json:"show_email"`
}

type UserSettingsNotifications struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

type UserNotificationPreferencesEnvelope struct {
	OK   bool                            `json:"ok"`
	Data UserNotificationPreferencesData `json:"data"`
}

type UserNotificationPreferencesData struct {
	Notifications UserSettingsNotifications `json:"notifications"`
}

type UserSettingsAppearance struct {
	Theme        string `json:"theme"`
	FontSize     string `json:"font_size"`
	ReduceMotion bool   `json:"reduce_motion"`
	DateFormat   string `json:"date_format"`
	TimeFormat   string `json:"time_format"`
}

type UserSettingsPatchRequest struct {
	DisplayName *string `json:"display_name,omitempty"`
	Bio         *string `json:"bio,omitempty"`
	Location    *string `json:"location,omitempty"`
	Website     *string `json:"website,omitempty"`
	Timezone    *string `json:"timezone,omitempty"`
}

type UserSettingsAccountPatch struct {
	DisplayName *string `json:"display_name,omitempty"`
	Bio         *string `json:"bio,omitempty"`
	Location    *string `json:"location,omitempty"`
	Website     *string `json:"website,omitempty"`
	Timezone    *string `json:"timezone,omitempty"`
	Language    *string `json:"language,omitempty"`
}

type UserSettingsPrivacyPatch struct {
	Visibility *string `json:"visibility,omitempty"`
	ShowEmail  *bool   `json:"show_email,omitempty"`
}

type UserSettingsNotificationsPatch struct {
	WebUI map[string]bool `json:"webui,omitempty"`
	Email map[string]bool `json:"email,omitempty"`
}

type UserSettingsAppearancePatch struct {
	Theme        *string `json:"theme,omitempty"`
	FontSize     *string `json:"font_size,omitempty"`
	ReduceMotion *bool   `json:"reduce_motion,omitempty"`
	DateFormat   *string `json:"date_format,omitempty"`
	TimeFormat   *string `json:"time_format,omitempty"`
}

type UserDevicesEnvelope struct {
	OK   bool     `json:"ok"`
	Data []Device `json:"data"`
}

type CreateUserDeviceRequest struct {
	Name string `json:"name"`
}

type CreateUserDeviceEnvelope struct {
	OK   bool   `json:"ok"`
	Data Device `json:"data"`
}

type DeleteUserDeviceEnvelope struct {
	OK   bool                 `json:"ok"`
	Data DeleteUserDeviceData `json:"data"`
}

type DeleteUserDeviceData struct {
	Status string `json:"status"`
}

type UserTokenListEnvelope struct {
	OK   bool            `json:"ok"`
	Data []UserTokenInfo `json:"data"`
}

type UserTokenEnvelope struct {
	OK   bool          `json:"ok"`
	Data UserTokenInfo `json:"data"`
}

type UserTokenInfo struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func UserTokenInfoFromToken(token *APIToken) UserTokenInfo {
	if token == nil {
		return UserTokenInfo{}
	}
	var lastUsedAt *time.Time
	if !token.LastUsed.IsZero() {
		lastUsedAt = &token.LastUsed
	}
	return UserTokenInfo{
		ID: token.ID, Name: token.Name, TokenPrefix: token.TokenPrefix, Scope: token.Scope,
		ExpiresAt: token.ExpiresAt, LastUsedAt: lastUsedAt, CreatedAt: token.CreatedAt,
	}
}

type CreateUserTokenRequest struct {
	Name      string  `json:"name"`
	Scope     *string `json:"scope,omitempty"`
	ExpiresIn *string `json:"expires_in,omitempty"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

type OneTimeUserTokenEnvelope struct {
	OK   bool                 `json:"ok"`
	Data OneTimeUserTokenData `json:"data"`
}

type OneTimeUserTokenData struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Token       string     `json:"token"`
	CreatedAt   time.Time  `json:"created_at"`
}

type RotatedUserTokenEnvelope struct {
	OK   bool                 `json:"ok"`
	Data RotatedUserTokenData `json:"data"`
}

type RotatedUserTokenData struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

type AdminTokenListEnvelope struct {
	OK   bool               `json:"ok"`
	Data AdminTokenListData `json:"data"`
}

type AdminTokenListData struct {
	Items []AdminTokenInfo `json:"items"`
	Count int              `json:"count"`
}

type AdminTokenInfo struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
}

func AdminTokenInfoFromToken(token *APIToken) AdminTokenInfo {
	if token == nil {
		return AdminTokenInfo{}
	}
	var lastUsedAt *time.Time
	if !token.LastUsed.IsZero() {
		lastUsedAt = &token.LastUsed
	}
	return AdminTokenInfo{
		ID: token.ID, Name: token.Name, TokenPrefix: token.TokenPrefix, TokenLast4: token.TokenLast4, Scope: token.Scope,
		ExpiresAt: token.ExpiresAt, LastUsedAt: lastUsedAt, CreatedAt: token.CreatedAt,
	}
}

type AdminTokenRotationEnvelope struct {
	OK   bool                   `json:"ok"`
	Data AdminTokenRotationData `json:"data"`
}

type AdminTokenRotationData struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Token       string     `json:"token"`
	CreatedAt   time.Time  `json:"created_at"`
}

type AdminProfileTokenEnvelope struct {
	OK   bool           `json:"ok"`
	Data AdminTokenInfo `json:"data"`
}

type AdminProfileTokenOneTimeEnvelope struct {
	OK   bool                         `json:"ok"`
	Data AdminProfileTokenOneTimeData `json:"data"`
}

type AdminProfileTokenOneTimeData struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	TokenLast4  string     `json:"token_last4"`
	Scope       string     `json:"scope"`
	ExpiresAt   *time.Time `json:"expires_at"`
	Token       string     `json:"token"`
	CreatedAt   time.Time  `json:"created_at"`
}

type RevokeUserTokenEnvelope struct {
	OK   bool                `json:"ok"`
	Data RevokeUserTokenData `json:"data"`
}

type RevokeUserTokenData struct {
	Status string `json:"status"`
}

type UserSecurityEnvelope struct {
	OK   bool             `json:"ok"`
	Data UserSecurityData `json:"data"`
}

type UserSecurityData struct {
	PasswordConfigured bool              `json:"password_configured"`
	ActiveSessions     int               `json:"active_sessions"`
	PasswordChangeURL  string            `json:"password_change_url"`
	Passkeys           []UserPasskeyInfo `json:"passkeys"`
}

type UserTOTPStatusEnvelope struct {
	OK   bool           `json:"ok"`
	Data UserTOTPStatus `json:"data"`
}

type UserTOTPStatus struct {
	Enabled               bool `json:"enabled"`
	RecoveryKeysRemaining int  `json:"recovery_keys_remaining"`
}

type UserTOTPStartRequest struct {
	CurrentPassword string `json:"current_password"`
}

type UserTOTPStartEnvelope struct {
	OK   bool          `json:"ok"`
	Data UserTOTPStart `json:"data"`
}

type UserTOTPStart struct {
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	QRCode     string `json:"qr_code"`
	Next       string `json:"next"`
}

type UserTOTPVerifyRequest struct {
	Code string `json:"code"`
}

type UserTOTPVerificationEnvelope struct {
	OK   bool                     `json:"ok"`
	Data UserTOTPVerificationData `json:"data"`
}

type UserTOTPVerificationData struct {
	RecoveryKeys              []string `json:"recovery_keys"`
	AcknowledgementID         string   `json:"acknowledgement_id"`
	RequiresSavedConfirmation bool     `json:"requires_saved_confirmation"`
}

type UserRecoveryKeysRegeneratedEnvelope struct {
	OK   bool                        `json:"ok"`
	Data UserRecoveryKeysRegenerated `json:"data"`
}

type UserRecoveryKeysRegenerated struct {
	RecoveryKeys []string `json:"recovery_keys"`
	Count        int      `json:"count"`
}

type UserTOTPDisableRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
	RecoveryCode    string `json:"recovery_code,omitempty"`
}

type UserRecoveryKeysRegenerateRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

type UserTOTPDisableEnvelope struct {
	OK   bool             `json:"ok"`
	Data UserTOTPDisabled `json:"data"`
}

type UserTOTPDisabled struct {
	Enabled bool `json:"enabled"`
}

type UserRecoveryKeysAckRequest struct {
	AcknowledgementID string `json:"acknowledgement_id"`
	Acknowledged      bool   `json:"acknowledged"`
}

type UserRecoveryKeysAckEnvelope struct {
	OK bool `json:"ok"`
}

type UserPasskeysEnvelope struct {
	OK   bool              `json:"ok"`
	Data []UserPasskeyInfo `json:"data"`
}

type UserPasskeyRegistrationStartRequest struct {
	Password string `json:"password"`
}

type UserPasskeyRegistrationStart struct {
	ChallengeID string         `json:"challenge_id"`
	PublicKey   map[string]any `json:"publicKey"`
}

type UserPasskeyRegistrationStartEnvelope struct {
	OK   bool                         `json:"ok"`
	Data UserPasskeyRegistrationStart `json:"data"`
}

type UserPasskeyRegistrationCompleteRequest struct {
	ChallengeID string         `json:"challenge_id"`
	Credential  map[string]any `json:"credential"`
	Name        string         `json:"name"`
}

type UserPasskeyRegistrationComplete struct {
	ID                        string   `json:"id"`
	Name                      string   `json:"name"`
	Active                    bool     `json:"active"`
	RecoveryKeys              []string `json:"recovery_keys,omitempty"`
	AcknowledgementID         string   `json:"acknowledgement_id,omitempty"`
	RequiresSavedConfirmation bool     `json:"requires_saved_confirmation,omitempty"`
}

type UserPasskeyRegistrationCompleteEnvelope struct {
	OK   bool                            `json:"ok"`
	Data UserPasskeyRegistrationComplete `json:"data"`
}

type UserPasskeyInfo struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Active    bool       `json:"active"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  *time.Time `json:"last_used,omitempty"`
}

type UserSessionsEnvelope struct {
	OK   bool             `json:"ok"`
	Data UserSessionsData `json:"data"`
}

type UserSessionsData struct {
	Sessions []UserSessionInfo `json:"sessions"`
}

type UserSessionInfo struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Current   bool      `json:"current"`
}

type RevokeUserSessionEnvelope struct {
	OK   bool                  `json:"ok"`
	Data RevokeUserSessionData `json:"data"`
}

type RevokeUserSessionData struct {
	Status string `json:"status"`
}

type HealthResponse struct {
	Project         HealthProject      `json:"project"`
	Status          string             `json:"status"`
	PendingRestart  bool               `json:"pending_restart,omitempty"`
	RestartReason   []string           `json:"restart_reason,omitempty"`
	DegradedReasons []string           `json:"degraded_reasons,omitempty"`
	Maintenance     *HealthMaintenance `json:"maintenance,omitempty"`
	Version         string             `json:"version"`
	GoVersion       string             `json:"go_version"`
	Build           HealthBuild        `json:"build"`
	Uptime          string             `json:"uptime"`
	Mode            string             `json:"mode"`
	Timestamp       time.Time          `json:"timestamp"`
	Cluster         HealthCluster      `json:"cluster"`
	Features        HealthFeatures     `json:"features"`
	Checks          HealthChecks       `json:"checks"`
	Stats           HealthStats        `json:"stats"`
}

type HealthMaintenance struct {
	Reason      string                  `json:"reason"`
	Message     string                  `json:"message"`
	Since       string                  `json:"since"`
	SelfHealing HealthSelfHealingStatus `json:"self_healing"`
}

type HealthSelfHealingStatus struct {
	Enabled     bool    `json:"enabled"`
	Exhausted   bool    `json:"exhausted"`
	Attempts    int     `json:"attempts"`
	LastAttempt *string `json:"last_attempt"`
	NextAttempt *string `json:"next_attempt"`
}

type HealthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type HealthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type HealthCluster struct {
	Enabled bool     `json:"enabled"`
	Status  string   `json:"status,omitempty"`
	Primary string   `json:"primary,omitempty"`
	Nodes   []string `json:"nodes,omitempty"`
	NodeCount int    `json:"node_count,omitempty"`
	Role    string   `json:"role,omitempty"`
}

type HealthFeatures struct {
	GeoIP string     `json:"geoip"`
	Cache HealthCache `json:"cache"`
	Tor   HealthTor  `json:"tor"`
	I2P   HealthI2P  `json:"i2p"`
}

type HealthCache struct {
	Fallback bool `json:"fallback"`
}

type HealthTor struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

type HealthI2P struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type HealthChecks struct {
	Database     string            `json:"database"`
	Cache        string            `json:"cache"`
	Disk         string            `json:"disk"`
	Scheduler    string            `json:"scheduler"`
	Cluster      string            `json:"cluster,omitempty"`
	Tor          string            `json:"tor,omitempty"`
	I2P          string            `json:"i2p,omitempty"`
	Dynamic      map[string]string `json:"-"`
	DynamicOrder []string          `json:"-"`
}

func (HealthChecks) OpenAPISchema() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}}
}

type HealthStats struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}

func (HealthStats) OpenAPISchema() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "number", "format": "double"}}
}
