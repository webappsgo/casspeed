package server

var requiredUserNotificationEvents = map[string]struct{}{
	"password_changed":   {},
	"two_factor_changed": {},
	"login_alert":        {},
	"recovery_key_used":  {},
	"recovery_keys_low":  {},
}

var requiredUserNotificationEmailEvents = map[string]struct{}{
	"password_changed":   {},
	"two_factor_changed": {},
	"login_alert":        {},
	"recovery_key_used":  {},
	"recovery_keys_low":  {},
}

func userNotificationWebUIDefaults() map[string]bool {
	return map[string]bool{
		"password_changed": true, "two_factor_changed": true, "login_alert": true,
		"recovery_key_used": true, "recovery_keys_low": true,
		"api_token_created": true, "api_token_revoked": true, "profile_updated": true,
		"agent_status": true,
	}
}

func userNotificationEmailDefaults() map[string]bool {
	return map[string]bool{
		"password_changed": true, "two_factor_changed": true, "login_alert": true,
		"recovery_key_used": true, "recovery_keys_low": true,
	}
}
