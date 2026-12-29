package swagger

import (
	"net/http"
	"strings"
)

// adminOperations declares operator APIs whose contracts are not declared in
// the core registry. The responses intentionally use object schemas because
// these endpoints expose envelopes owned by separate server packages.
func adminOperations() []Operation {
	adminPath := map[string]any{"name": "adminPath", "in": "path", "required": true, "schema": map[string]any{"type": "string"}}
	object := map[string]any{"type": "object", "additionalProperties": true}
	request := func() map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object}}}
	}
	response := func(code string) map[string]any {
		if code == "101" {
			return map[string]any{code: map[string]any{"description": "WebSocket upgrade accepted"}}
		}
		return map[string]any{code: map[string]any{"description": "Operation result", "content": map[string]any{"application/json": map[string]any{"schema": object}}}}
	}
	op := func(method, path, id, summary, description, code string, hasBody bool) Operation {
		params := []map[string]any{adminPath}
		for _, segment := range strings.Split(path, "/") {
			if strings.HasPrefix(segment, "{") && segment != "{adminPath}" {
				params = append(params, map[string]any{"name": strings.Trim(segment, "{}"), "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
			}
		}
		item := Operation{Method: method, Path: path, OperationID: id, Summary: summary, Description: description, Auth: "operator", OperatorOnly: true, Parameters: params, Responses: response(code), ResponseCode: code, MCPExcluded: true}
		if hasBody {
			item.RequestBody = request()
		}
		return item
	}
	operations := []Operation{
		op(http.MethodGet, "/server/{adminPath}/{username}/notifications", "listAdminNotifications", "List administrator notifications", "Return notifications for the named administrator.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/{username}/notifications/ws", "streamAdminNotifications", "Stream administrator notifications", "Upgrade to a same-origin WebSocket for live administrator notifications.", "101", false),
		op(http.MethodDelete, "/server/{adminPath}/{username}/notifications", "clearAdminNotifications", "Clear administrator notifications", "Clear notifications for the named administrator.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/{username}/notifications/read-all", "readAllAdminNotifications", "Mark notifications read", "Mark all notifications for the named administrator as read.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/{username}/notifications/{notificationID}/read", "readAdminNotification", "Mark notification read", "Mark one notification as read for the named administrator.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/{username}/notifications/preferences", "getAdminNotificationPreferences", "Get notification preferences", "Return notification delivery preferences for the named administrator.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/{username}/notifications/preferences", "updateAdminNotificationPreferences", "Update notification preferences", "Update notification delivery preferences for the named administrator.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/setup", "getAdminSetup", "Read administrator setup", "Return the current administrator first-run setup state.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/setup/verify", "verifyAdminSetup", "Verify administrator setup", "Verify setup prerequisites and the setup credential.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/recovery", "recoverAdminCredentials", "Recover administrator credentials", "Replace the primary administrator password and profile token using a recovery-scoped setup credential.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/account", "createInitialAdminAccount", "Create initial administrator", "Create the initial administrator account during first-run setup.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/token", "verifyAdminSetupToken", "Verify setup token", "Verify the one-time setup token.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/config", "saveAdminSetupConfig", "Save setup configuration", "Validate and save initial server configuration.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/security", "saveAdminSetupSecurity", "Save setup security", "Configure administrator security during first-run setup.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/services", "saveAdminSetupServices", "Configure setup services", "Configure optional services during first-run setup.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/complete", "completeAdminSetup", "Complete administrator setup", "Finalize first-run setup.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/totp/setup", "setupAdminTOTP", "Set up administrator TOTP", "Create a TOTP enrollment for the administrator setup flow.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/totp/verify", "verifyAdminTOTP", "Verify administrator TOTP", "Verify a TOTP code during administrator setup.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/setup/totp/recovery-keys/ack", "ackAdminRecoveryKeys", "Acknowledge recovery keys", "Acknowledge that administrator recovery keys were saved.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/network", "getAdminNetworkSettings", "Get network settings", "Return server network and proxy configuration.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/network", "updateAdminNetworkSettings", "Update network settings", "Validate and save server network and proxy configuration.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/network/geoip", "getAdminGeoIPSettings", "Get GeoIP settings", "Return GeoIP provider configuration and database status.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/network/geoip", "updateAdminGeoIPSettings", "Update GeoIP settings", "Validate and save GeoIP provider configuration.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/network/geoip/update", "updateAdminGeoIPDatabase", "Update GeoIP database", "Start a GeoIP database update.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/privacy", "getAdminPrivacySettings", "Get privacy settings", "Return server privacy and retention settings.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/privacy", "updateAdminPrivacySettings", "Update privacy settings", "Validate and save server privacy and retention settings.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/security/reports", "listAdminSecurityReports", "List security reports", "Return submitted security reports for operator review.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/security/reports/{tracking_id}", "getAdminSecurityReport", "Get security report", "Return a security report by tracking identifier.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/security/reports/{tracking_id}", "updateAdminSecurityReport", "Update security report", "Update the status and operator notes for a security report.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/ssl/renew", "renewAdminSSLCertificate", "Renew SSL certificate", "Start certificate renewal.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/status", "getAdminServerStatus", "Get server status", "Return operator server status and readiness information.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/stats", "getAdminServerStats", "Get server statistics", "Return operator server usage and runtime statistics.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/restart", "restartAdminServer", "Restart server", "Request a controlled server restart.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/admins/count", "countAdminAccounts", "Count administrator accounts", "Return the number of administrator accounts.", "200", false),
		op(http.MethodDelete, "/server/{adminPath}/admins/{username}", "deleteAdminAccount", "Delete administrator account", "Delete the named administrator account.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/admins/{username}/disable", "disableAdminAccount", "Disable administrator account", "Disable the named administrator account.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/admins/{username}/enable", "enableAdminAccount", "Enable administrator account", "Enable the named administrator account.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/backup", "listAdminBackups", "List backups", "List available server backups.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/backup", "createAdminBackup", "Create backup", "Create a verified server backup. An optional password encrypts this archive.", "201", true),
		op(http.MethodGet, "/server/{adminPath}/backup/settings", "getAdminBackupSettings", "Get backup settings", "Return backup scheduling, retention, and derived encryption state without returning the password.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/backup/settings", "updateAdminBackupSettings", "Update backup settings", "Validate and save partial nested backup settings. Unknown keys return 400 and invalid values return 422.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/backup/restore", "restoreAdminBackup", "Restore backup", "Restore server data from a selected backup.", "202", true),
		op(http.MethodPost, "/server/{adminPath}/backup/test", "testAdminBackup", "Verify backup", "Verify one named archive or the default restore set. Encrypted archives require their password.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/backup/{id}/download", "downloadAdminBackup", "Download backup", "Download a server backup archive.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/backup/{id}", "getAdminBackup", "Get backup details", "Return metadata for one backup.", "200", false),
		op(http.MethodDelete, "/server/{adminPath}/backup/{id}", "deleteAdminBackup", "Delete backup", "Delete one stored backup.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/branding", "getAdminBranding", "Get branding settings", "Return custom server branding settings.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/branding", "updateAdminBranding", "Update branding settings", "Validate and save custom server branding settings.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/footer", "getAdminFooter", "Get footer settings", "Return custom footer content.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/footer", "updateAdminFooter", "Update footer settings", "Validate and save custom footer content.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/announcements", "getAdminAnnouncements", "Get announcements", "Return active and scheduled announcements.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/announcements", "updateAdminAnnouncements", "Update announcements", "Create, update, or remove announcements.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/web", "getAdminWebSettings", "Get web settings", "Return public web configuration.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/web", "updateAdminWebSettings", "Update web settings", "Validate and save public web configuration.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/web/robots", "getAdminRobots", "Get robots policy", "Return the configured robots policy.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/web/robots", "updateAdminRobots", "Update robots policy", "Validate and save the robots policy.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/web/robots/preview", "previewAdminRobots", "Preview robots policy", "Render the configured robots policy preview.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/web/security", "getAdminWebSecurity", "Get web security policy", "Return configured web security headers and policy.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/web/security", "updateAdminWebSecurity", "Update web security policy", "Validate and save configured web security headers and policy.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/web/security/preview", "previewAdminWebSecurity", "Preview web security policy", "Render the configured web security policy preview.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/web/well-known", "getAdminWellKnown", "Get well-known resources", "Return configured well-known resource definitions.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/web/well-known/preview/{name}", "previewAdminWellKnown", "Preview well-known resource", "Render a named well-known resource preview.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/email", "getAdminEmailSettings", "Get email settings", "Return outbound email configuration without secret values.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/email", "updateAdminEmailSettings", "Update email settings", "Validate and save outbound email configuration.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/email/test", "testAdminEmail", "Send test email", "Send a test message using the configured email transport.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/email/templates", "listAdminEmailTemplates", "List email templates", "List available email templates.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/email/templates/{name}", "getAdminEmailTemplate", "Get email template", "Return one email template.", "200", false),
		op(http.MethodPut, "/server/{adminPath}/email/templates/{name}", "updateAdminEmailTemplate", "Update email template", "Validate and save one email template.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/email/templates/{name}/reset", "resetAdminEmailTemplate", "Reset email template", "Restore one email template to its built-in content.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/email/templates/{name}/preview", "previewAdminEmailTemplate", "Preview email template", "Render an email template preview.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/email/templates/{name}/test", "testAdminEmailTemplate", "Test email template", "Send a test message rendered from one email template.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/security/auth/saml/providers/{provider}/metadata", "getAdminSAMLMetadata", "Get SAML provider metadata", "Return service provider metadata for a configured SAML provider.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/security/auth/saml/providers/{provider}/certificate", "updateAdminSAMLCertificate", "Update SAML certificate", "Validate and store a SAML provider certificate.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/scheduler", "listAdminScheduledTasks", "List scheduled tasks", "List configured scheduled tasks.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/scheduler/{id}", "getAdminScheduledTask", "Get scheduled task", "Return one scheduled task definition.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/scheduler/{id}/history", "getAdminScheduledTaskHistory", "Get scheduled task history", "Return execution history for one scheduled task.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/scheduler/{id}", "updateAdminScheduledTask", "Update scheduled task", "Validate and save a scheduled task definition.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/scheduler/{id}/run", "runAdminScheduledTask", "Run scheduled task", "Run one scheduled task immediately.", "202", true),
		op(http.MethodPost, "/server/{adminPath}/scheduler/{id}/enable", "enableAdminScheduledTask", "Enable scheduled task", "Enable one scheduled task.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/scheduler/{id}/disable", "disableAdminScheduledTask", "Disable scheduled task", "Disable one scheduled task.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/pages/privacy", "getAdminPrivacyPage", "Get privacy page content", "Return editable privacy page content.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/pages/privacy", "updateAdminPrivacyPage", "Update privacy page content", "Validate and save privacy page content.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/pages", "listAdminPages", "List managed pages", "List editable public pages.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/pages/{section}", "getAdminPageSection", "Get page section", "Return one editable public page section.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/pages/{section}", "updateAdminPageSection", "Update page section", "Validate and save one public page section.", "200", true),
		op(http.MethodDelete, "/server/{adminPath}/pages/{section}", "deleteAdminPageSection", "Delete page section", "Delete one custom public page section.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/pages/{page}/preview", "previewAdminPage", "Preview public page", "Render a preview of an editable public page.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/logs", "listAdminLogs", "List log types", "List available server log streams.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/logs/settings", "getAdminLogSettings", "Get log settings", "Return log formats and remote syslog settings without exposing secrets.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/logs/settings", "updateAdminLogSettings", "Update log settings", "Validate and hot-apply log format and syslog settings.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/logs/{type}/export", "exportAdminLog", "Export log entries", "Download filtered entries from one allowlisted log stream.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/logs/security/fail2ban", "getAdminFail2BanRules", "Get Fail2ban rules", "Generate Fail2ban filter and jail files without installing them.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/logs/test-format", "testAdminLogFormat", "Test log format", "Render a fixed sample entry without writing to a log or contacting a sink.", "200", true),
		op(http.MethodPut, "/server/{adminPath}/settings/database", "saveAdminDatabaseSettings", "Save database settings", "Validate and save replacement database settings for the next start without changing the live database.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/settings/database/test", "testAdminDatabaseConnection", "Test database connection", "Check a submitted database connection without saving settings or running migrations.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/security/blocked-ips", "listAdminBlockedIPs", "List blocked IP addresses", "List IP addresses blocked by security controls.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/security/blocked-ips", "createAdminIPBlock", "Block IP address", "Add an IP address or network to the block list.", "201", true),
		op(http.MethodPost, "/server/{adminPath}/security/blocked-ips/bulk", "bulkManageAdminIPBlocks", "Manage IP blocks in bulk", "Apply a batch of IP block operations.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/security/blocked-ips/export", "exportAdminIPBlocks", "Export IP blocks", "Export blocked IP addresses.", "200", false),
		op(http.MethodDelete, "/server/{adminPath}/security/blocked-ips/expired", "removeExpiredAdminIPBlocks", "Remove expired IP blocks", "Remove expired IP block entries.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/security/blocked-ips/{ip}", "getAdminIPBlock", "Get IP block", "Return one blocked IP address record.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/security/blocked-ips/{ip}", "updateAdminIPBlock", "Update IP block", "Update expiration or reason for one IP block.", "200", true),
		op(http.MethodDelete, "/server/{adminPath}/security/blocked-ips/{ip}", "deleteAdminIPBlock", "Remove IP block", "Remove one blocked IP address record.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/security/allowlist", "listAdminAllowlist", "List allowlist entries", "List IP address allowlist entries.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/security/allowlist", "createAdminAllowlistEntry", "Add allowlist entry", "Add an IP address or network to the allowlist.", "201", true),
		op(http.MethodGet, "/server/{adminPath}/security/allowlist/check/{ip}", "checkAdminAllowlist", "Check allowlist", "Check whether an IP address matches the allowlist.", "200", false),
		op(http.MethodDelete, "/server/{adminPath}/security/allowlist/{id}", "deleteAdminAllowlistEntry", "Remove allowlist entry", "Remove one allowlist entry.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/security/locked-accounts", "listAdminLockedAccounts", "List locked accounts", "List accounts currently locked by security controls.", "200", false),
		op(http.MethodDelete, "/server/{adminPath}/security/locked-accounts/{kind}/{id}", "unlockAdminAccount", "Unlock account", "Remove a security lock from one account.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/security/settings", "getAdminSecuritySettings", "Get security settings", "Return server security policy settings.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/security/settings", "updateAdminSecuritySettings", "Update security settings", "Validate and save server security policy settings.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/security/auth", "getAdminAuthSettings", "Get authentication settings", "Return authentication provider settings without secret values.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/security/auth", "updateAdminAuthSettings", "Update authentication settings", "Validate and save authentication provider settings.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/security/ratelimit", "getAdminRateLimitSettings", "Get rate limit settings", "Return rate limit policy configuration.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/security/ratelimit", "updateAdminRateLimitSettings", "Update rate limit settings", "Validate and save rate limit policy configuration.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/network/blocklists", "getAdminBlocklists", "Get blocklist configuration", "Return configured blocklist sources and update status.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/network/blocklists", "updateAdminBlocklists", "Update blocklist configuration", "Validate and save blocklist configuration.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/network/blocklists/sources", "createAdminBlocklistSource", "Add blocklist source", "Add a blocklist source.", "201", true),
		op(http.MethodPatch, "/server/{adminPath}/network/blocklists/sources/{id}", "updateAdminBlocklistSource", "Update blocklist source", "Update one blocklist source.", "200", true),
		op(http.MethodDelete, "/server/{adminPath}/network/blocklists/sources/{id}", "deleteAdminBlocklistSource", "Delete blocklist source", "Remove one blocklist source.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/network/blocklists/update", "updateAdminBlocklistsNow", "Update blocklists", "Start an update of all blocklist sources.", "202", true),
		op(http.MethodPost, "/server/{adminPath}/network/blocklists/update/{id}", "updateAdminBlocklistNow", "Update one blocklist", "Start an update of one blocklist source.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/network/blocklists/stats", "getAdminBlocklistStats", "Get blocklist statistics", "Return blocklist entry and update statistics.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/network/blocklists/check/{ip}", "checkAdminBlocklists", "Check blocklists", "Check whether an IP address matches configured blocklists.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance", "getAdminComplianceStatus", "Get compliance status", "Return compliance framework status and current control coverage.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance/standards", "getAdminComplianceStandards", "Get compliance standards", "Return configured compliance standards.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/compliance/standards", "updateAdminComplianceStandards", "Update compliance standards", "Validate and save compliance standard settings.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/compliance/report", "createAdminComplianceReport", "Create compliance report", "Generate a compliance report.", "202", true),
		op(http.MethodGet, "/server/{adminPath}/compliance/report/{report_id}", "getAdminComplianceReport", "Get compliance report", "Return a generated compliance report.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance/audit", "listAdminComplianceAudit", "List compliance audit events", "Return compliance related audit events.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance/breaches", "listAdminBreaches", "List security breaches", "List recorded security breaches.", "200", false),
		op(http.MethodPost, "/server/{adminPath}/compliance/breaches", "createAdminBreach", "Record security breach", "Record a security breach.", "201", true),
		op(http.MethodGet, "/server/{adminPath}/compliance/breaches/{breach_id}", "getAdminBreach", "Get security breach", "Return a security breach record.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/compliance/breaches/{breach_id}", "updateAdminBreach", "Update security breach", "Update breach details and status.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/compliance/breaches/{breach_id}/investigate", "investigateAdminBreach", "Investigate security breach", "Record investigation activity for a breach.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/compliance/breaches/{breach_id}/contain", "containAdminBreach", "Contain security breach", "Record containment actions for a breach.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/compliance/breaches/{breach_id}/notify", "notifyAdminBreach", "Notify affected parties", "Record required breach notifications.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/compliance/breaches/{breach_id}/resolve", "resolveAdminBreach", "Resolve security breach", "Mark a breach resolved with closure details.", "200", true),
		op(http.MethodGet, "/server/{adminPath}/compliance/breaches/{breach_id}/affected", "listAdminBreachAffected", "List affected parties", "Return affected parties for a breach.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance/breaches/{breach_id}/timeline", "getAdminBreachTimeline", "Get breach timeline", "Return the event timeline for a breach.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/compliance/breaches/{breach_id}/report", "getAdminBreachReport", "Get breach report", "Return the report for a breach.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/nodes", "listAdminNodes", "List cluster nodes", "List registered cluster nodes and their status.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/nodes/{node}", "getAdminNode", "Get cluster node", "Return details for one cluster node.", "200", false),
		op(http.MethodGet, "/server/{adminPath}/nodes/settings", "getAdminNodeSettings", "Get cluster settings", "Return cluster membership and synchronization settings.", "200", false),
		op(http.MethodPatch, "/server/{adminPath}/nodes/settings", "updateAdminNodeSettings", "Update cluster settings", "Validate and save cluster membership settings.", "200", true),
		op(http.MethodPost, "/server/{adminPath}/nodes/tokens", "createAdminNodeToken", "Create node join token", "Issue a short-lived one-use token for joining a node.", "201", true),
		op(http.MethodPost, "/server/{adminPath}/nodes/leave", "removeAdminNode", "Remove cluster node", "Remove this server from its cluster.", "200", true),
	}
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		base := "/server/{adminPath}/security/auth/" + kind + "/providers"
		prefix := strings.ToUpper(kind)
		operations = append(operations,
			op(http.MethodGet, base, "listAdmin"+prefix+"Providers", "List "+strings.ToUpper(kind)+" providers", "List configured "+strings.ToUpper(kind)+" providers without exposing secret values.", "200", false),
			op(http.MethodPost, base, "createAdmin"+prefix+"Provider", "Create "+strings.ToUpper(kind)+" provider", "Validate and add a "+strings.ToUpper(kind)+" provider.", "201", true),
			op(http.MethodGet, base+"/{provider}", "getAdmin"+prefix+"Provider", "Get "+strings.ToUpper(kind)+" provider", "Return one "+strings.ToUpper(kind)+" provider without secret values.", "200", false),
			op(http.MethodPatch, base+"/{provider}", "updateAdmin"+prefix+"Provider", "Update "+strings.ToUpper(kind)+" provider", "Validate and update one "+strings.ToUpper(kind)+" provider.", "200", true),
			op(http.MethodDelete, base+"/{provider}", "deleteAdmin"+prefix+"Provider", "Delete "+strings.ToUpper(kind)+" provider", "Remove one "+strings.ToUpper(kind)+" provider.", "200", false),
			op(http.MethodPost, base+"/{provider}/test", "testAdmin"+prefix+"Provider", "Test "+strings.ToUpper(kind)+" provider", "Test connectivity and configuration for one "+strings.ToUpper(kind)+" provider.", "200", true),
		)
	}
	for index := range operations {
		switch operations[index].OperationID {
		case "createAdminComplianceReport":
			operations[index].RequestBody["required"] = false
		case "getAdminComplianceReport":
			operations[index].Description = "Return 202 while the report is queued or running, 200 with its immutable snapshot when ready, 500 with code REPORT_FAILED when generation failed, or 404 when unknown or expired."
			operations[index].Response = ComplianceReport{}
			operations[index].ResponseCode = "200"
			operations[index].Responses = map[string]any{
				"200": response("200")["200"],
				"202": response("202")["202"],
				"404": response("404")["404"],
				"500": response("500")["500"],
			}
		}
	}
	return operations
}
