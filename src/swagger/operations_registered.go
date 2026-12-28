package swagger

import (
	"net/http"
	"strings"
)

func registeredOperationsSupplement() []Operation {
	object := map[string]any{"type": "object", "additionalProperties": true}
	jsonObject := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "required": required, "properties": properties, "additionalProperties": false}
	}
	stringField := map[string]any{"type": "string"}
	pathParam := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": stringField}
	}
	requestBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := func(success string) map[string]any {
		successResponse := map[string]any{"description": "Operation completed"}
		if success != "204" && success != "101" {
			successResponse["content"] = map[string]any{"application/json": map[string]any{"schema": object}}
		}
		result := map[string]any{success: successResponse}
		result["400"] = map[string]any{"description": "Invalid request"}
		result["401"] = map[string]any{"description": "Authentication required"}
		return result
	}
	admin := func(method, path, id, summary, description, success string, body map[string]any) Operation {
		params := []map[string]any{pathParam("adminPath")}
		for _, part := range splitPath(path) {
			if isPathParameter(part) && part != "adminPath" {
				parameter := pathParam(part[1 : len(part)-1])
				if strings.Contains(path, "/moderation/users/") && part == "{id}" {
					parameter["description"] = "Integer for a fresh database; the unchanged stored text key for a database upgraded with TEXT user IDs."
					parameter["schema"] = map[string]any{"oneOf": []any{map[string]any{"type": "integer", "format": "int64"}, map[string]any{"type": "string"}}}
				}
				params = append(params, parameter)
			}
		}
		operation := Operation{Method: method, Path: path, OperationID: id, Summary: summary, Description: description, Auth: "operator", OperatorOnly: true, Parameters: params, Responses: responses(success), MCPExcluded: true}
		if body != nil {
			operation.RequestBody = requestBody(body)
		}
		return operation
	}
	user := func(method, path, id, summary, description, success string, body map[string]any) Operation {
		params := make([]map[string]any, 0)
		for _, part := range splitPath(path) {
			if isPathParameter(part) {
				params = append(params, pathParam(part[1:len(part)-1]))
			}
		}
		operation := Operation{Method: method, Path: path, OperationID: id, Summary: summary, Description: description, Auth: "owner", Parameters: params, Responses: responses(success), MCPExcluded: true}
		if body != nil {
			operation.RequestBody = requestBody(body)
		}
		return operation
	}
	adminUsername := "{username}"
	adminProfile := "/server/{adminPath}/" + adminUsername + "/profile"
	adminSecurity := adminProfile + "/security"
	adminPasskey := adminSecurity + "/passkey/{id}"
	adminSession := adminSecurity + "/sessions/{id}"
	operations := []Operation{
		{Path: "/server/auth/check", Method: http.MethodGet, OperationID: "checkBearerToken", Summary: "Check bearer token", Description: "Validate the supplied bearer credential without returning it. Agent tokens return their owner kind and agent scope.", Auth: "token", Responses: map[string]any{"200": map[string]any{"description": "Token is valid", "content": map[string]any{"application/json": map[string]any{"schema": jsonObject([]string{"kind"}, map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"operator", "owner", "user"}}, "scope": stringField})}}}, "401": map[string]any{"description": "Token is invalid"}}, MCPExcluded: true},
		{Path: "/api/mcp", Method: http.MethodPost, OperationID: "mcpEndpointAlias", Summary: "MCP JSON-RPC alias", Description: "Handle Streamable HTTP MCP requests through the direct API alias.", Auth: "token", RequestBody: requestBody(object), Responses: map[string]any{"200": map[string]any{"description": "MCP JSON-RPC response"}, "202": map[string]any{"description": "MCP notification accepted"}}, MCPExcluded: true},
		{Path: "/mcp", Method: http.MethodPost, OperationID: "mcpEndpointRootAlias", Summary: "MCP JSON-RPC root alias", Description: "Handle Streamable HTTP MCP requests through the root alias.", Auth: "token", RequestBody: requestBody(object), Responses: map[string]any{"200": map[string]any{"description": "MCP JSON-RPC response"}, "202": map[string]any{"description": "MCP notification accepted"}}, MCPExcluded: true},
		{Path: "/cli/binaries/{filename}", Method: http.MethodGet, OperationID: "downloadCLIBinary", Summary: "Download CLI binary", Description: "Download a published CLI binary for a supported operating system and architecture.", Auth: "none", Parameters: []map[string]any{pathParam("filename")}, Binary: "application/octet-stream", Responses: map[string]any{"200": map[string]any{"description": "CLI binary", "content": map[string]any{"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}, "404": map[string]any{"description": "Binary not found"}}, MCPExcluded: true},
		{Path: "/server/preferences", Method: http.MethodGet, OperationID: "getGuestPreferences", Summary: "Read guest preferences", Description: "Read the caller's theme, language, and supported preference-cookie values.", Auth: "none", Responses: responses("200"), MCPExcluded: true, GraphQLExcluded: "Personalized"},
		{Path: "/server/preferences", Method: http.MethodPost, OperationID: "updateGuestPreferences", Summary: "Update guest preferences", Description: "Apply valid preference values supplied in JSON; invalid or absent values return a validation error.", Auth: "none", RequestBody: requestBody(object), Responses: responses("200"), MCPExcluded: true},
		{Path: "/server/preferences/sync", Method: http.MethodGet, OperationID: "exportGuestPreferences", Summary: "Export guest preferences", Description: "Return the current preference state, share URL, and portable code.", Auth: "none", Responses: responses("200"), MCPExcluded: true, GraphQLExcluded: "Personalized"},
		{Path: "/server/preferences/sync/import", Method: http.MethodGet, OperationID: "importGuestPreferences", Summary: "Import guest preferences", Description: "Apply supported preferences from the provided share code or direct query parameters.", Auth: "none", Responses: responses("200"), MCPExcluded: true, GraphQLExcluded: "Stateful"},
		user(http.MethodPatch, "/users/email", "updateUserEmail", "Update account email", "Request an email change for the authenticated account; verification may be required before it takes effect.", "200", jsonObject([]string{"email"}, map[string]any{"email": map[string]any{"type": "string", "format": "email"}})),
		user(http.MethodPost, "/users/security/password", "changeUserPassword", "Change account password", "Change the authenticated user's password after verifying the current password.", "200", jsonObject([]string{"current_password", "new_password"}, map[string]any{"current_password": map[string]any{"type": "string", "writeOnly": true}, "new_password": map[string]any{"type": "string", "writeOnly": true}})),
		{Path: "/users/{username}", Method: http.MethodGet, OperationID: "getPublicUserProfile", Summary: "Read public user profile", Description: "Return profile fields the user has chosen to make public.", Auth: "none", Parameters: []map[string]any{pathParam("username")}, Responses: responses("200"), GraphQLExcluded: "Personalized"},
		user(http.MethodGet, "/users/notifications", "listUserNotifications", "List notifications", "List the authenticated user's notifications, newest first; unread=true filters unread items.", "200", nil),
		user(http.MethodDelete, "/users/notifications", "clearUserNotifications", "Clear notifications", "Clear the authenticated user's notification center while retaining audit events.", "200", nil),
		user(http.MethodGet, "/users/notifications/ws", "streamUserNotifications", "Stream notifications", "Upgrade to the authenticated user's live notification WebSocket channel.", "101", nil),
		user(http.MethodPost, "/users/notifications/read-all", "markAllUserNotificationsRead", "Mark notifications read", "Mark all notifications belonging to the authenticated user as read.", "200", jsonObject(nil, nil)),
		user(http.MethodPost, "/users/notifications/{notification_id}/read", "markUserNotificationRead", "Mark notification read", "Mark one notification belonging to the authenticated user as read.", "200", jsonObject(nil, nil)),
		admin(http.MethodGet, "/server/{adminPath}/admins/invites", "listAdminInvites", "List own administrator invites", "List only invitations created by the authenticated administrator without returning their URL or hash.", "200", nil),
		admin(http.MethodDelete, "/server/{adminPath}/admins/invites/{id}", "revokeAdminInvite", "Revoke own administrator invite", "Revoke an invitation created by the authenticated administrator; another administrator's invitation returns 404.", "200", nil),
		admin(http.MethodPost, "/server/{adminPath}/admins/invite", "createAdminInvite", "Create administrator invite", "Create an anonymous administrator invitation and return its one-time URL.", "201", jsonObject(nil, map[string]any{"expires_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "max_uses": map[string]any{"type": "integer", "minimum": 0, "default": 1}})),
		admin(http.MethodGet, "/server/{adminPath}/users", "listModeratedUsers", "List regular users", "List regular user accounts for administrator moderation.", "200", nil),
		admin(http.MethodPost, "/server/{adminPath}/users", "createModeratedUser", "Create regular user", "Create a pending-activation account with no password hash and a one-use activation link that expires after 24 hours. The link is emailed when SMTP is available; otherwise it is returned once. The response includes a masked email, pending_activation status, the nullable activation URL, and delivery state.", "201", jsonObject([]string{"username", "email"}, map[string]any{"username": stringField, "email": map[string]any{"type": "string", "format": "email"}, "role": map[string]any{"type": "string", "enum": []string{"admin", "moderator", "user"}, "default": "user"}})),
		admin(http.MethodGet, "/server/{adminPath}/users/invites", "listUserInvites", "List user invitations", "List regular-user invitation codes.", "200", nil),
		admin(http.MethodPost, "/server/{adminPath}/users/invites", "createUserInvite", "Create user invitation", "Create a single-use invitation bound to a username and role; return its raw code once.", "201", jsonObject([]string{"username"}, map[string]any{"username": stringField, "expires_at": map[string]any{"type": []string{"string", "null"}, "format": "date-time"}, "role": stringField})),
		admin(http.MethodGet, "/server/{adminPath}/users/invites/{id}", "getUserInvite", "Read user invitation", "Read invitation details by identifier.", "200", nil),
		admin(http.MethodDelete, "/server/{adminPath}/users/invites/{id}", "revokeUserInvite", "Revoke user invitation", "Revoke a user invitation while retaining its audit record.", "200", nil),
		admin(http.MethodGet, "/server/{adminPath}/moderation/users", "listModerationUsers", "List users for moderation", "List regular users and moderation status.", "200", nil),
		admin(http.MethodGet, "/server/{adminPath}/moderation/users/{id}", "getModerationUser", "Read moderation details", "Read one regular user's moderation details and coarse activity history.", "200", nil),
		admin(http.MethodDelete, "/server/{adminPath}/moderation/users/{id}", "deleteModeratedUser", "Delete regular user", "Soft-delete a user after exact username confirmation and a reason of 10 to 500 characters.", "202", jsonObject([]string{"confirm", "username", "reason"}, map[string]any{"confirm": map[string]any{"type": "boolean", "enum": []bool{true}}, "username": stringField, "reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500}})),
		admin(http.MethodPost, "/server/{adminPath}/moderation/users/{id}/disable", "disableModeratedUser", "Disable regular user", "Disable the account, revoke active sessions, and return its disabled state.", "200", jsonObject(nil, nil)),
		admin(http.MethodPost, "/server/{adminPath}/moderation/users/{id}/enable", "enableModeratedUser", "Enable regular user", "Enable the account unless email verification is still pending.", "200", jsonObject(nil, nil)),
		admin(http.MethodPost, "/server/{adminPath}/moderation/users/{id}/password-reset", "sendModeratedUserPasswordReset", "Send password reset link", "Send a reset link without returning the link or password; reason is 10 to 500 characters.", "202", jsonObject([]string{"reason"}, map[string]any{"reason": map[string]any{"type": "string", "minLength": 10, "maxLength": 500}})),
		admin(http.MethodGet, adminProfile+"/security", "getAdminOwnSecurity", "Read administrator security status", "Read the signed-in administrator's TOTP, passkey, and recovery-key status.", "200", nil),
		admin(http.MethodPost, adminProfile+"/password", "changeAdminOwnPassword", "Change administrator password", "Change the signed-in administrator's password after verifying the current password.", "204", jsonObject([]string{"current_password", "new_password"}, map[string]any{"current_password": map[string]any{"type": "string", "writeOnly": true}, "new_password": map[string]any{"type": "string", "writeOnly": true}})),
		admin(http.MethodGet, adminProfile+"/security/sessions", "listAdminOwnSessions", "List administrator sessions", "List sessions owned by the signed-in administrator, identifying the current session.", "200", nil),
		admin(http.MethodDelete, adminSession, "revokeAdminOwnSession", "Revoke administrator session", "End one of the signed-in administrator's sessions; the current session cannot be revoked.", "204", nil),
		admin(http.MethodPost, adminProfile+"/security/reauthenticate/passkey/challenge", "createAdminPasskeyReauthenticationChallenge", "Create administrator passkey challenge", "Issue a five-minute, single-use WebAuthn assertion challenge bound to the signed-in administrator and authentication fingerprint.", "200", object),
		admin(http.MethodPost, adminProfile+"/security/passkey/setup", "startAdminPasskeySetup", "Start administrator passkey setup", "Verify the current password and create WebAuthn registration options and a one-use challenge.", "200", object),
		admin(http.MethodPost, adminProfile+"/security/passkey/register", "registerAdminPasskey", "Register administrator passkey", "Complete WebAuthn registration and return recovery keys once for acknowledgement.", "200", object),
		admin(http.MethodPatch, adminPasskey, "renameAdminPasskey", "Rename administrator passkey", "Set a passkey metadata name between 1 and 64 Unicode characters.", "200", jsonObject([]string{"name"}, map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}})),
		admin(http.MethodDelete, adminPasskey, "revokeAdminPasskey", "Revoke administrator passkey", "Revoke the identified passkey owned by the signed-in administrator.", "204", nil),
		admin(http.MethodPost, adminProfile+"/security/totp/setup", "startAdminTOTPSetup", "Start administrator TOTP setup", "Verify the current password and return an authenticator secret and QR payload.", "200", object),
		admin(http.MethodPost, adminProfile+"/security/totp/verify", "verifyAdminTOTPSetup", "Verify administrator TOTP setup", "Verify the authenticator code and return recovery keys once pending acknowledgement.", "200", jsonObject([]string{"code"}, map[string]any{"code": stringField})),
		admin(http.MethodPost, adminProfile+"/security/totp/disable", "disableAdminTOTP", "Disable administrator TOTP", "Disable TOTP after current-password verification and exactly one second-factor proof.", "200", object),
		admin(http.MethodPost, adminProfile+"/security/totp/recovery-keys", "regenerateAdminRecoveryKeys", "Regenerate administrator recovery keys", "Replace the recovery keys after current-password verification and any required second factor.", "200", object),
		admin(http.MethodPost, adminSecurity+"/recovery-keys/ack", "acknowledgeAdminRecoveryKeys", "Acknowledge administrator recovery keys", "Activate the pending credential bound to the one-time acknowledgement ID.", "200", jsonObject([]string{"acknowledgement_id", "acknowledged"}, map[string]any{"acknowledgement_id": stringField, "acknowledged": map[string]any{"type": "boolean", "enum": []bool{true}}})),
		{Path: "/server/auth/external/username", Method: http.MethodPost, OperationID: "completeExternalUsername", Summary: "Confirm external account username", Description: "Complete an external sign-in handoff using its request ID and a selected username.", Auth: "none", RequestBody: requestBody(jsonObject([]string{"request_id", "username"}, map[string]any{"request_id": map[string]any{"type": "string", "writeOnly": true}, "username": stringField})), Responses: map[string]any{"200": map[string]any{"description": "External sign-in completed", "content": map[string]any{"application/json": map[string]any{"schema": object}}}, "400": map[string]any{"description": "Invalid or expired handoff"}, "409": map[string]any{"description": "Username unavailable"}}, MCPExcluded: true},
	}
	return operations
}

func splitPath(path string) []string {
	parts := make([]string, 0)
	for _, part := range strings.Split(path, "/") {
		if part != "" {
			parts = append(parts, part)
		}
	}
	return parts
}

func isPathParameter(part string) bool {
	return len(part) > 2 && part[0] == '{' && part[len(part)-1] == '}'
}
