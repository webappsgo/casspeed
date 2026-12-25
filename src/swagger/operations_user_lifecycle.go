package swagger

import "github.com/casapps/casspeed/src/server/model"

type userLifecycleEnvelope[T any] struct {
	OK   bool `json:"ok"`
	Data T    `json:"data"`
}

type userDataRequestCreated struct {
	RequestID string `json:"request_id"`
	StatusURL string `json:"status_url"`
}

type userDataDeletionCreated struct {
	RequestID        string `json:"request_id"`
	Status           string `json:"status"`
	StatusURL        string `json:"status_url"`
	StatusCapability string `json:"status_capability"`
	DueAt            string `json:"due_at"`
}

type userReauthenticationRequest struct {
	Password     string                 `json:"password"`
	SecondFactor *userSecondFactorProof `json:"second_factor,omitempty"`
}

type userSecondFactorProof struct {
	Type        string `json:"type"`
	Proof       any    `json:"proof"`
	ChallengeID string `json:"challenge_id,omitempty"`
}

type userConsentPatchRequest struct {
	Consents map[string]bool `json:"consents"`
}

type userConsentImportRequest struct {
	CookieConsent string `json:"cookie_consent"`
}

type userAvatarSettingsRequest struct {
	Type string `json:"type"`
}

type userAvatarData struct {
	Type string            `json:"type"`
	URL  string            `json:"url"`
	URLs map[string]string `json:"urls"`
}

// userLifecycleOperations declares self-service data-rights, consent,
// reauthentication, and avatar endpoints.
func userLifecycleOperations() []Operation {
	jsonBody := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	pathParam := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": map[string]any{"type": "string"}}
	}
	responses := func(descriptions map[string]string) map[string]any {
		result := make(map[string]any, len(descriptions))
		for status, description := range descriptions {
			schema := map[string]any{
				"type":     "object",
				"required": []string{"ok", "error", "message"},
				"properties": map[string]any{
					"ok":      map[string]any{"type": "boolean", "enum": []bool{false}},
					"error":   map[string]any{"type": "string"},
					"message": map[string]any{"type": "string"},
					"details": map[string]any{"type": "object", "additionalProperties": true},
				},
			}
			result[status] = map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
		}
		return result
	}
	return []Operation{
		{Path: "/users/data/export", Method: "POST", OperationID: "requestUserDataExport", Summary: "Request personal data export", Description: "Queue an export of the authenticated user's data after consuming a fresh, session-bound identity proof. Returns 202 with a request ID and status URL.", Auth: "owner", ResponseCode: "202", Response: userLifecycleEnvelope[userDataRequestCreated]{}, Responses: responses(map[string]string{"202": "Export request queued", "401": "Authentication or fresh identity proof required", "429": "Export request rate limit exceeded", "503": "Data export unavailable"})},
		{Path: "/users/data/export/{id}", Method: "GET", OperationID: "downloadUserDataExport", Summary: "Download personal data export", Description: "Download the authenticated user's ready export before it expires. The response is the exported JSON document and is never available to another account.", Auth: "owner", Parameters: []map[string]any{pathParam("id")}, ResponseContentType: "application/json", Responses: responses(map[string]string{"200": "Export JSON downloaded", "404": "Export not found or not ready", "503": "Export file unavailable"})},
		{Path: "/users/data/requests/{request_id}", Method: "GET", OperationID: "getUserDataRequest", Summary: "Read personal data request", Description: "Read the authenticated user's export or deletion request state. Request metadata is scoped to the signed-in account.", Auth: "owner", Parameters: []map[string]any{pathParam("request_id")}, Response: userLifecycleEnvelope[model.UserDataRequest]{}, Responses: responses(map[string]string{"200": "Request state returned", "404": "Request not found", "503": "Data requests unavailable"})},
		{Path: "/users/data/delete", Method: "POST", OperationID: "requestUserAccountDeletion", Summary: "Request account deletion", Description: "Queue deletion of the authenticated account after consuming a fresh, session-bound identity proof. The request requires confirm=true, observes the 24-hour cooling-off period, and returns its one-time status capability.", Auth: "owner", RequestBody: jsonBody(map[string]any{"type": "object", "required": []string{"confirm"}, "properties": map[string]any{"confirm": map[string]any{"type": "boolean", "enum": []bool{true}}}, "additionalProperties": false}), ResponseCode: "202", Response: userLifecycleEnvelope[userDataDeletionCreated]{}, Responses: responses(map[string]string{"202": "Deletion request queued", "401": "Authentication or fresh identity proof required", "409": "Organization ownership must be transferred", "503": "Data deletion unavailable"})},
		{Path: "/users/data/delete/{request_id}/cancel", Method: "POST", OperationID: "cancelUserAccountDeletion", Summary: "Cancel account deletion", Description: "Cancel the authenticated user's queued deletion request after consuming a fresh, session-bound identity proof. The request body must be empty.", Auth: "owner", Parameters: []map[string]any{pathParam("request_id")}, RequestBody: jsonBody(map[string]any{"type": "object", "maxProperties": 0, "additionalProperties": false}), Responses: responses(map[string]string{"200": "Deletion request cancelled", "401": "Authentication or fresh identity proof required", "404": "Queued deletion request not found", "409": "Deletion request can no longer be cancelled"})},
		{Path: "/users/consents", Method: "GET", OperationID: "getUserConsents", Message: "Consent history retrieved", Summary: "Read consent history", Description: "Return the authenticated user's latest consent values and append-only consent history.", Auth: "owner", Response: model.UserConsentHistoryEnvelope{}, Responses: responses(map[string]string{"200": "Consent history returned", "401": "Authentication required", "500": "Consent history unavailable"})},
		{Path: "/users/consents", Method: "PATCH", OperationID: "updateUserConsents", Message: "Consent preferences updated", Summary: "Update consent preferences", Description: "Append accepted preference and analytics choices to the authenticated user's consent history. Only those optional boolean categories are accepted; essential, policy version, source, and owner are server-controlled.", Auth: "owner", Request: userConsentPatchRequest{}, RequestBody: jsonBody(map[string]any{"type": "object", "required": []string{"consents"}, "properties": map[string]any{"consents": map[string]any{"type": "object", "minProperties": 1, "maxProperties": 2, "properties": map[string]any{"preferences": map[string]any{"type": "boolean"}, "analytics": map[string]any{"type": "boolean"}}, "additionalProperties": false}}, "additionalProperties": false}), Response: model.UserConsentHistoryEnvelope{}, Responses: responses(map[string]string{"200": "Consent history updated", "400": "Invalid consent values", "401": "Authentication required", "503": "Consent history unavailable"})},
		{Path: "/users/consents/import", Method: "POST", OperationID: "importUserConsents", Message: "Consent snapshot imported", Summary: "Import cookie consent snapshot", Description: "Import the caller's current percent-encoded compact cookie consent JSON and append it to the authenticated account's history as a user assertion. The snapshot is not proof of when or how consent was given.", Auth: "owner", Request: userConsentImportRequest{}, RequestBody: jsonBody(map[string]any{"type": "object", "required": []string{"cookie_consent"}, "properties": map[string]any{"cookie_consent": map[string]any{"type": "string", "maxLength": 4096}}, "additionalProperties": false}), Response: model.UserConsentHistoryEnvelope{}, Responses: responses(map[string]string{"200": "Consent snapshot imported", "400": "Invalid consent snapshot", "401": "Authentication required", "503": "Consent history unavailable"})},
		{Path: "/users/reauthenticate", Method: "POST", OperationID: "reauthenticateUser", Summary: "Verify account identity", Description: "Verify the password and any required TOTP, recovery-key, or passkey proof. On success, issue a single-use proof bound to the authenticated account and exact session or token fingerprint for 15 minutes.", Auth: "owner", Request: userReauthenticationRequest{}, RequestBody: jsonBody(map[string]any{"type": "object", "required": []string{"password"}, "properties": map[string]any{"password": map[string]any{"type": "string", "format": "password", "writeOnly": true}, "second_factor": map[string]any{"type": "object", "required": []string{"type", "proof"}, "properties": map[string]any{"type": "string", "enum": []string{"totp", "recovery_key", "passkey"}}, "proof": map[string]any{}, "challenge_id": map[string]any{"type": "string"}, "additionalProperties": false}}, "additionalProperties": false}), Responses: responses(map[string]string{"200": "Identity proof issued", "401": "Identity verification failed", "503": "Reauthentication unavailable"})},
		{Path: "/users/reauthenticate/passkey/challenge", Method: "POST", OperationID: "createUserReauthenticationPasskeyChallenge", Summary: "Create passkey reauthentication challenge", Description: "Issue a five-minute, single-use WebAuthn assertion challenge bound to the authenticated account and session or token fingerprint.", Auth: "owner", Responses: responses(map[string]string{"200": "Passkey challenge issued", "400": "Invalid secure origin", "401": "Passkey reauthentication unavailable", "503": "Passkey authentication unavailable"})},
		{Path: "/users/avatar", Method: "GET", OperationID: "getUserAvatar", Summary: "Read account avatar", Description: "Return the authenticated user's avatar type and available size URLs.", Auth: "owner", Response: userLifecycleEnvelope[userAvatarData]{}, Responses: responses(map[string]string{"200": "Avatar returned", "401": "Authentication required"})},
		{Path: "/users/avatar", Method: "POST", OperationID: "uploadUserAvatar", Summary: "Upload account avatar", Description: "Upload an avatar image as multipart/form-data using field file. The file must be an accepted raster image no larger than 2 MB and between 64 and 8192 pixels in each dimension.", Auth: "owner", RequestBody: map[string]any{"required": true, "content": map[string]any{"multipart/form-data": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"file"}, "properties": map[string]any{"file": map[string]any{"type": "string", "format": "binary"}}}}}}, ResponseCode: "201", Response: userLifecycleEnvelope[userAvatarData]{}, Responses: responses(map[string]string{"201": "Avatar uploaded", "400": "Avatar file is required", "401": "Authentication required", "413": "Avatar exceeds the upload limit", "415": "Unsupported image format", "422": "Invalid image dimensions", "500": "Avatar could not be stored"})},
		{Path: "/users/avatar", Method: "PATCH", OperationID: "updateUserAvatarSettings", Summary: "Update account avatar settings", Description: "Select the Gravatar avatar source. External avatar URLs are not accepted.", Auth: "owner", Request: userAvatarSettingsRequest{}, RequestBody: jsonBody(map[string]any{"type": "object", "required": []string{"type"}, "properties": map[string]any{"type": map[string]any{"type": "string", "enum": []string{"gravatar", "upload"}}}, "additionalProperties": false}), Response: userLifecycleEnvelope[userAvatarData]{}, Responses: responses(map[string]string{"200": "Avatar settings updated", "401": "Authentication required", "422": "Unsupported avatar type"})},
		{Path: "/users/avatar", Method: "DELETE", OperationID: "resetUserAvatar", Summary: "Reset account avatar", Description: "Reset the authenticated user's avatar to Gravatar.", Auth: "owner", Response: userLifecycleEnvelope[userAvatarData]{}, Responses: responses(map[string]string{"200": "Avatar reset", "401": "Authentication required", "500": "Avatar could not be reset"})},
	}
}
