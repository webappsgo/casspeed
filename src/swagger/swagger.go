package swagger

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
)

var swaggerPage = template.Must(template.New("swagger").Parse(`<!doctype html>
<html lang="{{.Lang}}" dir="{{.Dir}}" data-theme="{{.Theme}}">
<head>
	<meta charset="utf-8">
	<meta name="viewport" content="width=device-width, initial-scale=1">
	<meta name="description" content="{{index .Text "description"}}">
	<title>{{index .Text "title"}} — CasSpeed</title>
	<link rel="stylesheet" href="{{.Prefix}}/static/css/common.css">
	<link rel="stylesheet" href="{{.Prefix}}/static/css/runtime.css">
	<link rel="stylesheet" href="{{.Prefix}}/static/css/components.css">
	<link rel="stylesheet" href="{{.Prefix}}/static/css/public.css">
	<link rel="stylesheet" href="{{.Prefix}}/static/vendor/swagger-ui/swagger-ui.css">
	<link rel="stylesheet" href="{{.Prefix}}/static/css/swagger-ui-theme.css">
</head>
<body>
	<a class="skip-link" href="#main-content">{{index .Text "skip_content"}}</a>
	<a class="skip-link" href="#site-navigation">{{index .Text "skip_navigation"}}</a>
	<header class="site-header">
		<a class="site-header__brand" href="{{.Prefix}}/" aria-label="{{index .Text "brand_home"}}">CasSpeed</a>
		<nav id="site-navigation" aria-label="{{index .Text "main_navigation"}}"><a href="{{.Prefix}}/">{{index .Text "speed_test"}}</a><a href="{{.Prefix}}/server/help">{{index .Text "help"}}</a><a href="{{.Prefix}}/server/about">{{index .Text "about"}}</a></nav>
		<div class="site-header__actions"><div class="theme-toggle" role="group" aria-label="{{index .Text "color_theme"}}"><button class="theme-toggle__btn" data-theme-btn="dark" aria-pressed="false" aria-label="{{index .Text "theme_dark"}}" type="button">◐</button><button class="theme-toggle__btn" data-theme-btn="light" aria-pressed="false" aria-label="{{index .Text "theme_light"}}" type="button">◑</button><button class="theme-toggle__btn" data-theme-btn="auto" aria-pressed="false" aria-label="{{index .Text "theme_auto"}}" type="button">◎</button></div></div>
	</header>
	<main id="main-content"><div class="container container-lg">
		<header class="page-header"><h1 class="page-title">{{index .Text "title"}}</h1><p class="page-lead">{{index .Text "lead"}}</p></header>
		<section class="section-card" aria-label="{{index .Text "heading"}}">
			<noscript><p>{{index .Text "no_script"}} <a href="{{.SpecURL}}">{{.SpecURL}}</a>.</p></noscript>
			<div id="swagger-ui" data-spec-url="{{.SpecURL}}" aria-live="polite"></div>
		</section>
	</div></main>
	<footer class="site-footer"><a href="{{.Prefix}}/server/about">{{index .Text "about"}}</a> · <a href="{{.Prefix}}/server/privacy">{{index .Text "footer_privacy"}}</a> · <a href="{{.Prefix}}/server/help">{{index .Text "help"}}</a></footer>
	<script src="{{.Prefix}}/static/vendor/swagger-ui/swagger-ui-bundle.js" defer></script>
	<script src="{{.Prefix}}/static/vendor/swagger-ui/swagger-ui-standalone-preset.js" defer></script>
	<script src="{{.Prefix}}/static/js/swagger-init.js" defer></script>
	<script src="{{.Prefix}}/static/js/app.js" defer></script>
</body>
</html>`))

// Handler serves the Swagger UI
func Handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	catalog := docsCatalog(r)
	prefix := docsPathPrefix(r, []string{"/server/docs/swagger", "/server/swagger", "/docs", "/swagger"})
	data := map[string]any{"Theme": DetectTheme(r), "Lang": catalog.Meta.Language, "Dir": catalog.Meta.Direction, "Prefix": prefix, "SpecURL": absoluteURL(r, prefix+"/api/v1/server/swagger"), "Text": swaggerStandaloneText(catalog)}
	if err := swaggerPage.Execute(w, data); err != nil {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

func docsCatalog(r *http.Request) *i18n.Catalog {
	candidates := []string{r.URL.Query().Get("lang")}
	if cookie, err := r.Cookie("lang"); err == nil {
		candidates = append(candidates, cookie.Value)
	}
	for _, value := range strings.Split(r.Header.Get("Accept-Language"), ",") {
		candidates = append(candidates, strings.TrimSpace(strings.SplitN(value, ";", 2)[0]))
	}
	for _, candidate := range candidates {
		if i18n.IsSupportedTag(candidate) {
			if catalog, err := i18n.Resolve(candidate); err == nil {
				return catalog
			}
		}
	}
	catalog, _ := i18n.Resolve("en")
	return catalog
}

func docsPathPrefix(r *http.Request, suffixes []string) string {
	path := strings.TrimSuffix(r.URL.EscapedPath(), "/")
	for _, suffix := range suffixes {
		if strings.HasSuffix(path, suffix) {
			return strings.TrimSuffix(path, suffix)
		}
	}
	return ""
}

func swaggerStandaloneText(catalog *i18n.Catalog) map[string]string {
	keys := []string{"description", "title", "skip_content", "skip_navigation", "brand_home", "main_navigation", "home", "speed_test", "help", "about", "color_theme", "theme_dark", "theme_light", "theme_auto", "lead", "heading", "no_script", "footer_privacy"}
	values := make(map[string]string, len(keys))
	for _, key := range keys {
		values[key] = catalog.T("docs.swagger_standalone."+key, nil)
	}
	return values
}

func absoluteURL(r *http.Request, path string) string {
	prefix := docsPathPrefix(r, []string{"/api/v1/server/swagger", "/server/docs/swagger", "/server/swagger", "/docs", "/swagger"})
	if prefix != "" && !strings.HasPrefix(path, prefix+"/") {
		path = prefix + path
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: path}).String()
}

// Operation is an API route declaration. Keeping it as the same type used by
// Route ensures OpenAPI metadata and mounted route metadata share one contract.
type Operation = Route

// Route is one registered API path and the methods served at that path.
// Path is relative to the OpenAPI server URL, and therefore excludes the API
// base prefix. MountedWhen is set for routes that only exist under a runtime
// option such as debug mode or a metrics alias.
type Route struct {
	Method              string
	Kind                string
	Path                string
	Methods             []string
	OperationID         string
	Summary             string
	Description         string
	Auth                string
	Listed              bool
	DebugOnly           bool
	Request             any
	Response            any
	ResponseCode        string
	Primary             string
	Message             string
	Binary              string
	Handler             http.Handler
	MountedWhen         string
	RuntimePath         string
	ResponseContentType string
	Internal            bool
	Parameters          []map[string]any
	RequestBody         map[string]any
	Responses           map[string]any
	MCPExcluded         bool
	OperatorOnly        bool
	GraphQLExcluded     string
	Compatibility       bool
}

// OperationRegistry is the single API contract used to serve OpenAPI and build MCP tools.
func OperationRegistry() []Operation {
	stringSchema := map[string]any{"type": "string"}
	objectSchema := map[string]any{"type": "object", "additionalProperties": true}
	body := func(schema map[string]any) map[string]any {
		return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	binaryBody := map[string]any{"required": true, "content": map[string]any{"application/octet-stream": map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}}}
	pathParam := func(name string) map[string]any {
		return map[string]any{"name": name, "in": "path", "required": true, "schema": stringSchema}
	}
	roleIDParam := map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "integer", "format": "int64", "minimum": 1}}
	queryParam := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": false, "schema": schema}
	}
	tokenSchema := map[string]any{"type": "object", "required": []string{"name"}, "properties": map[string]any{
		"name":       map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
		"scope":      map[string]any{"type": "string", "enum": []string{"read", "read-write", "global"}},
		"expires_in": map[string]any{"type": "string", "enum": []string{"never", "7d", "1m", "6m", "1y", "custom"}},
		"expires_at": map[string]any{"type": "string", "format": "date-time"},
	}, "additionalProperties": false}
	progressSchema, err := ModelSchema(model.SpeedTestProgress{})
	if err != nil {
		panic(fmt.Sprintf("speed-test progress response model: %v", err))
	}
	responseSet := func(descriptions map[string]string) map[string]any {
		responses := make(map[string]any, len(descriptions))
		for status, description := range descriptions {
			responses[status] = map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": objectSchema}}}
		}
		return responses
	}
	ops := []Operation{
		{Path: "/", Method: "GET", OperationID: "getAPIRoot", Summary: "API root", Description: "Describe the versioned API.", Auth: "none", Listed: true, Response: model.APIDiscoveryEnvelope{}, Message: "API discovery information"},
		{Path: "/server/healthz", Method: "GET", OperationID: "getHealth", Message: "Health status retrieved", Summary: "Health status", Description: "Return server health.", Auth: "none", Listed: true, Response: model.HealthResponse{}},
		{Path: "/server/healthz.json", Method: "GET", OperationID: "getHealthJSON", Summary: "Health status JSON", Description: "Return health in JSON format.", Auth: "none", Listed: true, GraphQLExcluded: "Health alias"},
		{Path: "/server/healthz.txt", Method: "GET", OperationID: "getHealthText", Summary: "Health status text", Description: "Return health in plain text.", Auth: "none", Listed: true, GraphQLExcluded: "Health alias"},
		{Path: "/server/cluster/identity", Method: "GET", OperationID: "getClusterIdentity", Summary: "Get cluster identity", Description: "Return this process instance ID, cluster role, primary URL, and primary join URL. Requires the global cluster API bearer key; before first initialization, the configured init-only key is accepted only while cluster identity is absent.", Auth: "operator", OperatorOnly: true, Responses: responseSet(map[string]string{"200": "Cluster identity returned", "401": "Invalid cluster API key", "503": "Cluster state unavailable"})},
		{Path: "/server/{adminPath}/nodes/join", Method: "POST", OperationID: "joinClusterNode", Summary: "Join a cluster node", Description: "Accept a short-lived one-use node token, or a global cluster API bearer key for automated join, then return encrypted bootstrap data. Both paths enforce version and hostname uniqueness checks.", Auth: "operator", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"version", "hostname"}, "properties": map[string]any{"token": map[string]any{"type": "string", "writeOnly": true}, "version": stringSchema, "hostname": stringSchema}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Encrypted cluster bootstrap data returned", "401": "Invalid join credential", "409": "Version mismatch, duplicate hostname, or pending join", "503": "Cluster bootstrap unavailable"}), MCPExcluded: true},
		{Path: "/server/{adminPath}/nodes/api-key", Method: "PUT", OperationID: "setClusterAPIKey", Summary: "Set cluster API key", Description: "Store only the SHA-256 hash of a 64–512 character printable ASCII global cluster key. The key is never returned.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"key"}, "properties": map[string]any{"key": map[string]any{"type": "string", "minLength": 64, "maxLength": 512, "writeOnly": true}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Cluster API key stored", "401": "Unauthenticated", "422": "Key format invalid"})},
		{Path: "/server/{adminPath}/nodes/api-key", Method: "DELETE", OperationID: "removeClusterAPIKey", Summary: "Remove cluster API key", Description: "Remove the global cluster key hash. Nodes already joined remain members.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Cluster API key removed", "401": "Unauthenticated"})},
		{Path: "/server/mcp", Method: "POST", OperationID: "mcpEndpoint", Summary: "MCP JSON-RPC endpoint", Description: "Handle stateless MCP Streamable HTTP requests. This route is not exposed as a tool.", RequestBody: body(objectSchema), MCPExcluded: true},
		{Path: "/server/auth/register", Method: "POST", OperationID: "registerUser", Summary: "Register user", Description: "Create a user account.", RequestBody: body(objectSchema), MCPExcluded: true},
		{Path: "/server/auth/login", Method: "POST", OperationID: "loginUser", Summary: "Log in", Description: "Create an authenticated session.", RequestBody: body(objectSchema), MCPExcluded: true},
		{Path: "/server/auth/logout", Method: "POST", OperationID: "logoutUser", Summary: "Log out", Description: "End an authenticated session.", MCPExcluded: true},
		{Path: "/server/auth/password/forgot", Method: "POST", OperationID: "requestPasswordReset", Summary: "Request password reset", Description: "Request a password reset.", RequestBody: body(objectSchema), MCPExcluded: true},
		{Path: "/speed-tests", Method: "POST", OperationID: "startSpeedTest", Summary: "Start speed test", Description: "Create a test using the server's configured duration, thread count, and chunk size.", Response: model.StartSpeedTestEnvelope{}, Message: "Speed test started"},
		{Path: "/speed-tests", Method: "GET", OperationID: "listSpeedTests", Summary: "List speed tests", Description: "List the authenticated user's history. Limit defaults to 50 and must be 1 through 100; offset defaults to zero and must be non-negative. The response includes has_more pagination metadata.", Auth: "owner", Parameters: []map[string]any{queryParam("limit", map[string]any{"type": "integer", "minimum": 1, "maximum": 100}), queryParam("offset", map[string]any{"type": "integer", "minimum": 0})}, Response: model.SpeedTestHistoryEnvelope{}, Message: "Speed-test history retrieved"},
		{Path: "/speed-tests/{id}/status", Method: "GET", OperationID: "getSpeedTestStatus", Summary: "Read speed-test progress", Description: "Upgrade to a same-origin WebSocket and stream typed speed-test progress events.", Auth: "owner", Parameters: []map[string]any{pathParam("id")}, Responses: map[string]any{"101": map[string]any{"description": "WebSocket progress stream", "x-websocket-message-schema": progressSchema}}, Message: "Speed-test progress stream"},
		{Path: "/speed-tests/{id}/download", Method: "GET", OperationID: "downloadSpeedTestData", Summary: "Download test data", Description: "Retrieve bounded measurement data. The bytes query parameter defaults to 1048576 and must be 65536 through 16777216.", Binary: "application/octet-stream", Parameters: []map[string]any{pathParam("id"), queryParam("bytes", map[string]any{"type": "integer", "minimum": 65536, "maximum": 16777216, "default": 1048576})}, Responses: binaryResponse("application/octet-stream"), Message: "Speed-test data"},
		{Path: "/speed-tests/{id}/uploads", Method: "POST", OperationID: "uploadSpeedTestData", Summary: "Upload test data", Description: "Receive at most 16 MiB of raw application/octet-stream measurement data and return accepted bytes and elapsed milliseconds.", Parameters: []map[string]any{pathParam("id")}, RequestBody: binaryBody, Response: model.UploadSpeedTestEnvelope{}, Message: "Speed-test upload accepted"},
		{Path: "/speed-tests/{id}", Method: "GET", OperationID: "getSpeedTestResult", Summary: "Read speed-test result", Description: "Retrieve an owned or public test result using the public result field set.", Auth: "owner", Parameters: []map[string]any{pathParam("id")}, Response: model.SharedSpeedTestEnvelope{}, Message: "Speed-test result retrieved"},
		{Path: "/speed-tests/{id}/shares", Method: "POST", OperationID: "createSpeedTestShare", Summary: "Share speed-test result", Description: "Create or retrieve the explicit share link for an owned result.", Parameters: []map[string]any{pathParam("id")}, Response: model.CreateSpeedTestShareEnvelope{}, Message: "Speed-test share created"},
		{Path: "/shares/{code}", Method: "GET", OperationID: "getSharedSpeedTest", Message: "Shared speed-test result retrieved", Summary: "Read shared speed-test result", Description: "Retrieve fields permitted for a shared result.", Parameters: []map[string]any{pathParam("code")}, Response: model.SharedSpeedTestEnvelope{}, Responses: map[string]any{"404": map[string]any{"description": "Shared result not found"}, "500": map[string]any{"description": "Shared result unavailable"}}},
		{Path: "/shares/{code}/images/png", Method: "GET", OperationID: "exportSharedSpeedTestPNG", Summary: "Export shared result image as PNG", Description: "Download a PNG export of a shared speed-test result through the versioned API.", Binary: "image/png", Parameters: []map[string]any{pathParam("code")}, Responses: binaryResponse("image/png")},
		{Path: "/shares/{code}/images/svg", Method: "GET", OperationID: "exportSharedSpeedTestSVG", Summary: "Export shared result image as SVG", Description: "Download an SVG export of a shared speed-test result through the versioned API.", Binary: "image/svg+xml", Parameters: []map[string]any{pathParam("code")}, Responses: binaryResponse("image/svg+xml")},
		{Path: "/users", Method: "GET", OperationID: "getUserProfile", Summary: "Read user profile", Description: "Read the authenticated user's JSON-visible profile fields. Credential hashes, external identity data, and account lifecycle fields are excluded.", Auth: "owner", Response: model.UserProfileEnvelope{}, Message: "Profile retrieved"},
		{Path: "/users", Method: "PATCH", OperationID: "updateUserProfile", Summary: "Update user profile", Description: "Partially update profile fields for the authenticated user; omitted fields remain unchanged.", Auth: "owner", Request: model.UserProfilePatchRequest{}, Response: model.UserProfileEnvelope{}, Message: "Profile updated"},
		{Path: "/users/settings", Method: "GET", OperationID: "getUserSettings", Summary: "Read account settings", Description: "Read display name, bio, location, website, and timezone for the authenticated user.", Auth: "owner", Response: model.UserSettingsEnvelope{}, Message: "Settings retrieved"},
		{Path: "/users/settings", Method: "PATCH", OperationID: "updateUserSettings", Summary: "Update account settings", Description: "Partially update only display name, bio, location, website, and timezone for the authenticated user.", Auth: "owner", Request: model.UserSettingsPatchRequest{}, Response: model.UserSettingsEnvelope{}, Message: "Settings updated"},
		{Path: "/users/settings/privacy", Method: "GET", OperationID: "getUserPrivacySettings", Summary: "Read privacy settings", Description: "Read visibility and email-sharing settings for the authenticated user.", Auth: "owner", Response: model.UserPrivacySettingsEnvelope{}, Message: "Privacy settings retrieved"},
		{Path: "/users/settings/privacy", Method: "PATCH", OperationID: "updateUserPrivacySettings", Summary: "Update privacy settings", Description: "Partially update visibility and email-sharing settings for the authenticated user.", Auth: "owner", Request: model.UserPrivacySettingsPatchRequest{}, Response: model.UserPrivacySettingsEnvelope{}, Message: "Privacy settings updated"},
		{Path: "/users/settings/appearance", Method: "GET", OperationID: "getUserAppearanceSettings", Summary: "Read appearance settings", Description: "Read theme, font size, date format, time format, and reduced-motion settings for the authenticated user.", Auth: "owner", Response: model.UserAppearanceSettingsEnvelope{}, Message: "Appearance settings retrieved"},
		{Path: "/users/settings/appearance", Method: "PATCH", OperationID: "updateUserAppearanceSettings", Summary: "Update appearance settings", Description: "Partially update theme, font size, date format, time format, and reduced-motion settings for the authenticated user.", Auth: "owner", Request: model.UserAppearanceSettingsPatchRequest{}, Response: model.UserAppearanceSettingsEnvelope{}, Message: "Appearance settings updated"},
		{Path: "/users/notifications/preferences", Method: "GET", OperationID: "getUserNotificationPreferences", Summary: "Read notification preferences", Description: "Read per-event WebUI and email notification preferences for the authenticated user.", Auth: "owner", Response: model.UserNotificationPreferencesEnvelope{}, Message: "Notification preferences retrieved"},
		{Path: "/users/notifications/preferences", Method: "PATCH", OperationID: "updateUserNotificationPreferences", Summary: "Update notification preferences", Description: "Partially update per-event WebUI and email notification preferences for the authenticated user.", Auth: "owner", Request: model.UserSettingsNotificationsPatch{}, Response: model.UserNotificationPreferencesEnvelope{}, Message: "Notification preferences updated"},
		{Path: "/users/security", Method: "GET", OperationID: "getUserSecurity", Summary: "Read user security settings", Description: "Read non-secret security state for the authenticated user.", Auth: "owner", Response: model.UserSecurityEnvelope{}, Message: "Security settings retrieved"},
		{Path: "/users/security/2fa", Method: "GET", OperationID: "getUserTOTPStatus", Summary: "Read two-factor status", Description: "Return whether TOTP is enabled and how many recovery keys remain. Browser security pages use their paired form routes and do not call this versioned API.", Auth: "owner", Response: model.UserTOTPStatusEnvelope{}, Message: "Two-factor status retrieved"},
		{Path: "/users/security/recovery", Method: "GET", OperationID: "getUserRecoveryStatus", Summary: "Read recovery-key status", Description: "Return the authenticated user's current TOTP and recovery-key status. Browser recovery pages use their paired form routes and do not call this versioned API.", Auth: "owner", Response: model.UserTOTPStatusEnvelope{}, Message: "Recovery-key status retrieved"},
		{Path: "/users/security/2fa/start", Method: "POST", OperationID: "startUserTOTP", Summary: "Start TOTP enrollment", Description: "Verify the current password and return authenticator enrollment material once. Browser pages use the paired form action and do not call this versioned API.", Auth: "owner", Request: model.UserTOTPStartRequest{}, Response: model.UserTOTPStartEnvelope{}, Message: "Two-factor enrollment started"},
		{Path: "/users/security/2fa/verify", Method: "POST", OperationID: "verifyUserTOTP", Summary: "Verify TOTP enrollment", Description: "Verify the authenticator code and return recovery keys once with an acknowledgment capability.", Auth: "owner", Request: model.UserTOTPVerifyRequest{}, Response: model.UserTOTPVerificationEnvelope{}, Message: "Authenticator verified"},
		{Path: "/users/security/recovery-keys/ack", Method: "POST", OperationID: "acknowledgeUserRecoveryKeys", Summary: "Acknowledge recovery keys", Description: "Activate pending TOTP or passkey enrollment after the user confirms saving the displayed recovery keys.", Auth: "owner", Request: model.UserRecoveryKeysAckRequest{}, Response: model.UserRecoveryKeysAckEnvelope{}, Message: "Recovery keys acknowledged"},
		{Path: "/users/security/2fa/disable", Method: "POST", OperationID: "disableUserTOTP", Summary: "Disable TOTP", Description: "Verify the current password and authenticator or recovery code before disabling TOTP.", Auth: "owner", Request: model.UserTOTPDisableRequest{}, Response: model.UserTOTPDisableEnvelope{}, Message: "Two-factor authentication disabled"},
		{Path: "/users/security/recovery/regenerate", Method: "POST", OperationID: "regenerateUserRecoveryKeys", Summary: "Regenerate recovery keys", Description: "Verify the current password and TOTP code, then return the replacement recovery keys once. Browser recovery pages use their paired form action and do not call this versioned API.", Auth: "owner", Request: model.UserRecoveryKeysRegenerateRequest{}, Response: model.UserRecoveryKeysRegeneratedEnvelope{}, Message: "Recovery keys regenerated"},
		{Path: "/users/security/passkeys", Method: "GET", OperationID: "listUserPasskeys", Summary: "List passkeys", Description: "List passkey metadata without credential material. Browser management uses page routes and does not call this versioned API.", Auth: "owner", Response: model.UserPasskeysEnvelope{}, Message: "Passkeys retrieved"},
		{Path: "/users/security/passkeys/{passkey_id}", Method: "DELETE", OperationID: "revokeUserPasskey", Summary: "Revoke passkey", Description: "Revoke one passkey owned by the authenticated user.", Auth: "owner", Parameters: []map[string]any{pathParam("passkey_id")}, Responses: map[string]any{"204": map[string]any{"description": "Passkey revoked"}, "404": map[string]any{"description": "Passkey not found"}}, Message: "Passkey revoked"},
		{Path: "/users/security/passkeys/registration/start", Method: "POST", OperationID: "startUserPasskeyRegistration", Summary: "Start passkey registration", Description: "Verify the current password and return WebAuthn creation options with a one-use challenge.", Auth: "owner", Request: model.UserPasskeyRegistrationStartRequest{}, Response: model.UserPasskeyRegistrationStartEnvelope{}, Message: "Passkey registration started"},
		{Path: "/users/security/passkeys/registration/complete", Method: "POST", OperationID: "completeUserPasskeyRegistration", Summary: "Complete passkey registration", Description: "Verify the browser WebAuthn credential against the one-use challenge and create the pending passkey.", Auth: "owner", Request: model.UserPasskeyRegistrationCompleteRequest{}, ResponseCode: "201", Response: model.UserPasskeyRegistrationCompleteEnvelope{}, Message: "Passkey registered"},
		{Path: "/users/security/sessions", Method: "GET", OperationID: "listUserSessions", Summary: "List user sessions", Description: "List only active sessions owned by the authenticated user, identifying the current browser session. Responses are not stored.", Auth: "owner", Response: model.UserSessionsEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "500": "Unable to load sessions"}), Message: "Sessions retrieved"},
		{Path: "/users/security/sessions/{session_id}", Method: "DELETE", OperationID: "revokeUserSession", Summary: "Revoke user session", Description: "Revoke one session owned by the authenticated user. Revoking the current browser session also clears its cookie.", Auth: "owner", Parameters: []map[string]any{pathParam("session_id")}, Response: model.RevokeUserSessionEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "403": "Request failed security validation", "404": "Session not found", "500": "Unable to revoke session"}), Message: "Session revoked"},
		{Path: "/users/devices", Method: "GET", OperationID: "listUserDevices", Summary: "List devices", Description: "List the authenticated user's devices.", Auth: "owner", Response: model.UserDevicesEnvelope{}, Message: "Devices retrieved"},
		{Path: "/users/devices", Method: "POST", OperationID: "createUserDevice", Summary: "Create device", Description: "Create a device for the authenticated user. The device name is required and limited to 64 characters.", Auth: "owner", Request: model.CreateUserDeviceRequest{}, Response: model.CreateUserDeviceEnvelope{}, Message: "Device created"},
		{Path: "/users/devices/{device_id}", Method: "DELETE", OperationID: "deleteUserDevice", Summary: "Delete device", Description: "Delete one of the authenticated user's devices.", Auth: "owner", Parameters: []map[string]any{pathParam("device_id")}, Response: model.DeleteUserDeviceEnvelope{}, Message: "Device deleted"},
		{Path: "/users/tokens", Method: "GET", OperationID: "listUserTokens", Summary: "List API tokens", Description: "List the authenticated user's token metadata without secret values. Responses are not stored.", Auth: "owner", Response: model.UserTokenListEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "500": "Unable to load tokens"}), MCPExcluded: true, Message: "Tokens retrieved"},
		{Path: "/users/tokens", Method: "POST", OperationID: "createUserToken", Summary: "Create API token", Description: "Create a named token and return its secret once with 201. Name is required; scope defaults to global. expires_in accepts never, 7d, 1m, 6m, 1y, or custom; omitted or empty uses security.tokens.default_expiry (default 0, never), and expiring tokens cannot exceed security.tokens.max_expiry (default 365d). For custom expiry, set expires_in to custom and provide expires_at as a future RFC3339 UTC timestamp. Invalid name or scope returns 400; invalid expiry or expiry beyond max_expiry returns 422. All token responses set Cache-Control: no-store.", Auth: "owner", Request: model.CreateUserTokenRequest{}, RequestBody: body(tokenSchema), ResponseCode: "201", Response: model.OneTimeUserTokenEnvelope{}, Responses: responseSet(map[string]string{"400": "Invalid token name or scope", "401": "Authentication required", "422": "Invalid expiry or expiry exceeds configured maximum", "500": "Unable to create token"}), MCPExcluded: true, Message: "Token created"},
		{Path: "/users/tokens/{token_id}", Method: "GET", OperationID: "getUserToken", Summary: "Read API token metadata", Description: "Read one of the authenticated user's token metadata. Secret values are never returned. Responses are not stored.", Auth: "owner", Parameters: []map[string]any{pathParam("token_id")}, Response: model.UserTokenEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "404": "Token not found", "500": "Unable to load token"}), MCPExcluded: true, Message: "Token retrieved"},
		{Path: "/users/tokens/{token_id}/rotate", Method: "POST", OperationID: "rotateUserToken", Summary: "Rotate API token", Description: "Replace one of the authenticated user's API tokens in place, preserve its name and scope, and keep its expiry bounded by the current security.tokens.max_expiry (default 365d). A non-expiring token remains non-expiring. The old secret is invalidated immediately; the new id and secret are returned once with 200. All token responses set Cache-Control: no-store.", Auth: "owner", Parameters: []map[string]any{pathParam("token_id")}, Response: model.RotatedUserTokenEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "404": "Token not found", "500": "Unable to rotate token"}), MCPExcluded: true, Message: "Token rotated"},
		{Path: "/users/tokens/{token_id}", Method: "DELETE", OperationID: "revokeUserToken", Summary: "Revoke API token", Description: "Revoke one of the authenticated user's API tokens.", Auth: "owner", Parameters: []map[string]any{pathParam("token_id")}, Response: model.RevokeUserTokenEnvelope{}, Responses: responseSet(map[string]string{"401": "Authentication required", "404": "Token not found", "500": "Unable to revoke token"}), MCPExcluded: true, Message: "Token revoked"},
		{Path: "/server/{adminPath}/security/policy", Method: "GET", OperationID: "getAdminSecurityPolicy", Summary: "Read disclosure policy", Description: "Return the effective operator disclosure policy Markdown and whether the built-in default is active.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Disclosure policy returned", "401": "Administrator authentication required"})},
		{Path: "/server/{adminPath}/security/policy", Method: "PUT", OperationID: "updateAdminSecurityPolicy", Summary: "Replace disclosure policy", Description: "Replace the shared disclosure policy Markdown. Policy text is limited to 65,536 UTF-8 bytes and is never included in audit events.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"policy"}, "properties": map[string]any{"policy": map[string]any{"type": "string", "maxLength": 65536}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Disclosure policy replaced", "401": "Administrator authentication required", "422": "Policy is invalid or too large", "500": "Unable to save disclosure policy"})},
		{Path: "/server/{adminPath}/security/policy", Method: "DELETE", OperationID: "resetAdminSecurityPolicy", Summary: "Reset disclosure policy", Description: "Clear the shared disclosure policy setting and restore the built-in default.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Built-in disclosure policy restored", "401": "Administrator authentication required", "500": "Unable to save disclosure policy"})},
		{Path: "/server/{adminPath}/agents", Method: "GET", OperationID: "listAdminAgents", Summary: "List managed agents", Description: "List server infrastructure agents and their derived liveness status.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Agents returned", "401": "Unauthenticated", "403": "Insufficient role"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents", Method: "POST", OperationID: "createAdminAgent", Summary: "Create managed agent", Description: "Issue a one-time agent enrollment token. The plaintext credential is returned once.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"name": stringSchema, "tags": map[string]any{"type": "array", "items": stringSchema, "maxItems": 32}, "registration_window": map[string]any{"type": "string", "enum": []string{"1 hour", "24 hours", "7 days", "no limit"}}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"201": "Enrollment token issued", "409": "Name conflicts", "422": "Invalid request"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/{name}", Method: "GET", OperationID: "getAdminAgent", Summary: "Read managed agent", Description: "Read one server infrastructure agent owned by the administrator scope.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("name")}, Responses: responseSet(map[string]string{"200": "Agent returned", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/{name}", Method: "PATCH", OperationID: "updateAdminAgent", Summary: "Update managed agent", Description: "Update the agent name or tags.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("name")}, RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Agent updated", "404": "Agent not found", "422": "Invalid request"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/{name}", Method: "DELETE", OperationID: "removeAdminAgent", Summary: "Remove managed agent", Description: "Atomically remove metric history and agent state, then revoke its linked credential.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("name")}, Responses: responseSet(map[string]string{"204": "Agent and credential removed", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/{name}/token", Method: "POST", OperationID: "regenerateAdminAgentToken", Summary: "Regenerate agent credential", Description: "Rotate the agent credential and return the replacement once.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("name")}, Responses: responseSet(map[string]string{"200": "Credential rotated", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/{name}/metrics", Method: "GET", OperationID: "getAdminAgentMetrics", Summary: "Read agent metric history", Description: "Read paginated historical system and custom metrics for one owned agent.", Auth: "operator", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("name"), queryParam("from", map[string]any{"type": "string", "format": "date-time"}), queryParam("to", map[string]any{"type": "string", "format": "date-time"}), queryParam("limit", map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}), queryParam("offset", map[string]any{"type": "integer", "minimum": 0})}, Responses: responseSet(map[string]string{"200": "Metric history returned", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/register", Method: "POST", OperationID: "registerAdminAgent", Summary: "Register server agent", Description: "Complete one-time enrollment using the agent's own scope=agent credential.", Auth: "token", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Agent registered", "401": "Invalid credential", "409": "Credential expired or already used"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/heartbeat", Method: "POST", OperationID: "heartbeatAdminAgent", Summary: "Update server agent liveness", Description: "Record an authenticated agent heartbeat.", Auth: "token", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Heartbeat accepted", "401": "Invalid credential"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/policy", Method: "GET", OperationID: "pollAdminAgentPolicy", Summary: "Poll server agent policy", Description: "Return signed instructions after the requested sequence; CasSpeed currently returns an empty list because IDEA.md defines no agent instruction types.", Auth: "token", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), queryParam("after_seq", map[string]any{"type": "integer", "minimum": 0})}, Responses: responseSet(map[string]string{"200": "Policy instructions returned", "401": "Invalid credential", "422": "Invalid sequence"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/report", Method: "POST", OperationID: "reportAdminAgentMetrics", Summary: "Submit server agent metrics", Description: "Submit at most 1000 ordered metric samples with bounded custom_metrics values.", Auth: "token", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"202": "Samples accepted", "413": "Report too large", "422": "Invalid sample"}), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/users/agents", Method: "GET", OperationID: "listUserAgents", Summary: "List personal agents", Description: "List only the authenticated user's agents.", Auth: "owner", Responses: responseSet(map[string]string{"200": "Agents returned", "401": "Authentication required"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents", Method: "POST", OperationID: "createUserAgent", Summary: "Create personal agent", Description: "Issue a one-time user-scoped agent enrollment token, returned once.", Auth: "owner", RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"201": "Enrollment token issued", "409": "Name conflicts", "422": "Invalid request"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/{name}", Method: "GET", OperationID: "getUserAgent", Summary: "Read personal agent", Description: "Read one agent owned by the authenticated user.", Auth: "owner", Parameters: []map[string]any{pathParam("name")}, Responses: responseSet(map[string]string{"200": "Agent returned", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/{name}", Method: "PATCH", OperationID: "updateUserAgent", Summary: "Update personal agent", Description: "Update the name or tags of an agent owned by the authenticated user.", Auth: "owner", Parameters: []map[string]any{pathParam("name")}, RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Agent updated", "404": "Agent not found", "422": "Invalid request"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/{name}", Method: "DELETE", OperationID: "removeUserAgent", Summary: "Remove personal agent", Description: "Remove metric history and agent state, and revoke its credential.", Auth: "owner", Parameters: []map[string]any{pathParam("name")}, Responses: responseSet(map[string]string{"204": "Agent removed", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/{name}/token", Method: "POST", OperationID: "regenerateUserAgentToken", Summary: "Regenerate personal agent credential", Description: "Rotate the agent credential and return the replacement once.", Auth: "owner", Parameters: []map[string]any{pathParam("name")}, Responses: responseSet(map[string]string{"200": "Credential rotated", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/{name}/metrics", Method: "GET", OperationID: "getUserAgentMetrics", Summary: "Read personal agent metric history", Description: "Read only this user's paginated agent metric samples.", Auth: "owner", Parameters: []map[string]any{pathParam("name"), queryParam("from", map[string]any{"type": "string", "format": "date-time"}), queryParam("to", map[string]any{"type": "string", "format": "date-time"}), queryParam("limit", map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}), queryParam("offset", map[string]any{"type": "integer", "minimum": 0})}, Responses: responseSet(map[string]string{"200": "Metric history returned", "404": "Agent not found"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/register", Method: "POST", OperationID: "registerUserAgent", Summary: "Register personal agent", Description: "Complete one-time enrollment using the agent's own user-scoped credential.", Auth: "token", RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Agent registered", "401": "Invalid credential", "409": "Credential expired or already used"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/heartbeat", Method: "POST", OperationID: "heartbeatUserAgent", Summary: "Update personal agent liveness", Description: "Record an authenticated user agent heartbeat.", Auth: "token", RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"200": "Heartbeat accepted", "401": "Invalid credential"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/policy", Method: "GET", OperationID: "pollUserAgentPolicy", Summary: "Poll personal agent policy", Description: "Return signed instructions after the requested sequence; CasSpeed currently returns an empty list because IDEA.md defines no agent instruction types.", Auth: "token", Parameters: []map[string]any{queryParam("after_seq", map[string]any{"type": "integer", "minimum": 0})}, Responses: responseSet(map[string]string{"200": "Policy instructions returned", "401": "Invalid credential", "422": "Invalid sequence"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/report", Method: "POST", OperationID: "reportUserAgentMetrics", Summary: "Submit personal agent metrics", Description: "Submit at most 1000 ordered samples containing system fields and bounded speed-test custom metrics.", Auth: "token", RequestBody: body(objectSchema), Responses: responseSet(map[string]string{"202": "Samples accepted", "413": "Report too large", "422": "Invalid sample"}), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/users/agents/agent/binaries/casspeed-agent-{os}-{arch}", Method: "GET", OperationID: "downloadUserAgentBinary", Summary: "Download agent binary", Description: "Stream a checksum-verified agent release binary to an authenticated user agent.", Auth: "token", Parameters: []map[string]any{pathParam("os"), pathParam("arch")}, Binary: "application/octet-stream", Responses: binaryResponse("application/octet-stream"), MountedWhen: "PART 33 Agent enabled; PART 34 Multi-User enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/agents/agent/binaries/casspeed-agent-{os}-{arch}", Method: "GET", OperationID: "downloadAdminAgentBinary", Summary: "Download agent binary", Description: "Stream a checksum-verified agent release binary to an authenticated administrator agent.", Auth: "token", OperatorOnly: true, Parameters: []map[string]any{pathParam("adminPath"), pathParam("os"), pathParam("arch")}, Binary: "application/octet-stream", Responses: binaryResponse("application/octet-stream"), MountedWhen: "PART 33 Agent enabled", MCPExcluded: true},
		{Path: "/server/{adminPath}/settings", Method: "GET", OperationID: "getServerSettings", Summary: "Read server settings", Description: "Read administrative server settings.", Parameters: []map[string]any{pathParam("adminPath")}, OperatorOnly: true},
		{Path: "/server/{adminPath}/logs/{type}", Method: http.MethodGet, OperationID: "getServerLogs", Summary: "Read server log entries", Description: "Read bounded newest-first log entries with cursor pagination, literal search, and optional time bounds.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("type"), queryParam("limit", map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 100}), queryParam("cursor", stringSchema), queryParam("q", stringSchema), queryParam("since", map[string]any{"type": "string", "format": "date-time"}), queryParam("until", map[string]any{"type": "string", "format": "date-time"})}, Responses: responseSet(map[string]string{"200": "Log entries returned", "400": "Invalid log filters", "404": "Unknown log type"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/logs/{type}", Method: http.MethodDelete, OperationID: "clearServerLog", Summary: "Clear server log", Description: "Truncate one log file. The audit log is append-only and cannot be cleared.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("type")}, Responses: map[string]any{"204": map[string]any{"description": "Log cleared"}, "403": map[string]any{"description": "Audit log cannot be cleared"}, "404": map[string]any{"description": "Unknown log type"}}, OperatorOnly: true},
		{Path: "/server/{adminPath}/logs/{type}/download", Method: http.MethodGet, OperationID: "downloadServerLog", Summary: "Download server log", Description: "Download one bounded log file as a text attachment.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("type")}, Binary: "text/plain", Responses: binaryResponse("text/plain"), OperatorOnly: true},
		{Path: "/server/{adminPath}/metrics", Method: "GET", OperationID: "getServerMetricsSettings", Summary: "Read metrics settings", Description: "Return the metrics controls shown on the administrator Metrics page. Each scraper token is returned only as the fixed mask xxxxx; the token value is never disclosed.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Metrics settings returned", "401": "Unauthenticated", "403": "Insufficient role"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/metrics", Method: "PATCH", OperationID: "updateServerMetricsSettings", Summary: "Update metrics settings", Description: "Partially update the Metrics page controls and optionally rotate per-service scraper tokens. An omitted token is unchanged, xxxxx preserves the current token, and an empty token generates a replacement. Token values are never returned.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"enabled": map[string]any{"type": "boolean"}, "root_enabled": map[string]any{"type": "boolean"}, "include_system": map[string]any{"type": "boolean"}, "include_runtime": map[string]any{"type": "boolean"}, "allow_unauthenticated": map[string]any{"type": "boolean"}, "token_prometheus": map[string]any{"type": "string", "writeOnly": true}, "token_grafana": map[string]any{"type": "string", "writeOnly": true}, "token_loki": map[string]any{"type": "string", "writeOnly": true}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Settings updated", "400": "Malformed or invalid settings", "401": "Unauthenticated", "403": "Insufficient role", "500": "Persistence failed"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/url/settings", Method: "GET", OperationID: "getServerURLDetection", Summary: "Read URL detection settings", Description: "Read the fixed public origin, URL detection settings, detected domains, inferred wildcard, and scheme used by links without a request.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "URL detection settings returned", "401": "Unauthenticated", "403": "Insufficient role"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/url/settings", Method: "PATCH", OperationID: "updateServerURLDetection", Summary: "Update URL detection settings", Description: "Update server.public_origin and URL detection settings. A clearnet origin requires HTTPS; private and overlay origins may use HTTP. Invalid origin values return 422 naming server.public_origin. Changes are saved through shared configuration and apply without a restart.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"public_origin": map[string]any{"type": "string", "maxLength": 2048}, "learning": map[string]any{"type": "boolean"}, "min_samples": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}, "sample_window": map[string]any{"type": "string", "pattern": "^[0-9]+(ns|us|µs|ms|s|m|h)$"}, "log_changes": map[string]any{"type": "boolean"}, "live_reload": map[string]any{"type": "boolean"}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "URL detection settings updated", "400": "Malformed request", "401": "Unauthenticated", "403": "Insufficient role", "422": "Invalid settings", "500": "Persistence or audit failure"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/ssl", Method: "GET", OperationID: "getServerSSLSettings", Summary: "Read SSL settings", Description: "Return only writable TLS and Let's Encrypt settings plus active certificate source, expiry, and persisted renewal attempt metadata. Private key paths, PEM, and DNS credentials are never returned.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "SSL settings and certificate metadata", "401": "Unauthenticated", "403": "Insufficient role"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/ssl", Method: "PATCH", OperationID: "updateServerSSLSettings", Summary: "Update SSL settings", Description: "Partially update enabled and letsencrypt enabled/email/challenge/dns_provider/domains. Domains are at most 100 unique valid host names; an empty list uses the resolved FQDN and DOMAIN values. Read-only and secret fields are rejected.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"enabled": map[string]any{"type": "boolean"}, "letsencrypt": map[string]any{"type": "object", "properties": map[string]any{"enabled": map[string]any{"type": "boolean"}, "email": map[string]any{"type": "string", "format": "email"}, "challenge": map[string]any{"type": "string", "enum": []string{"http-01", "tls-alpn-01", "dns-01"}}, "dns_provider": map[string]any{"type": "string"}, "domains": map[string]any{"type": "array", "maxItems": 100, "uniqueItems": true, "items": map[string]any{"type": "string", "format": "hostname"}}}, "additionalProperties": false}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Settings saved", "202": "Listener change saved; restart required", "400": "Malformed or read-only field", "422": "Invalid merged settings", "500": "Persistence failed"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/ssl/dns-credentials", Method: "GET", OperationID: "getServerSSLDNSCredentialStatus", Summary: "Read DNS credential status", Description: "Read only configured variable names and the last successful validation time; never return credential values.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "DNS credential status", "401": "Unauthenticated", "503": "Status unavailable"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/ssl/dns-credentials", Method: "PATCH", OperationID: "updateServerSSLDNSCredentials", Summary: "Update DNS credentials", Description: "Write-only DNS provider credentials. Requires the current administrator password. Omitted variables are unchanged, null removes one variable, and clear removes all values. Credentials are never returned; provider warnings contain variable names only.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"current_password"}, "properties": map[string]any{"credentials": map[string]any{"type": "object", "propertyNames": map[string]any{"pattern": "^[A-Z][A-Z0-9_]{0,63}$"}, "additionalProperties": map[string]any{"type": [2]string{"string", "null"}, "maxLength": 4096}}, "clear": map[string]any{"type": "boolean"}, "current_password": map[string]any{"type": "string", "writeOnly": true}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Credentials saved and warning names returned", "400": "Malformed request", "401": "Invalid current password", "422": "Invalid provider or credential variable", "500": "Credential persistence or audit failed"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/notifications", Method: "GET", OperationID: "getServerNotificationPolicy", Summary: "Read server notification policy", Description: "Read the server-wide WebUI notification defaults, email event defaults, and SSL reminder policy. SMTP credentials are not included.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Notification policy returned", "401": "Unauthenticated", "403": "Insufficient role"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/notifications", Method: "PATCH", OperationID: "updateServerNotificationPolicy", Summary: "Update server notification policy", Description: "Partially update server-wide notification defaults. Email event keys must be supported by the server; omitted events retain their configured values. SMTP credentials are not writable through this route.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"backup_success": map[string]any{"type": "boolean"}, "backup_failure": map[string]any{"type": "boolean"}, "ssl_expiring": map[string]any{"type": "boolean"}, "ssl_expiring_days": map[string]any{"type": "integer", "enum": []int{7, 3, 1}}, "ssl_renewal_failure": map[string]any{"type": "boolean"}, "security_alerts": map[string]any{"type": "boolean"}, "update_available": map[string]any{"type": "boolean"}, "email_events": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "boolean"}}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Notification policy updated", "400": "Invalid policy", "401": "Unauthenticated", "403": "Insufficient role", "500": "Persistence failed"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/{username}/profile", Method: "GET", OperationID: "getAdminProfile", Summary: "Read administrator profile", Description: "Read the authenticated administrator's own profile and email verification state.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("username")}, OperatorOnly: true},
		{Path: "/server/{adminPath}/{username}/profile", Method: "PATCH", OperationID: "updateAdminProfile", Summary: "Update administrator profile", Description: "Update the authenticated administrator's username, account email, or notification email. Email changes require the current password; changing account email also requires TOTP when enabled. Addresses remain unchanged until verification completes when verification is enabled and SMTP is available.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("username")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"username": stringSchema, "email": map[string]any{"type": "string", "format": "email"}, "notification_email": map[string]any{"type": "string", "format": "email"}, "current_password": map[string]any{"type": "string", "writeOnly": true}, "totp_code": map[string]any{"type": "string", "writeOnly": true}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Profile updated", "202": "Email verification sent", "400": "Invalid profile fields", "401": "Current password or TOTP is invalid", "409": "Email or username is already in use", "503": "Email verification unavailable"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/{username}/profile/token", Method: "GET", OperationID: "getAdminProfileToken", Message: "Administrator profile token metadata retrieved", Summary: "Read own profile token metadata", Description: "Return the authenticated administrator's named profile-token metadata only; a missing profile token returns 404. Secret values are never returned and the response is not stored.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("username")}, Response: model.AdminProfileTokenEnvelope{}, Responses: responseSet(map[string]string{"401": "Administrator authentication required", "404": "Profile token not found", "500": "Unable to read token metadata", "503": "Token storage unavailable"}), OperatorOnly: true, MCPExcluded: true},
		{Path: "/server/{adminPath}/{username}/profile/token", Method: "POST", OperationID: "createOrRotateAdminProfileToken", Message: "Administrator profile token created or rotated", Summary: "Create or regenerate own profile token", Description: "Create the named profile token with 201 or regenerate it in place with 200, preserving scope and expiry. The secret is returned once; other named tokens are unchanged. The request body is empty and responses are not stored.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("username")}, ResponseCode: "201", Response: model.AdminProfileTokenOneTimeEnvelope{}, Responses: responseWithModel(responseSet(map[string]string{"200": "Profile token regenerated", "400": "Invalid request", "401": "Administrator authentication required", "404": "Administrator not found", "500": "Unable to create or rotate token", "503": "Token storage unavailable"}), model.AdminProfileTokenOneTimeEnvelope{}, "200"), OperatorOnly: true, MCPExcluded: true},
		{Path: "/server/{adminPath}/security/tokens", Method: "GET", OperationID: "listAdminTokens", Message: "Administrator tokens retrieved", Summary: "List own administrator tokens", Description: "List only the authenticated administrator's token metadata; owner fields and secret values are omitted. Responses are not stored.", Parameters: []map[string]any{pathParam("adminPath")}, Response: model.AdminTokenListEnvelope{}, Responses: responseSet(map[string]string{"401": "Administrator authentication required", "500": "Unable to list tokens", "503": "Token storage unavailable"}), OperatorOnly: true, MCPExcluded: true},
		{Path: "/server/{adminPath}/security/tokens/{id}", Method: "DELETE", OperationID: "revokeAdminToken", Summary: "Revoke own administrator token", Description: "Revoke only a token owned by the authenticated administrator. Missing and foreign token IDs both return 404.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("id")}, Responses: map[string]any{"204": map[string]any{"description": "Token revoked"}, "401": map[string]any{"description": "Administrator authentication required"}, "404": map[string]any{"description": "Token not found"}, "500": map[string]any{"description": "Unable to revoke token"}}, OperatorOnly: true, MCPExcluded: true},
		{Path: "/server/{adminPath}/security/tokens/{id}/rotate", Method: "POST", OperationID: "rotateAdminToken", Message: "Administrator token rotated", Summary: "Rotate own administrator token", Description: "Replace a token owned by the authenticated administrator, preserve name, scope, and expiry, invalidate the old secret immediately, and return the new secret once. Responses are not stored.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("id")}, Response: model.AdminTokenRotationEnvelope{}, Responses: responseSet(map[string]string{"401": "Administrator authentication required", "404": "Token not found", "500": "Unable to rotate token", "503": "Token storage unavailable"}), OperatorOnly: true, MCPExcluded: true},
		{Path: "/server/{adminPath}/settings", Method: "PATCH", OperationID: "updateServerSettings", Summary: "Update server settings", Description: "Update administrative server settings.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(objectSchema), OperatorOnly: true},
		{Path: "/server/{adminPath}/updates", Method: "GET", OperationID: "getServerUpdateSettings", Summary: "Read server update settings", Description: "Read the release channel, update settings, last check, staged update state, and durable node-by-node cluster rollout status when shared cluster storage is active.", Parameters: []map[string]any{pathParam("adminPath")}, OperatorOnly: true},
		{Path: "/server/{adminPath}/updates", Method: "PATCH", OperationID: "updateServerUpdateSettings", Summary: "Update server update settings", Description: "Update the release channel, automatic installation, release deferral, and minimum client versions.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "properties": map[string]any{"branch": map[string]any{"type": "string", "enum": []string{"stable", "beta", "devel"}}, "auto_install": map[string]any{"type": "boolean"}, "defer_days": map[string]any{"type": "integer", "minimum": 0, "maximum": 365}, "cli_min_version": stringSchema, "agent_min_version": stringSchema}, "additionalProperties": false}), OperatorOnly: true},
		{Path: "/server/{adminPath}/updates/check", Method: "POST", OperationID: "checkServerUpdates", Summary: "Check for server updates", Description: "Check the configured release channel and persist a successful check result.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Update check completed", "502": "Update source unavailable or invalid"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/updates/apply", Method: "POST", OperationID: "applyServerUpdate", Summary: "Apply a server update", Description: "Stage the eligible release and request a graceful restart. Requires the exact confirmation word UPDATE and an elevated server process.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"confirm"}, "properties": map[string]any{"confirm": map[string]any{"type": "string", "enum": []string{"UPDATE"}}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"202": "Update staged and restart requested", "400": "Confirmation required", "409": "No eligible update or server is not elevated", "502": "Update source or staging failed", "503": "Safe staging unavailable"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/updates/dismiss", Method: "POST", OperationID: "dismissServerUpdate", Summary: "Dismiss a server update", Description: "Dismiss the current available version for the authenticated administrator only.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"version"}, "properties": map[string]any{"version": stringSchema}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Version dismissed for this administrator", "400": "Invalid request", "401": "Administrator identity unavailable", "409": "Version is not the current available release", "500": "Preference persistence failed", "503": "Update state or preferences unavailable"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/roles", Method: "GET", OperationID: "listServerRoles", Summary: "List regular-user roles", Description: "List persisted roles with stable IDs and canonical permissions.", Parameters: []map[string]any{pathParam("adminPath")}, Responses: responseSet(map[string]string{"200": "Roles listed"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/roles", Method: "POST", OperationID: "createServerRole", Summary: "Create regular-user role", Description: "Persist a custom role. Names are unique slugs and permissions use the regular-user permission catalogue.", Parameters: []map[string]any{pathParam("adminPath")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"name", "permissions"}, "properties": map[string]any{"name": map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9_-]{1,31}$"}, "permissions": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"read", "write", "delete", "moderate"}}, "minItems": 1, "uniqueItems": true}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"201": "Role created", "409": "Role name already exists", "422": "Invalid role name or permissions"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/roles/{id}", Method: "GET", OperationID: "getServerRole", Summary: "Read regular-user role", Description: "Read a role by its stable database ID.", Parameters: []map[string]any{pathParam("adminPath"), roleIDParam}, Responses: responseSet(map[string]string{"200": "Role found", "404": "Role not found"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/roles/{id}", Method: "PATCH", OperationID: "updateServerRole", Summary: "Update regular-user role", Description: "Update permissions for a custom role. Built-in roles are immutable.", Parameters: []map[string]any{pathParam("adminPath"), roleIDParam}, RequestBody: body(map[string]any{"type": "object", "required": []string{"permissions"}, "properties": map[string]any{"permissions": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"read", "write", "delete", "moderate"}}, "minItems": 1}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Role updated", "403": "Built-in role is immutable", "422": "Invalid permissions or stale role ID"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/roles/{id}", Method: "DELETE", OperationID: "deleteServerRole", Summary: "Delete regular-user role", Description: "Atomically reassign users to replacement_role_id and delete a custom role. Built-in roles are immutable.", Parameters: []map[string]any{pathParam("adminPath"), roleIDParam}, RequestBody: body(map[string]any{"type": "object", "required": []string{"replacement_role_id"}, "properties": map[string]any{"replacement_role_id": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}}, "additionalProperties": false}), Responses: responseSet(map[string]string{"200": "Role deleted and users reassigned", "403": "Built-in or default role is protected", "422": "Invalid replacement or stale role ID"}), OperatorOnly: true},
		{Path: "/server/{adminPath}/moderation/users/{id}/sessions/revoke", Method: "POST", OperationID: "revokeModeratedUserSessions", Summary: "Revoke user sessions", Description: "End every active session for the identified user.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("id")}, Responses: map[string]any{"200": map[string]any{"description": "Sessions revoked", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "required": []string{"revoked"}, "properties": map[string]any{"revoked": map[string]any{"type": "integer", "format": "int64", "minimum": 0}}}}}}}, OperatorOnly: true},
		{Path: "/server/{adminPath}/moderation/users/{id}/role", Method: "PUT", OperationID: "changeModeratedUserRole", Summary: "Change user role", Description: "Assign an existing role to the identified user.", Parameters: []map[string]any{pathParam("adminPath"), pathParam("id")}, RequestBody: body(map[string]any{"type": "object", "required": []string{"role"}, "properties": map[string]any{"role": stringSchema}, "additionalProperties": false}), OperatorOnly: true},
	}
	ops = append(ops,
		Operation{Path: "/server/{adminPath}/network/tor", Method: http.MethodGet, OperationID: "getTorStatus", Message: "Tor status and settings retrieved", Summary: "Get Tor status", Description: "Return the managed Tor process status and current settings.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.TorStatusEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "Tor status and settings returned"})},
		Operation{Path: "/server/{adminPath}/network/tor", Method: http.MethodPatch, OperationID: "updateTorSettings", Message: "Tor settings updated", Summary: "Update Tor settings", Description: "Validate and save the complete Tor settings object, then apply it to the managed process. A 200 response contains either the success status or validation errors.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.TorSettings{}, Response: model.TorSettingsPatchEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "Tor settings updated or validation errors returned", "400": "Malformed settings JSON", "500": "Tor settings could not be saved"})},
		Operation{Path: "/server/{adminPath}/network/tor/validate", Method: http.MethodPost, OperationID: "validateTorSettings", Message: "Tor settings validated", Summary: "Validate Tor settings", Description: "Validate a complete Tor settings object without saving or applying it.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.TorSettings{}, Response: model.TorValidationEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "Tor settings are valid or validation errors are returned", "400": "Malformed settings JSON"})},
		Operation{Path: "/server/{adminPath}/network/tor/regenerate", Method: http.MethodPost, OperationID: "regenerateTorAddress", Message: "Tor address regenerated", Summary: "Regenerate Tor address", Description: "Regenerate the managed Tor hidden-service address asynchronously.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.OverlayActionEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "Tor address regeneration started", "503": "Tor is unavailable"})},
		Operation{Path: "/server/{adminPath}/network/tor/restart", Method: http.MethodPost, OperationID: "restartTor", Message: "Tor provider restart accepted", Summary: "Restart Tor process", Description: "Restart only the managed Tor process while the server continues serving requests.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.OverlayActionEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "Tor restart accepted", "502": "Tor restart failed", "503": "Tor manager unavailable"}), MCPExcluded: true},
		Operation{Path: "/server/{adminPath}/network/tor/vanity", Method: http.MethodGet, OperationID: "getTorVanityStatus", Message: "Tor vanity generation status retrieved", Summary: "Get Tor vanity generation status", Description: "Return the in-process vanity search state and persisted candidate addresses.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.TorVanityStatusEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "Tor vanity status returned", "503": "Tor vanity manager unavailable"})},
		Operation{Path: "/server/{adminPath}/network/tor/vanity", Method: http.MethodPost, OperationID: "startTorVanityGeneration", Message: "Tor vanity generation started", Summary: "Start Tor vanity generation", Description: "Start one background v3 onion-address search using a 1–6 character base32 prefix and an optional worker count.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.TorVanityStartRequest{}, Response: model.TorVanityStatusEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "Tor vanity search started", "409": "A search is already running", "422": "Invalid prefix or worker count", "503": "Tor vanity manager unavailable"})},
		Operation{Path: "/server/{adminPath}/network/tor/vanity", Method: http.MethodDelete, OperationID: "cancelTorVanityGeneration", Message: "Tor vanity generation cancellation accepted", Summary: "Cancel Tor vanity generation", Description: "Cancel the active vanity search while retaining candidates already written to disk.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.OverlayActionEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "Tor vanity cancellation accepted", "409": "No search is running", "503": "Tor vanity manager unavailable"})},
		Operation{Path: "/server/{adminPath}/network/tor/vanity/apply", Method: http.MethodPost, OperationID: "applyTorVanityAddress", Message: "Tor vanity address application started", Summary: "Apply Tor vanity address", Description: "Apply a persisted vanity candidate and restart Tor with the new hidden-service identity.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.TorVanityApplyRequest{}, Response: model.TorVanityApplyEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "Tor vanity address application started", "400": "Invalid request", "503": "Tor manager unavailable"})},
		Operation{Path: "/server/{adminPath}/network/tor/import", Method: http.MethodPost, OperationID: "importTorKeys", Message: "Tor hidden-service keys imported", Summary: "Import Tor hidden-service keys", Description: "Import one archive or multipart hidden-service key files and validate the resulting identity.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, RequestBody: map[string]any{"required": true, "content": map[string]any{"multipart/form-data": map[string]any{"schema": map[string]any{"type": "object", "properties": map[string]any{"archive": map[string]any{"type": "string", "format": "binary"}, "hostname": map[string]any{"type": "string"}, "hs_ed25519_secret_key": map[string]any{"type": "string", "format": "binary"}, "hs_ed25519_public_key": map[string]any{"type": "string", "format": "binary"}}}}}}, Response: model.TorVanityImportEnvelope{}, ResponseCode: "201", Responses: responseSet(map[string]string{"201": "Tor hidden-service keys imported", "400": "Invalid key files", "403": "Browser request failed CSRF validation", "500": "Private import storage could not be prepared", "503": "Tor vanity manager unavailable"})},
		Operation{Path: "/server/{adminPath}/network/i2p", Method: http.MethodGet, OperationID: "getI2PStatus", Message: "I2P status and settings retrieved", Summary: "Get I2P status", Description: "Return the I2P provider status, configuration, address, and uptime.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.I2PStatusEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "I2P status and settings returned"})},
		Operation{Path: "/server/{adminPath}/network/i2p", Method: http.MethodPatch, OperationID: "updateI2PSettings", Message: "I2P settings updated", Summary: "Update I2P settings", Description: "Validate and save the complete I2P settings object, including its opt-in enabled toggle.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.I2PSettings{}, Response: model.I2PSettingsEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "I2P settings updated", "400": "Invalid I2P settings", "500": "I2P settings could not be saved"})},
		Operation{Path: "/server/{adminPath}/network/i2p/validate", Method: http.MethodPost, OperationID: "validateI2PSettings", Message: "I2P settings validated", Summary: "Validate I2P settings", Description: "Validate a complete I2P settings object without saving or applying it.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Request: model.I2PSettings{}, Response: model.OverlayValidationEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "I2P settings are valid", "400": "Invalid I2P settings"})},
		Operation{Path: "/server/{adminPath}/network/i2p/regenerate", Method: http.MethodPost, OperationID: "regenerateI2PAddress", Message: "I2P address regenerated", Summary: "Regenerate I2P address", Description: "Regenerate the persisted I2P destination and restart the provider.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.OverlayActionEnvelope{}, ResponseCode: "200", Responses: responseSet(map[string]string{"200": "I2P address regenerated", "502": "I2P address regeneration failed", "503": "I2P provider unavailable"})},
		Operation{Path: "/server/{adminPath}/network/i2p/restart", Method: http.MethodPost, OperationID: "restartI2PProvider", Message: "I2P provider restart accepted", Summary: "Restart I2P provider", Description: "Reapply current I2P settings and start the provider.", Parameters: []map[string]any{pathParam("adminPath")}, Auth: "operator", OperatorOnly: true, Response: model.OverlayActionEnvelope{}, ResponseCode: "202", Responses: responseSet(map[string]string{"202": "I2P provider restart accepted", "400": "I2P settings rejected", "503": "I2P provider unavailable"})},
	)
	ops = append(ops, publicOperations()...)
	ops = append(ops, authOperations()...)
	ops = append(ops, userLifecycleOperations()...)
	ops = append(ops, adminOperations()...)
	ops = append(ops, registeredOperationsSupplement()...)
	for i := range ops {
		ops[i].Listed = !ops[i].OperatorOnly && !ops[i].Internal
		if ops[i].Auth == "" {
			ops[i].Auth = operationAuthentication(ops[i])
		}
		if ops[i].Message == "" {
			ops[i].Message = DefaultResponseMessage(ops[i].Method, ops[i].OperationID)
		}
		if ops[i].Responses == nil {
			if ops[i].Response != nil && ops[i].ResponseCode != "" {
				ops[i].Responses = make(map[string]any)
			} else {
				ops[i].Responses = defaultJSONResponses()
			}
		}
		if ops[i].Response != nil {
			ops[i].Responses = responseWithModel(ops[i].Responses, ops[i].Response, ops[i].ResponseCode)
		}
		if ops[i].GraphQLExcluded == "" {
			ops[i].GraphQLExcluded = GraphQLExclusion(ops[i])
		}
	}
	return ops
}

func GraphQLExclusion(operation Operation) string {
	if strings.ToUpper(operation.Method) != http.MethodGet {
		return ""
	}
	switch {
	case operation.Binary != "":
		return "Binary"
	case operation.Internal:
		return "Internal"
	case operation.Compatibility:
		return "Compatibility"
	case strings.Contains(operation.Path, "/server/graphql") || strings.HasSuffix(operation.Path, "/graphql"):
		return "Transport"
	case strings.Contains(operation.Path, "/swagger") || strings.Contains(operation.Path, "/openapi"):
		return "Document"
	case strings.HasSuffix(operation.Path, "/") && operation.Path != "/":
		return "Redirect"
	case strings.Contains(operation.Path, "healthz") && operation.Path != "/server/healthz":
		return "Health alias"
	case operation.Path == "/server/preferences/sync/import" || strings.HasSuffix(operation.Path, "/preferences/sync/import"):
		return "Cookie write"
	case strings.Contains(operation.Path, "/server/preferences") || strings.Contains(operation.Path, "/users/preferences"):
		return "Personalized"
	case operation.Path == "/server/contact":
		return "Stateful"
	case operation.Auth == "service":
		return "service"
	case operation.Auth != "" && operation.Auth != "none":
		return "Authenticated"
	default:
		return ""
	}
}

// MCPRouteExcluded classifies only API capabilities that the protocol contract
// prohibits from tool exposure; visibility is stored on the route declaration.
func MCPRouteExcluded(method, path string) bool {
	method = strings.ToUpper(method)
	path = normalizeOpenAPIPath(path)
	if method == "" || path == "" {
		return false
	}
	return path == "/mcp" || path == "/api/mcp" || strings.HasSuffix(path, "/server/mcp") ||
		strings.HasPrefix(path, "/server/auth/") || strings.HasPrefix(path, "/users/auth/") ||
		path == "/users/tokens" || strings.HasPrefix(path, "/users/tokens/") ||
		path == "/server/{adminPath}/tokens" || strings.HasPrefix(path, "/server/{adminPath}/tokens/") ||
		path == "/server/preferences/sync/import" || path == "/users/preferences/sync/import"
}

func DefaultResponseMessage(method, operationID string) string {
	switch method {
	case http.MethodGet, http.MethodHead:
		return "Retrieved successfully"
	case http.MethodPut, http.MethodPatch:
		return "Updated successfully"
	case http.MethodDelete:
		return "Deleted successfully"
	case http.MethodPost:
		id := strings.ToLower(operationID)
		if strings.HasPrefix(id, "create") || strings.HasPrefix(id, "register") || strings.HasPrefix(id, "start") || strings.Contains(id, "share") {
			return "Created successfully"
		}
	}
	return "OK"
}

// SpecWithRoutes merges code-authored operation metadata with the API routes
// discovered from the running router. Registered routes without explicit
// metadata still appear as generic operations, so route coverage cannot
// silently depend on a manually maintained list.
func SpecWithRoutes(routes []Route) []Operation {
	operations := make(map[string]Operation)
	for _, operation := range OperationRegistry() {
		if operation.Request != nil && operation.RequestBody == nil {
			schema, err := ModelSchema(operation.Request)
			if err != nil {
				panic(fmt.Sprintf("request model for %s %s: %v", operation.Method, operation.Path, err))
			}
			operation.RequestBody = modelRequestBody(schema)
		}
		if operation.Response != nil {
			operation.Responses = responseWithModel(operation.Responses, operation.Response, operation.ResponseCode)
		}
		operations[operationKey(operation.Method, operation.Path)] = operation
	}
	for _, route := range routes {
		path := normalizeOpenAPIPath(route.Path)
		if path == "" {
			continue
		}
		methods := append([]string(nil), route.Methods...)
		for _, method := range methods {
			method = strings.ToUpper(strings.TrimSpace(method))
			if !supportedMethod(method) {
				continue
			}
			key := operationKey(method, path)
			operation, exists := operations[key]
			if route.Internal || route.Kind == "internal" {
				if exists {
					operation.Internal = true
					operation.Listed = false
					operations[key] = operation
				}
				continue
			}
			if !exists {
				var requestBody map[string]any
				if supplied, ok := route.Request.(map[string]any); ok {
					requestBody = supplied
				} else if route.Request != nil {
					schema, err := ModelSchema(route.Request)
					if err != nil {
						panic(fmt.Sprintf("request model for %s %s: %v", method, path, err))
					}
					requestBody = modelRequestBody(schema)
				}
				if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
					if requestBody == nil {
						mediaType := "application/json"
						schema := map[string]any{"type": "object", "additionalProperties": true}
						if strings.HasSuffix(path, "/uploads") {
							mediaType = "application/octet-stream"
							schema = map[string]any{"type": "string", "format": "binary"}
						}
						requestBody = map[string]any{"required": true, "content": map[string]any{mediaType: map[string]any{"schema": schema}}}
					}
				}
				summary := route.Summary
				if summary == "" {
					summary = method + " " + path
				}
				operationID := route.OperationID
				if operationID == "" {
					operationID = genericOperationID(method, path)
				}
				operation = Operation{
					Path: path, Method: method,
					OperationID:     operationID,
					Summary:         summary,
					Description:     route.Description,
					Listed:          route.Listed,
					Auth:            route.Auth,
					Primary:         route.Primary,
					Message:         route.Message,
					Binary:          route.Binary,
					Parameters:      genericPathParameters(path),
					RequestBody:     requestBody,
					Responses:       genericResponses(method, route.ResponseContentType),
					GraphQLExcluded: route.GraphQLExcluded,
					Compatibility:   route.Compatibility,
				}
				if operation.Description == "" {
					operation.Description = "Registered API operation. See the server API documentation for authentication and payload details."
				}
				if operation.Message == "" {
					operation.Message = DefaultResponseMessage(method, operationID)
				}
				if supplied, ok := route.Response.(map[string]any); ok {
					operation.Responses = supplied
				} else if route.Response != nil {
					operation.Responses = responseWithModel(operation.Responses, route.Response, route.ResponseCode)
				}
				if route.Handler == nil && route.Summary == "" && !route.Internal {
					operation.Listed = true
				}
				if operation.Auth == "" {
					operation.Auth = operationAuthentication(operation)
				}
			}
			if route.Auth != "" {
				operation.Auth = route.Auth
			}
			if route.OperationID != "" {
				operation.OperationID = route.OperationID
			}
			if route.GraphQLExcluded != "" {
				operation.GraphQLExcluded = route.GraphQLExcluded
			}
			if route.MCPExcluded {
				operation.MCPExcluded = true
			}
			if route.Summary != "" {
				operation.Summary = route.Summary
			}
			if route.Description != "" {
				operation.Description = route.Description
			}
			if route.Handler != nil || route.OperationID != "" || route.Summary != "" {
				operation.Listed = route.Listed
			}
			if supplied, ok := route.Request.(map[string]any); ok {
				operation.RequestBody = supplied
			} else if route.Request != nil {
				schema, err := ModelSchema(route.Request)
				if err != nil {
					panic(fmt.Sprintf("request model for %s %s: %v", method, path, err))
				}
				operation.RequestBody = modelRequestBody(schema)
			}
			if supplied, ok := route.Response.(map[string]any); ok {
				operation.Responses = supplied
			} else if route.Response != nil {
				operation.Responses = responseWithModel(operation.Responses, route.Response, route.ResponseCode)
			}
			if route.Primary != "" {
				operation.Primary = route.Primary
			}
			if route.Message != "" {
				operation.Message = route.Message
			}
			if route.Binary != "" {
				operation.Binary = route.Binary
			}
			if route.DebugOnly {
				operation.DebugOnly = true
			}
			if operation.MountedWhen == "" {
				operation.MountedWhen = route.MountedWhen
			}
			operations[key] = operation
		}
	}
	result := make([]Operation, 0, len(operations))
	for _, operation := range operations {
		if operation.Internal {
			continue
		}
		result = append(result, operation)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].Path != result[j].Path {
			return result[i].Path < result[j].Path
		}
		return result[i].Method < result[j].Method
	})
	return result
}

func modelRequestBody(schema map[string]any) map[string]any {
	return map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
}

func responseWithModel(responses map[string]any, model any, responseCode string) map[string]any {
	schema, err := ModelSchema(model)
	if err != nil {
		panic(fmt.Sprintf("response model: %v", err))
	}
	if responseCode == "" {
		responseCode = "200"
	}
	response, _ := responses[responseCode].(map[string]any)
	if response == nil {
		response = map[string]any{"description": "Successful response"}
	}
	content, _ := response["content"].(map[string]any)
	if content == nil {
		content = make(map[string]any)
	}
	content["application/json"] = map[string]any{"schema": schema}
	response["content"] = content
	responses[responseCode] = response
	return responses
}

func normalizeOpenAPIPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path == "/" {
		return path
	}
	return strings.TrimSuffix(path, "/")
}

func operationKey(method, path string) string { return strings.ToUpper(method) + " " + path }

func operationAuthentication(operation Operation) string {
	path := operation.Path
	switch {
	case operation.OperatorOnly || strings.Contains(path, "{adminPath}") || strings.Contains(path, "/administration/"):
		return "operator"
	case path == "/server/mcp":
		return "token"
	case path == "/" || strings.HasPrefix(path, "/server/healthz") || strings.HasPrefix(path, "/server/auth/") || path == "/server/contact" || strings.HasPrefix(path, "/shares/"):
		return "none"
	case path == "/speed-tests" && operation.Method == http.MethodPost:
		return "owner"
	case strings.HasPrefix(path, "/users/") || path == "/users" && operation.Method != http.MethodPost:
		return "owner"
	case strings.HasPrefix(path, "/speed-tests/") || path == "/speed-tests":
		return "owner"
	default:
		return "token"
	}
}

func supportedMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func genericOperationID(method, path string) string {
	var id strings.Builder
	method = strings.ToLower(method)
	id.WriteString(method)
	upperNext := true
	for _, character := range path {
		if character == '{' {
			id.WriteString("By")
			upperNext = true
			continue
		}
		if character == '}' {
			continue
		}
		if character < '0' || character > '9' && character < 'A' || character > 'Z' && character < 'a' || character > 'z' {
			upperNext = true
			continue
		}
		if upperNext {
			if character >= 'a' && character <= 'z' {
				character -= 'a' - 'A'
			}
			upperNext = false
		}
		id.WriteRune(character)
	}
	if id.Len() == 0 {
		id.WriteString("apiOperation")
	}
	pathHash := sha256.Sum256([]byte(path))
	return id.String() + "_" + hex.EncodeToString(pathHash[:4])
}

func defaultJSONResponses() map[string]any {
	return map[string]any{"200": map[string]any{
		"description": "Successful response",
		"content":     map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": true}}},
	}}
}

func binaryResponse(contentType string) map[string]any {
	return map[string]any{"200": map[string]any{
		"description": "Successful response",
		"content":     map[string]any{contentType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}},
	}}
}

func genericResponses(method, contentType string) map[string]any {
	if method == http.MethodHead || method == http.MethodOptions {
		return map[string]any{"204": map[string]any{"description": "Successful response"}}
	}
	if contentType == "" {
		return defaultJSONResponses()
	}
	return map[string]any{"200": map[string]any{
		"description": "Successful response",
		"content":     map[string]any{contentType: map[string]any{"schema": map[string]any{"type": "string", "format": "binary"}}},
	}}
}

func genericPathParameters(path string) []map[string]any {
	parameters := make([]map[string]any, 0)
	for remaining := path; ; {
		start := strings.IndexByte(remaining, '{')
		if start < 0 {
			break
		}
		remaining = remaining[start+1:]
		end := strings.IndexByte(remaining, '}')
		if end < 0 {
			break
		}
		name := remaining[:end]
		if name != "" {
			parameters = append(parameters, map[string]any{
				"name": name, "in": "path", "required": true,
				"schema": map[string]any{"type": "string"},
			})
		}
		remaining = remaining[end+1:]
	}
	return parameters
}

// SpecHandler serves the OpenAPI JSON generated from OperationRegistry.
func SpecHandler(w http.ResponseWriter, r *http.Request) {
	SpecHandlerWithRoutes(w, r, nil)
}

// SpecHandlerWithRoutes serves an OpenAPI document that includes the supplied
// runtime route inventory in addition to annotated operation metadata.
func SpecHandlerWithRoutes(w http.ResponseWriter, r *http.Request, routes []Route) {
	SpecHandlerWithRoutesWhen(w, r, routes, nil, absoluteURL(r, "/api/v1"))
}

// SpecHandlerWithRoutesWhen serves the embedded superset after removing routes
// whose runtime mount conditions are false.
func SpecHandlerWithRoutesWhen(w http.ResponseWriter, r *http.Request, routes []Route, mounted func(string) bool, serverURL string) {
	document, err := RuntimeSpecDocument(routes, serverURL, mounted)
	if err != nil {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(document); err != nil {
		http.Error(w, i18n.HTTPErrorMessage(r, http.StatusInternalServerError), http.StatusInternalServerError)
	}
}

//go:embed openapi.json
var embeddedOpenAPISpec []byte

// RuntimeSpecDocument applies the mounted-route inventory and runtime
// conditions to the committed OpenAPI superset.
func RuntimeSpecDocument(routes []Route, serverURL string, mounted func(string) bool) (map[string]any, error) {
	var document map[string]any
	if err := json.Unmarshal(embeddedOpenAPISpec, &document); err != nil {
		return nil, err
	}
	servers := []map[string]string{{"url": serverURL, "description": "API v1"}}
	document["servers"] = servers
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("embedded OpenAPI snapshot has no paths object")
	}
	current := SpecDocument(routes, serverURL)
	currentPaths, _ := current["paths"].(map[string]any)
	for path, value := range currentPaths {
		methods, _ := value.(map[string]any)
		if paths[path] == nil {
			paths[path] = methods
			continue
		}
		mountedMethods, _ := paths[path].(map[string]any)
		for method, operation := range methods {
			if mountedMethods[method] == nil {
				mountedMethods[method] = operation
			}
		}
	}
	for path, value := range paths {
		methods, _ := value.(map[string]any)
		for method, value := range methods {
			operation, _ := value.(map[string]any)
			condition, _ := operation["x-mounted-when"].(string)
			if condition != "" && mounted != nil && !mounted(condition) {
				delete(methods, method)
			}
		}
		if len(methods) == 0 {
			delete(paths, path)
		}
	}
	return document, nil
}

// SpecDocument returns the deterministic OpenAPI document for the supplied
// route inventory and server URL.
func SpecDocument(routes []Route, serverURL string) map[string]any {
	paths := map[string]any{}
	for _, operation := range SpecWithRoutes(routes) {
		methods, _ := paths[operation.Path].(map[string]any)
		if methods == nil {
			methods = map[string]any{}
			paths[operation.Path] = methods
		}
		parameters := operation.Parameters
		entry := map[string]any{
			"operationId":      operation.OperationID,
			"summary":          operation.Summary,
			"description":      operation.Description,
			"responses":        operation.Responses,
			"x-mcp-excluded":   operation.MCPExcluded,
			"x-operator-only":  operation.OperatorOnly,
			"x-authentication": operation.Auth,
		}
		if operation.Primary != "" {
			entry["x-text-primary"] = operation.Primary
		}
		if operation.Message != "" {
			entry["x-text-message"] = operation.Message
		}
		if operation.Binary != "" {
			entry["x-response-binary"] = operation.Binary
		}
		if len(parameters) > 0 {
			entry["parameters"] = parameters
		}
		if operation.RequestBody != nil {
			entry["requestBody"] = operation.RequestBody
		}
		if operation.MountedWhen != "" {
			entry["x-mounted-when"] = operation.MountedWhen
		}
		methods[strings.ToLower(operation.Method)] = entry
	}
	document := map[string]any{
		"openapi": "3.0.0",
		"info":    map[string]string{"title": "CasSpeed API", "description": "Self-hosted speed testing server API", "version": "1.0.0"},
		"servers": []map[string]string{{"url": serverURL, "description": "API v1"}},
		"paths":   paths,
	}
	return document
}
