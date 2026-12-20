package server

import (
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/common/i18n"
)

func TestExternalAuthProviderFormBuildsStructuredOIDCConfiguration(t *testing.T) {
	form := map[string][]string{
		"enabled":                  {"true"},
		"name":                     {"corp"},
		"display_name":             {"Corporate login"},
		"issuer":                   {"https://idp.example.test"},
		"client_id":                {"client"},
		"scopes":                   {"openid, profile\nemail"},
		"username_resolution.mode": {"prompt_on_first_login"},
		"username_resolution.allow_custom_on_first_login": {"true"},
		"admin_groups":           {"admins\noperators"},
		"role_mapping_admin":     {"owners, administrators"},
		"role_mapping_moderator": {"support"},
		"pkce":                   {"on"},
		"use_state":              {"on"},
		"use_nonce":              {"on"},
	}
	catalog, err := i18n.Load("en")
	if err != nil {
		t.Fatalf("load test catalog: %v", err)
	}
	values, err := externalPageProviderPayload("oidc", form, catalog)
	if err != nil {
		t.Fatalf("build provider payload: %v", err)
	}
	if values["name"] != "corp" || values["issuer"] != "https://idp.example.test" || values["enabled"] != true {
		t.Fatalf("identity fields = %#v", values)
	}
	scopes, ok := values["scopes"].([]string)
	if !ok || strings.Join(scopes, ",") != "openid,profile,email" {
		t.Fatalf("scopes = %#v", values["scopes"])
	}
	adminGroups, ok := values["admin_groups"].([]string)
	if !ok || strings.Join(adminGroups, ",") != "admins,operators" {
		t.Fatalf("admin groups = %#v", values["admin_groups"])
	}
	roleMapping, ok := values["role_mapping"].(map[string][]string)
	if !ok || strings.Join(roleMapping["admin"], ",") != "owners,administrators" || strings.Join(roleMapping["moderator"], ",") != "support" {
		t.Fatalf("role mapping = %#v", values["role_mapping"])
	}
	usernameResolution, ok := values["username_resolution"].(map[string]any)
	if !ok || usernameResolution["allow_custom_on_first_login"] != true {
		t.Fatalf("username resolution = %#v", values["username_resolution"])
	}
}

func TestExternalAuthPageSchemasAndValueHelpers(t *testing.T) {
	catalog, err := i18n.Load("en")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		t.Run(kind, func(t *testing.T) {
			example := externalProviderExampleMap(kind)
			if len(example) == 0 || len(externalFieldSpecs(kind)) < 10 {
				t.Fatalf("provider form schema is missing for %s", kind)
			}
			if converted := externalProviderMap(example); converted == nil {
				t.Fatal("provider map conversion returned nil")
			}
			fields, groups, roles := externalPageFormValues(kind, example, map[string][]string{
				"name": {"corp"}, "enabled": {"true"}, "admin_groups": {"admins", "operators"},
				"role_mapping_admin": {"owners"}, "username_resolution.mode": {"reject_if_conflict"},
			}, catalog)
			if len(fields) < 8 || groups != "admins\noperators" || len(roles) != 3 || roles[0].Groups != "owners" {
				t.Fatalf("form values: fields=%d groups=%q roles=%+v", len(fields), groups, roles)
			}
			if !externalPageSecretConfigured(map[string]any{providerSecretField(kind) + "_configured": true}, kind) {
				t.Fatal("configured provider secret was not represented")
			}
			form := map[string][]string{"name": {"corp"}, "display_name": {"Corporate login"}}
			for _, spec := range externalFieldSpecs(kind) {
				switch spec.kind {
				case "checkbox":
					form[spec.name] = []string{"on"}
				case "list":
					form[spec.name] = []string{"one, two"}
				case "mapping":
					form[spec.name] = []string{"field=value"}
				case "number":
					form[spec.name] = []string{"365"}
				}
			}
			if _, err := externalPageProviderPayload(kind, form, catalog); err != nil {
				t.Fatalf("build %s provider form payload: %v", kind, err)
			}
		})
	}
	invalidNumber := map[string][]string{"cert_expiry_days": {"not-a-number"}}
	if _, err := externalPageProviderPayload("saml", invalidNumber, catalog); err == nil {
		t.Fatal("invalid numeric form field was accepted")
	}
	if externalPageSecretConfigured(map[string]any{}, "oidc") || externalPageSecretConfigured(make(chan int), "oidc") {
		t.Fatal("missing or unmarshalable secret status was treated as configured")
	}
	if externalPageString("value") != "value" || externalPageString(float64(12.5)) != "12.5" || externalPageString(true) != "" {
		t.Fatal("external form string conversion did not handle supported and unsupported values")
	}
	if got := externalPageList([]any{"one", 2, "", "two"}); got != "one, two" || externalPageList("not-a-list") != "" {
		t.Fatalf("external form list conversion = %q", got)
	}
	if got := externalPageMapText(map[string]any{"z": "last", "a": "first"}); got != "a=first\nz=last" {
		t.Fatalf("external map formatting = %q", got)
	}
	values := map[string]any{}
	externalSetNestedValue(values, "username_resolution.mode", "prompt_on_first_login")
	if got := externalNestedValue(values, "username_resolution.mode"); got != "prompt_on_first_login" || externalNestedValue(values, "username_resolution.mode.invalid") != nil {
		t.Fatalf("nested values = %#v", values)
	}
	if externalFieldHelp(catalog, "issuer") == "" || externalFieldHelp(catalog, "unknown") != "" {
		t.Fatal("field help lookup did not distinguish supported fields")
	}
	if !strings.Contains(adminExternalProviderAPIPath(nil, "oidc", "corp/team"), "corp%2Fteam") {
		t.Fatal("provider API path did not escape provider names")
	}
}
