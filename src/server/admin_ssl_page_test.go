package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
)

func TestAdminSSLDNSCredentialsAreSeparateWriteOnlyResource(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Logger = nil
	server.Config.Server.SSL.LetsEncrypt.DNSProvider = "cloudflare"
	server.Config.Server.SSL.LetsEncrypt.Challenge = "dns-01"
	account := &model.Admin{Username: "ssl-admin", Password: admin.HashPassword("Current Password 456!"), Role: "primary", Enabled: true}
	if err := server.Store.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	identityContext := func(request *http.Request) *http.Request {
		identity := apiTokenIdentity{Admin: true, ID: "admin-" + strconv.Itoa(account.ID), Owner: "admin:" + strconv.Itoa(account.ID)}
		return request.WithContext(context.WithValue(request.Context(), apiTokenContextKey{}, identity))
	}

	pagePath := "/server/administration/ssl"
	get := httptest.NewRequest(http.MethodGet, "http://casspeed.test"+pagePath, nil)
	getResponse := httptest.NewRecorder()
	server.handleAdminSSLPage(getResponse, get)
	if getResponse.Code != http.StatusOK {
		t.Fatalf("GET SSL page returned %d: %s", getResponse.Code, getResponse.Body.String())
	}
	page := getResponse.Body.String()
	for _, expected := range []string{
		`action="/server/administration/ssl/dns-credentials"`,
		`<label for="dns-value-0">Value</label>`,
		`name="dns_value_0" type="password"`,
		`name="domains"`,
		`Certificate source`,
		`Leave empty to use the resolved FQDN`,
		"CF_DNS_API_TOKEN",
		"CF_API_EMAIL",
		"CF_API_KEY",
	} {
		if !strings.Contains(page, expected) {
			t.Errorf("SSL page is missing %q", expected)
		}
	}
	const csrfMarker = `name="csrf_token" value="`
	csrfStart := strings.Index(page, csrfMarker)
	if csrfStart < 0 {
		t.Fatal("SSL page omitted its CSRF token")
	}
	csrfStart += len(csrfMarker)
	csrfEnd := strings.IndexByte(page[csrfStart:], '"')
	if csrfEnd < 0 {
		t.Fatal("SSL page CSRF token is unterminated")
	}
	csrf := page[csrfStart : csrfStart+csrfEnd]

	secret := "private-value-never-echo"
	values := url.Values{
		"csrf_token":       {csrf},
		"current_password": {"Current Password 456!"},
		"dns_name_0":       {"CF_DNS_API_TOKEN"},
		"dns_value_0":      {secret},
	}
	post := httptest.NewRequest(http.MethodPost, "http://casspeed.test"+pagePath+"/dns-credentials", strings.NewReader(values.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Origin", "http://casspeed.test")
	for _, cookie := range getResponse.Result().Cookies() {
		post.AddCookie(cookie)
	}
	postResponse := httptest.NewRecorder()
	server.handleAdminSSLDNSCredentialsPage(postResponse, identityContext(post))
	if postResponse.Code != http.StatusOK {
		t.Fatalf("credential form POST returned %d: %s", postResponse.Code, postResponse.Body.String())
	}
	if strings.Contains(postResponse.Body.String(), secret) || strings.Contains(postResponse.Body.String(), "Current Password 456!") {
		t.Fatal("credential form echoed a credential or current password")
	}
	if !strings.Contains(postResponse.Body.String(), `value="CF_DNS_API_TOKEN"`) || !strings.Contains(postResponse.Body.String(), "Configured") {
		t.Fatal("credential form did not show the configured variable status")
	}

	apiGet := identityContext(httptest.NewRequest(http.MethodGet, "http://casspeed.test/api/v1/server/administration/ssl/dns-credentials", nil))
	apiGetResponse := httptest.NewRecorder()
	server.handleAdminSSLDNSCredentialsAPI(apiGetResponse, apiGet)
	if apiGetResponse.Code != http.StatusOK {
		t.Fatalf("credential status GET returned %d: %s", apiGetResponse.Code, apiGetResponse.Body.String())
	}
	if strings.Contains(apiGetResponse.Body.String(), secret) || !strings.Contains(apiGetResponse.Body.String(), `"set":true`) || !strings.Contains(apiGetResponse.Body.String(), `"name":"CF_DNS_API_TOKEN"`) {
		t.Fatalf("credential status response was not names-only: %s", apiGetResponse.Body.String())
	}

	clearBody := `{"clear":true,"current_password":"Current Password 456!"}`
	apiPatch := identityContext(httptest.NewRequest(http.MethodPatch, "http://casspeed.test/api/v1/server/administration/ssl/dns-credentials", strings.NewReader(clearBody)))
	apiPatchResponse := httptest.NewRecorder()
	server.handleAdminSSLDNSCredentialsAPI(apiPatchResponse, apiPatch)
	if apiPatchResponse.Code != http.StatusOK {
		t.Fatalf("credential clear PATCH returned %d: %s", apiPatchResponse.Code, apiPatchResponse.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(apiPatchResponse.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	warnings, ok := result["warnings"].([]any)
	if !ok || len(warnings) != 1 || warnings[0] != "CF_DNS_API_TOKEN" {
		t.Fatalf("clear warning = %#v; want only the missing variable name", result["warnings"])
	}
	if strings.Contains(apiPatchResponse.Body.String(), secret) || strings.Contains(apiPatchResponse.Body.String(), "Current Password 456!") {
		t.Fatal("credential clear response disclosed a secret")
	}
}

func TestAdminSSLSettingsResourceRejectsDNSCredentialWrites(t *testing.T) {
	server := newRouteDriftServer(t)
	server.Logger = nil
	request := httptest.NewRequest(http.MethodPatch, "http://casspeed.test/api/v1/server/administration/ssl", strings.NewReader(`{"letsencrypt":{"dns_credentials":{"CF_DNS_API_TOKEN":"private-value-never-echo"}}}`))
	response := httptest.NewRecorder()
	server.handleAdminSSLAPI(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("SSL settings PATCH returned %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "private-value-never-echo") {
		t.Fatal("SSL settings error echoed a DNS credential")
	}
	get := httptest.NewRecorder()
	server.handleAdminSSLAPI(get, httptest.NewRequest(http.MethodGet, "http://casspeed.test/api/v1/server/administration/ssl", nil))
	if strings.Contains(get.Body.String(), "dns_credentials") {
		t.Fatalf("SSL settings GET still exposes the separate credential resource: %s", get.Body.String())
	}
}
