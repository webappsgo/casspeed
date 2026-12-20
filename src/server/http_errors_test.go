package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMethodNotAllowedBuildsAPIEnvelopeAndAllowHeader(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/api/v1/server/network", nil)
	methodNotAllowed(response, request, "GET, PATCH")
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
	if got := response.Header().Get("Allow"); got != "GET, HEAD, PATCH" {
		t.Fatalf("Allow = %q, want GET, HEAD, PATCH", got)
	}
	var envelope struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode API error: %v", err)
	}
	if envelope.OK || envelope.Error != "METHOD_NOT_ALLOWED" {
		t.Fatalf("error envelope = %#v", envelope)
	}
}

func TestMethodNotAllowedRendersHTMLRequestError(t *testing.T) {
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPut, "/server/administration/settings", nil)
	methodNotAllowed(response, request, http.MethodGet)
	if response.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusMethodNotAllowed)
	}
	if got := response.Header().Get("Allow"); got != "GET, HEAD" {
		t.Fatalf("Allow = %q, want GET, HEAD", got)
	}
	if response.Body.Len() == 0 {
		t.Fatal("HTML method error body is empty")
	}
}
