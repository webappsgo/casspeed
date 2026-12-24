package server

import (
	"encoding/json"
	"net/http"
)

// respondJSON writes a JSON response with the given status code and body.
func respondJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(body)
}

// respondError writes a JSON error response.
func respondError(w http.ResponseWriter, r *http.Request, status int) {
	respondJSON(w, status, map[string]string{"error": localizedHTTPMessage(r, status)})
}
