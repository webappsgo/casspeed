package server

import (
	"net/http"
	"strings"
)

func methodNotAllowed(w http.ResponseWriter, r *http.Request, allowed string) {
	methods := strings.Split(allowed, ",")
	hasGet, hasHead := false, false
	for _, method := range methods {
		switch strings.TrimSpace(method) {
		case http.MethodGet:
			hasGet = true
		case http.MethodHead:
			hasHead = true
		}
	}
	if hasGet && !hasHead {
		withHead := make([]string, 0, len(methods)+1)
		for _, method := range methods {
			method = strings.TrimSpace(method)
			withHead = append(withHead, method)
			if method == http.MethodGet {
				withHead = append(withHead, http.MethodHead)
			}
		}
		allowed = strings.Join(withHead, ", ")
	}
	w.Header().Set("Allow", allowed)
	if strings.Contains(r.URL.Path, "/api/") {
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{
			"ok": false, "error": "METHOD_NOT_ALLOWED",
			"message": serverAdminText(r, "errors.http_405_message"),
		})
		return
	}
	http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
}
