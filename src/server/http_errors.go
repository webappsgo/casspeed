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
			"message": localizedHTTPMessage(r, http.StatusMethodNotAllowed),
		})
		return
	}
	http.Error(w, serverAdminText(r, "errors.http_405_message"), http.StatusMethodNotAllowed)
}

func localizedHTTPMessage(r *http.Request, status int) string {
	key := "errors.http_500_message"
	switch status {
	case http.StatusBadRequest, http.StatusRequestTimeout, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		key = "errors.http_400_message"
	case http.StatusUnauthorized:
		key = "errors.http_401_message"
	case http.StatusForbidden, http.StatusMisdirectedRequest:
		key = "errors.http_403_message"
	case http.StatusNotFound, http.StatusGone:
		key = "errors.http_404_message"
	case http.StatusMethodNotAllowed:
		key = "errors.http_405_message"
	case http.StatusTooManyRequests:
		key = "errors.http_429_message"
	case http.StatusBadGateway:
		key = "errors.http_502_message"
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		key = "errors.http_503_message"
	}
	return serverAdminText(r, key)
}

func writeLocalizedHTTPError(w http.ResponseWriter, r *http.Request, status int) {
	http.Error(w, localizedHTTPMessage(r, status), status)
}
