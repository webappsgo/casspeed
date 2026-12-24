package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/go-chi/chi/v5"
)

type userNotificationPreferencesRequest struct {
	WebUI map[string]bool `json:"webui"`
	Email map[string]bool `json:"email"`
}

func (s *Server) handleUserNotificationsAPI(w http.ResponseWriter, r *http.Request) {
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	switch r.Method {
	case http.MethodGet:
		limit := 50
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 100 {
				writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
				return
			}
			limit = parsed
		}
		unreadOnly, err := optionalBoolQuery(r, "unread")
		if err != nil {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		items, err := notifications.GetUserNotifications(r.Context(), userID, 100)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		unreadCount, err := notifications.CountUnreadUserNotifications(r.Context(), userID)
		if err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		result := make([]map[string]any, 0, limit)
		language, _ := requestLanguage(r)
		catalog, _ := i18n.Resolve(language)
		for _, item := range items {
			unread := item.ReadAt == nil
			if unreadOnly && !unread {
				continue
			}
			if len(result) == limit {
				break
			}
			result = append(result, userNotificationResponseWithCatalog(item, catalog))
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"items": result, "count": len(result), "unread_count": unreadCount}})
	case http.MethodDelete:
		if !s.passkeyMutationAllowed(r, userID) {
			writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
			return
		}
		if err := notifications.ClearUserNotifications(r.Context(), userID); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "cleared"}})
	default:
		w.Header().Set("Allow", "GET, DELETE")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
	}
}

func (s *Server) handleUserNotificationReadAPI(w http.ResponseWriter, r *http.Request) {
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
		return
	}
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	if notificationID := chi.URLParam(r, "notification_id"); notificationID != "" {
		if err := notifications.MarkUserNotificationRead(r.Context(), userID, notificationID, time.Now().UTC()); err != nil {
			writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
			return
		}
	} else if err := notifications.MarkAllUserNotificationsRead(r.Context(), userID, time.Now().UTC()); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]string{"status": "read"}})
}

func (s *Server) handleUserNotificationPreferencesAPI(w http.ResponseWriter, r *http.Request) {
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		writeUserJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusUnauthorized)})
		return
	}
	settingsStore, ok := s.Store.(store.UserSettingsStore)
	if !ok {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	var settings *model.UserSettings
	var err error
	if r.Method == http.MethodPatch {
		settings, err = settingsStore.GetOrCreateUserSettings(r.Context(), userID)
	} else if reader, ok := s.Store.(store.UserSettingsReader); ok {
		settings, err = reader.GetUserSettings(r.Context(), userID)
	} else {
		err = errors.New("settings reader is unavailable")
	}
	if err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": map[string]any{"webui": settings.NotificationWebUI, "email": settings.NotificationEmail}}})
		return
	}
	if r.Method != http.MethodPatch {
		w.Header().Set("Allow", "GET, PATCH")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if !s.passkeyMutationAllowed(r, userID) {
		writeUserJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusForbidden)})
		return
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	var request userNotificationPreferencesRequest
	if err := decoder.Decode(&request); err != nil || decoder.Decode(&struct{}{}) != io.EOF || len(request.WebUI)+len(request.Email) == 0 {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	for event, enabled := range request.WebUI {
		if _, exists := settings.NotificationWebUI[event]; !exists {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if _, required := requiredUserNotificationEvents[event]; required && !enabled {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		settings.NotificationWebUI[event] = enabled
	}
	for event, enabled := range request.Email {
		if _, exists := settings.NotificationEmail[event]; !exists {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		if _, required := requiredUserNotificationEmailEvents[event]; required && !enabled {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		settings.NotificationEmail[event] = enabled
	}
	if err := settingsStore.UpdateUserSettings(r.Context(), settings); err != nil {
		writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"notifications": map[string]any{"webui": settings.NotificationWebUI, "email": settings.NotificationEmail}}})
}

func userNotificationResponse(item *model.Notification) map[string]any {
	response := map[string]any{
		"id": item.ID, "type": item.Type, "title": item.Title, "message": item.Message,
		"link": safeNotificationLink(item.Link), "read": item.ReadAt != nil, "created_at": item.CreatedAt.UTC(),
	}
	if item.ReadAt != nil {
		response["read_at"] = item.ReadAt.UTC()
	}
	return response
}

func userNotificationResponseWithCatalog(item *model.Notification, catalog *i18n.Catalog) map[string]any {
	response := userNotificationResponse(item)
	if catalog == nil {
		return response
	}
	response["title"] = catalog.T(item.Title, nil)
	response["message"] = catalog.T(item.Message, nil)
	return response
}

func optionalBoolQuery(r *http.Request, name string) (bool, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return false, nil
	}
	if !strings.EqualFold(raw, "true") && !strings.EqualFold(raw, "false") {
		return false, errors.New("boolean query must be true or false")
	}
	return config.ParseBool(raw, false)
}
