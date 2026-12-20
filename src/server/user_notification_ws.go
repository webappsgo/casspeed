package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/gorilla/websocket"
)

const userNotificationWSQueueSize = 32

type userNotificationWSEvent = notificationWSMessage

type userNotificationWSClient struct {
	userID  string
	catalog *i18n.Catalog
	conn    *websocket.Conn
	out     chan userNotificationWSEvent
	done    chan struct{}
	remove  sync.Once
	created time.Time
	countMu sync.Mutex
	unread  int
}

type userNotificationWSHub struct {
	mu      sync.RWMutex
	clients map[string]map[*userNotificationWSClient]struct{}
}

var userNotificationWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     notificationWSCheckOrigin,
}

func notificationWSCheckOrigin(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/api/") || sameOriginPageRequest(r)
}

func (s *Server) userNotificationWebSocketHub() *userNotificationWSHub {
	s.userNotificationMu.Lock()
	defer s.userNotificationMu.Unlock()
	if s.userNotificationHub == nil {
		s.userNotificationHub = &userNotificationWSHub{clients: make(map[string]map[*userNotificationWSClient]struct{})}
	}
	return s.userNotificationHub
}

func (h *userNotificationWSHub) add(client *userNotificationWSClient) *userNotificationWSClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[client.userID] == nil {
		h.clients[client.userID] = make(map[*userNotificationWSClient]struct{})
	}
	h.clients[client.userID][client] = struct{}{}
	if len(h.clients[client.userID]) <= notificationWSMaxConnections {
		return nil
	}
	var oldest *userNotificationWSClient
	for existing := range h.clients[client.userID] {
		if oldest == nil || existing.created.Before(oldest.created) {
			oldest = existing
		}
	}
	return oldest
}

func (h *userNotificationWSHub) remove(client *userNotificationWSClient) {
	client.remove.Do(func() {
		h.mu.Lock()
		if clients := h.clients[client.userID]; clients != nil {
			delete(clients, client)
			if len(clients) == 0 {
				delete(h.clients, client.userID)
			}
		}
		close(client.done)
		h.mu.Unlock()
		if client.conn != nil {
			_ = client.conn.Close()
		}
	})
}

func (h *userNotificationWSHub) publish(notification *model.Notification) {
	if notification == nil || strings.TrimSpace(notification.UserID) == "" {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients[notification.UserID] {
		localized := userNotificationResponseWithCatalog(notification, client.catalog)
		event := userNotificationWSEvent{Type: "notification", ID: notification.ID, Level: notification.Type, Title: localized["title"].(string), Body: localized["message"].(string), CreatedAt: notificationWSTime(notification.CreatedAt)}
		select {
		case client.out <- event:
		default:
			go h.remove(client)
			continue
		}
		if notification.ReadAt == nil {
			client.countMu.Lock()
			client.unread++
			count := client.unread
			client.countMu.Unlock()
			select {
			case client.out <- userNotificationWSEvent{Type: "unread_count", Count: notificationWSCount(count)}:
			default:
				go h.remove(client)
			}
		}
	}
}

func (s *Server) handleUserNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	userID := s.UserHandler.CurrentUserID(r)
	if userID == "" {
		http.Error(w, "User session required", http.StatusUnauthorized)
		return
	}
	queryCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	user, err := s.Store.GetUser(queryCtx, userID)
	cancel()
	if err != nil || user == nil || user.Disabled || !user.Approved || !user.EmailVerified {
		http.Error(w, "User session required", http.StatusUnauthorized)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !s.ownOriginAllowed(origin) {
			http.Error(w, "Cross-origin WebSocket request rejected", http.StatusForbidden)
			return
		}
	} else if !s.sameOwnOriginPageRequest(r) {
		http.Error(w, "Cross-origin WebSocket request rejected", http.StatusForbidden)
		return
	}
	notifications, ok := s.Store.(store.UserNotificationStore)
	if !ok {
		http.Error(w, "Notification storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	upgrader := userNotificationWSUpgrader
	upgrader.CheckOrigin = func(request *http.Request) bool {
		origin := strings.TrimSpace(request.Header.Get("Origin"))
		if origin == "" {
			return strings.HasPrefix(request.URL.Path, "/api/") || s.sameOwnOriginPageRequest(request)
		}
		return s.ownOriginAllowed(origin)
	}
	conn, err := upgrader.Upgrade(w, r, http.Header{"Cache-Control": []string{"no-store"}})
	if err != nil {
		return
	}
	queryCtx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
	count, err := notifications.CountUnreadUserNotifications(queryCtx, userID)
	cancel()
	if err != nil {
		_ = conn.Close()
		return
	}
	language, _ := requestLanguage(r)
	catalog, _ := i18n.Resolve(language)
	client := &userNotificationWSClient{userID: userID, catalog: catalog, conn: conn, out: make(chan userNotificationWSEvent, userNotificationWSQueueSize), done: make(chan struct{}), created: time.Now(), unread: count}
	client.out <- userNotificationWSEvent{Type: "unread_count", Count: notificationWSCount(count)}
	hub := s.userNotificationWebSocketHub()
	oldest := hub.add(client)
	if oldest != nil && oldest != client {
		closeNotificationWS(oldest.conn, websocket.CloseTryAgainLater, "connection limit reached")
		hub.remove(oldest)
	}
	defer hub.remove(client)
	conn.SetReadLimit(notificationWSFrameLimit)
	_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	go client.writePump()
	for {
		message, err := readNotificationWSAction(conn)
		if err != nil {
			var networkErr net.Error
			if !errors.Is(err, errNotificationWSProtocol) && errors.As(err, &networkErr) && networkErr.Timeout() {
				closeNotificationWS(conn, websocket.CloseGoingAway, "pong timeout")
			}
			return
		}
		if message.Type == "pong" {
			_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
			continue
		}
		if message.Type == "read" {
			queryCtx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
			err = notifications.MarkUserNotificationRead(queryCtx, userID, message.ID, time.Now().UTC())
			cancel()
		} else {
			queryCtx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
			err = notifications.MarkAllUserNotificationsRead(queryCtx, userID, time.Now().UTC())
			cancel()
		}
		if err != nil {
			closeNotificationWS(conn, websocket.CloseInternalServerErr, "notification update failed")
			return
		}
		queryCtx, cancel = context.WithTimeout(r.Context(), 5*time.Second)
		count, err = notifications.CountUnreadUserNotifications(queryCtx, userID)
		cancel()
		if err != nil {
			closeNotificationWS(conn, websocket.CloseInternalServerErr, "notification update failed")
			return
		}
		client.countMu.Lock()
		client.unread = count
		client.countMu.Unlock()
		select {
		case client.out <- userNotificationWSEvent{Type: "unread_count", Count: notificationWSCount(count)}:
		case <-client.done:
			return
		}
	}
}

func (client *userNotificationWSClient) writePump() {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	defer func() { _ = client.conn.Close() }()
	for {
		select {
		case message := <-client.out:
			_ = client.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := client.conn.WriteJSON(message); err != nil {
				return
			}
		case <-ticker.C:
			_ = client.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := client.conn.WriteJSON(userNotificationWSEvent{Type: "ping"}); err != nil {
				return
			}
		case <-client.done:
			return
		}
	}
}

func (s *Server) publishUserNotification(notification *model.Notification) {
	s.userNotificationWebSocketHub().publish(notification)
}
