package server

import (
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/gorilla/websocket"
)

const (
	adminNotificationWSQueueSize = 32
	adminNotificationWSPongWait  = 60 * time.Second
	adminNotificationWSPingEvery = 25 * time.Second
)

type adminNotificationWSEnvelope = notificationWSMessage

type adminNotificationWSClient struct {
	adminID int
	conn    *websocket.Conn
	out     chan adminNotificationWSEnvelope
	done    chan struct{}
	remove  sync.Once
	created time.Time
	countMu sync.Mutex
	unread  int
}

type adminNotificationWSHub struct {
	mu      sync.RWMutex
	clients map[int]map[*adminNotificationWSClient]struct{}
}

var adminNotificationWSHubs sync.Map

var adminNotificationWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     notificationWSCheckOrigin,
}

func (s *Server) adminNotificationWebSocketHub() *adminNotificationWSHub {
	hub, _ := adminNotificationWSHubs.LoadOrStore(s, &adminNotificationWSHub{
		clients: make(map[int]map[*adminNotificationWSClient]struct{}),
	})
	return hub.(*adminNotificationWSHub)
}

func (h *adminNotificationWSHub) add(client *adminNotificationWSClient) *adminNotificationWSClient {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[client.adminID] == nil {
		h.clients[client.adminID] = make(map[*adminNotificationWSClient]struct{})
	}
	h.clients[client.adminID][client] = struct{}{}
	if len(h.clients[client.adminID]) <= notificationWSMaxConnections {
		return nil
	}
	var oldest *adminNotificationWSClient
	for existing := range h.clients[client.adminID] {
		if oldest == nil || existing.created.Before(oldest.created) {
			oldest = existing
		}
	}
	return oldest
}

func (h *adminNotificationWSHub) remove(client *adminNotificationWSClient) {
	client.remove.Do(func() {
		h.mu.Lock()
		if clients := h.clients[client.adminID]; clients != nil {
			delete(clients, client)
			if len(clients) == 0 {
				delete(h.clients, client.adminID)
			}
		}
		close(client.done)
		h.mu.Unlock()
		if client.conn != nil {
			_ = client.conn.Close()
		}
	})
}

func (h *adminNotificationWSHub) publish(notification *model.AdminNotification) {
	if notification == nil || notification.AdminID <= 0 {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients[notification.AdminID] {
		event := adminNotificationWSEnvelope{Type: "notification", ID: notification.ID, Level: notification.Type, Title: notification.Title, Body: notification.Message, CreatedAt: notificationWSTime(notification.CreatedAt)}
		select {
		case client.out <- event:
		default:
			// A slow client reconnects and fetches the persisted notification list.
			go h.remove(client)
		}
		if notification.ReadAt == nil {
			client.countMu.Lock()
			client.unread++
			count := client.unread
			client.countMu.Unlock()
			select {
			case client.out <- adminNotificationWSEnvelope{Type: "unread_count", Count: notificationWSCount(count)}:
			default:
				go h.remove(client)
			}
		}
	}
}

// handleAdminNotificationWebSocket upgrades an authenticated, same-origin admin page request.
// Clients should fetch the notification API after reconnecting to recover events missed offline.
func (s *Server) handleAdminNotificationWebSocket(w http.ResponseWriter, r *http.Request) {
	apiRequest := strings.HasPrefix(r.URL.Path, "/api/")
	adminID, _, ok := s.adminNotificationOwner(w, r, apiRequest)
	if !ok {
		return
	}
	if apiRequest {
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" && !s.ownOriginAllowed(origin) {
			http.Error(w, "Cross-origin WebSocket request rejected", http.StatusForbidden)
			return
		}
	} else if !s.sameOwnOriginPageRequest(r) {
		http.Error(w, "Cross-origin WebSocket request rejected", http.StatusForbidden)
		return
	}
	notifications, ok := s.Store.(store.AdminNotificationStore)
	if !ok {
		http.Error(w, "Notification storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	count, err := notifications.CountUnreadAdminNotifications(r.Context(), adminID)
	if err != nil {
		http.Error(w, "Notification storage is unavailable", http.StatusServiceUnavailable)
		return
	}
	upgrader := adminNotificationWSUpgrader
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
	client := &adminNotificationWSClient{adminID: adminID, conn: conn, out: make(chan adminNotificationWSEnvelope, adminNotificationWSQueueSize), done: make(chan struct{}), created: time.Now(), unread: count}
	hub := s.adminNotificationWebSocketHub()
	oldest := hub.add(client)
	if oldest != nil && oldest != client {
		closeNotificationWS(oldest.conn, websocket.CloseTryAgainLater, "connection limit reached")
		hub.remove(oldest)
	}
	defer hub.remove(client)
	conn.SetReadLimit(notificationWSFrameLimit)
	_ = conn.SetReadDeadline(time.Now().Add(adminNotificationWSPongWait))
	go client.writePump()
	select {
	case client.out <- adminNotificationWSEnvelope{Type: "unread_count", Count: notificationWSCount(count)}:
	case <-client.done:
		return
	}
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
			_ = conn.SetReadDeadline(time.Now().Add(adminNotificationWSPongWait))
			continue
		}
		if message.Type == "read" {
			_, err = notifications.MarkAdminNotificationRead(r.Context(), adminID, message.ID, time.Now().UTC())
		} else {
			err = notifications.MarkAllAdminNotificationsRead(r.Context(), adminID, time.Now().UTC())
		}
		if err != nil {
			closeNotificationWS(conn, websocket.CloseInternalServerErr, "notification update failed")
			return
		}
		count, err = notifications.CountUnreadAdminNotifications(r.Context(), adminID)
		if err != nil {
			closeNotificationWS(conn, websocket.CloseInternalServerErr, "notification update failed")
			return
		}
		client.countMu.Lock()
		client.unread = count
		client.countMu.Unlock()
		select {
		case client.out <- adminNotificationWSEnvelope{Type: "unread_count", Count: notificationWSCount(count)}:
		case <-client.done:
			return
		}
	}
}

func (client *adminNotificationWSClient) writePump() {
	ticker := time.NewTicker(adminNotificationWSPingEvery)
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
			if err := client.conn.WriteJSON(adminNotificationWSEnvelope{Type: "ping"}); err != nil {
				return
			}
		case <-client.done:
			return
		}
	}
}

// publishAdminNotification sends a persisted notification to active sockets for its owner only.
func (s *Server) publishAdminNotification(notification *model.AdminNotification) {
	s.adminNotificationWebSocketHub().publish(notification)
}
