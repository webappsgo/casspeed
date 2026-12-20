package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/admin"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/gorilla/websocket"
)

func TestAdminNotificationWebSocketHubScopesEventsToOwner(t *testing.T) {
	hub := &adminNotificationWSHub{clients: make(map[int]map[*adminNotificationWSClient]struct{})}
	owner := &adminNotificationWSClient{adminID: 11, out: make(chan adminNotificationWSEnvelope, 2), done: make(chan struct{})}
	other := &adminNotificationWSClient{adminID: 12, out: make(chan adminNotificationWSEnvelope, 1), done: make(chan struct{})}
	hub.add(owner)
	hub.add(other)
	hub.publish(&model.AdminNotification{ID: "owner-only", AdminID: 11, Type: "info", Title: "title", Message: "message"})
	select {
	case event := <-owner.out:
		if event.Type != "notification" || event.ID != "owner-only" {
			t.Fatalf("owner received event %#v", event)
		}
	default:
		t.Fatal("notification was not delivered to its owner")
	}
	if event := <-owner.out; event.Type != "unread_count" || event.Count == nil || *event.Count != 1 {
		t.Fatalf("owner unread count = %#v", event)
	}
	select {
	case event := <-other.out:
		t.Fatalf("notification leaked to another admin: %#v", event)
	default:
	}
}

func TestAdminNotificationWebSocketHubEvictsOldestAtConnectionLimit(t *testing.T) {
	hub := &adminNotificationWSHub{clients: make(map[int]map[*adminNotificationWSClient]struct{})}
	base := time.Now()
	clients := make([]*adminNotificationWSClient, notificationWSMaxConnections+1)
	for index := range clients {
		clients[index] = &adminNotificationWSClient{adminID: 17, out: make(chan adminNotificationWSEnvelope, 1), done: make(chan struct{}), created: base.Add(time.Duration(index) * time.Second)}
		oldest := hub.add(clients[index])
		if index < notificationWSMaxConnections && oldest != nil {
			t.Fatalf("connection %d unexpectedly evicted %#v", index, oldest)
		}
		if index == notificationWSMaxConnections && oldest != clients[0] {
			t.Fatalf("evicted client = %#v, want oldest %#v", oldest, clients[0])
		}
	}
	hub.remove(clients[0])
	if got := len(hub.clients[17]); got != notificationWSMaxConnections {
		t.Fatalf("remaining connections = %d, want %d", got, notificationWSMaxConnections)
	}
}

func TestAdminNotificationWebSocketAuthenticatesAndStreamsOwnerEvents(t *testing.T) {
	t.Setenv("DOMAIN", "")
	server := newRouteDriftServer(t)
	account := &model.Admin{Username: "websocket-admin", Password: admin.HashPassword("correct-horse-battery"), Role: "admin", Enabled: true}
	if err := server.Store.CreateAdmin(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	if err := server.Store.CreateAdminSession(context.Background(), &model.AdminSession{
		ID: "websocket-session", AdminID: account.ID, ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(server.Router)
	defer httpServer.Close()
	server.Config.Server.PublicOrigin = httpServer.URL
	path := "/server/administration/websocket-admin/notifications/ws"
	requestHeaders := http.Header{"Cookie": []string{"admin_session=websocket-session"}, "Origin": []string{httpServer.URL}}
	connection, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+path, requestHeaders)
	if err != nil {
		if response != nil {
			t.Fatalf("dial administrator notification socket: %v (HTTP %d)", err, response.StatusCode)
		}
		t.Fatalf("dial administrator notification socket: %v", err)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	var connected adminNotificationWSEnvelope
	if err := connection.ReadJSON(&connected); err != nil {
		t.Fatalf("read connected event: %v", err)
	}
	if connected.Type != "unread_count" || connected.Count == nil || *connected.Count != 0 {
		t.Fatalf("connected event = %#v", connected)
	}
	server.publishAdminNotification(&model.AdminNotification{
		ID: "live-notification", AdminID: account.ID, Type: "info", Title: "title", Message: "message", CreatedAt: time.Now().UTC(),
	})
	var notification adminNotificationWSEnvelope
	if err := connection.ReadJSON(&notification); err != nil {
		t.Fatalf("read owner notification: %v", err)
	}
	if notification.Type != "notification" || notification.ID != "live-notification" {
		t.Fatalf("notification event = %#v", notification)
	}
	if err := connection.ReadJSON(&notification); err != nil {
		t.Fatalf("read unread-count event: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 1 {
		t.Fatalf("unread-count event = %#v", notification)
	}
	apiNotificationStore := server.Store.(store.AdminNotificationStore)
	if err := apiNotificationStore.CreateAdminNotification(context.Background(), &model.AdminNotification{ID: "api-unread", AdminID: account.ID, Type: "info", Title: "API notification", Message: "Read through WebSocket", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	token := "adm_" + strings.Repeat("o", 32)
	digest := sha256.Sum256([]byte(token))
	tokenStore := server.Store.(store.UnifiedAPITokenStore)
	if err := tokenStore.CreateOwnedAPIToken(context.Background(), &model.APIToken{ID: "websocket-admin-api-token", OwnerType: "admin", OwnerID: strconv.Itoa(account.ID), Name: "websocket", Token: hex.EncodeToString(digest[:]), TokenPrefix: token[:8], TokenLast4: token[len(token)-4:], Scope: "global", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	apiPath := "/api/v1/server/administration/websocket-admin/notifications/ws"
	apiHeaders := http.Header{"Authorization": []string{"Bearer " + token}}
	apiConnection, apiResponse, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+apiPath, apiHeaders)
	if err != nil {
		if apiResponse != nil {
			body, _ := io.ReadAll(apiResponse.Body)
			t.Fatalf("dial administrator bearer socket: %v (HTTP %d: %s)", err, apiResponse.StatusCode, body)
		}
		t.Fatalf("dial administrator bearer socket: %v", err)
	}
	defer func() { _ = apiConnection.Close() }()
	_ = apiConnection.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := apiConnection.ReadJSON(&notification); err != nil {
		t.Fatalf("read administrator bearer unread count: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 1 {
		t.Fatalf("administrator bearer unread count = %#v", notification)
	}
	if err := apiConnection.WriteJSON(map[string]string{"type": "read_all"}); err != nil {
		t.Fatalf("send administrator read-all action: %v", err)
	}
	if err := apiConnection.ReadJSON(&notification); err != nil {
		t.Fatalf("read administrator updated unread count: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 0 {
		t.Fatalf("administrator updated unread count = %#v", notification)
	}
}
