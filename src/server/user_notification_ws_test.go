package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/gorilla/websocket"
)

func TestUserNotificationWebSocketHubScopesEventsToOwner(t *testing.T) {
	hub := &userNotificationWSHub{clients: make(map[string]map[*userNotificationWSClient]struct{})}
	english, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	owner := &userNotificationWSClient{userID: "user-1", catalog: english, out: make(chan userNotificationWSEvent, 1), done: make(chan struct{})}
	other := &userNotificationWSClient{userID: "user-2", out: make(chan userNotificationWSEvent, 1), done: make(chan struct{})}
	hub.add(owner)
	hub.add(other)
	hub.publish(&model.Notification{ID: "owned", UserID: "user-1", Type: "info", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message"})
	select {
	case event := <-owner.out:
		if event.Type != "notification" || event.ID != "owned" || event.Title != "API token created" {
			t.Fatalf("owner received event %#v", event)
		}
	default:
		t.Fatal("notification was not delivered to its owner")
	}
	select {
	case event := <-other.out:
		t.Fatalf("notification leaked to another user: %#v", event)
	default:
	}
}

func TestUserNotificationWebSocketHubEvictsOldestAtConnectionLimit(t *testing.T) {
	hub := &userNotificationWSHub{clients: make(map[string]map[*userNotificationWSClient]struct{})}
	base := time.Now()
	clients := make([]*userNotificationWSClient, notificationWSMaxConnections+1)
	for index := range clients {
		clients[index] = &userNotificationWSClient{userID: "limited-user", out: make(chan userNotificationWSEvent, 1), done: make(chan struct{}), created: base.Add(time.Duration(index) * time.Second)}
		oldest := hub.add(clients[index])
		if index < notificationWSMaxConnections && oldest != nil {
			t.Fatalf("connection %d unexpectedly evicted %#v", index, oldest)
		}
		if index == notificationWSMaxConnections && oldest != clients[0] {
			t.Fatalf("evicted client = %#v, want oldest %#v", oldest, clients[0])
		}
	}
	hub.remove(clients[0])
	if got := len(hub.clients["limited-user"]); got != notificationWSMaxConnections {
		t.Fatalf("remaining connections = %d, want %d", got, notificationWSMaxConnections)
	}
}

func TestUserNotificationWebSocketLocalizesPerConnectedUser(t *testing.T) {
	hub := &userNotificationWSHub{clients: make(map[string]map[*userNotificationWSClient]struct{})}
	englishCatalog, err := i18n.Resolve("en")
	if err != nil {
		t.Fatal(err)
	}
	spanishCatalog, err := i18n.Resolve("es")
	if err != nil {
		t.Fatal(err)
	}
	english := &userNotificationWSClient{userID: "user-1", catalog: englishCatalog, out: make(chan userNotificationWSEvent, 1), done: make(chan struct{})}
	spanish := &userNotificationWSClient{userID: "user-1", catalog: spanishCatalog, out: make(chan userNotificationWSEvent, 1), done: make(chan struct{})}
	hub.add(english)
	hub.add(spanish)
	hub.publish(&model.Notification{ID: "owned", UserID: "user-1", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message"})
	if event := <-english.out; event.Title != "API token created" {
		t.Fatalf("English notification title = %v", event.Title)
	}
	if event := <-spanish.out; event.Title != "Token API creado" {
		t.Fatalf("Spanish notification title = %v", event.Title)
	}
}

func TestUserNotificationWebSocketAuthenticatesAndStreamsOwnerEvents(t *testing.T) {
	t.Setenv("DOMAIN", "")
	server := newRouteDriftServer(t)
	account := &model.User{Username: "notification-socket", Email: "notification-socket@example.test", Approved: true, EmailVerified: true}
	if err := server.Store.CreateUser(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	account, err := server.Store.GetUserByUsername(context.Background(), account.Username)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Store.CreateSession(context.Background(), &model.Session{ID: "notification-socket-session", UserID: model.UserIDString(account.ID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(server.Router)
	defer httpServer.Close()
	server.Config.Server.PublicOrigin = httpServer.URL
	path := "/users/notifications/ws"
	headers := http.Header{"Cookie": []string{"user_session=notification-socket-session"}, "Origin": []string{httpServer.URL}}
	connection, response, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+path, headers)
	if err != nil {
		if response != nil {
			body, _ := io.ReadAll(response.Body)
			t.Fatalf("dial user notification socket: %v (HTTP %d: %s)", err, response.StatusCode, body)
		}
		t.Fatalf("dial user notification socket: %v", err)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	var connected userNotificationWSEvent
	if err := connection.ReadJSON(&connected); err != nil {
		t.Fatalf("read connected event: %v", err)
	}
	if connected.Type != "unread_count" || connected.Count == nil || *connected.Count != 0 {
		t.Fatalf("connected event = %#v", connected)
	}
	server.publishUserNotification(&model.Notification{
		ID: "live-notification", UserID: model.UserIDString(account.ID), Type: "info",
		Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", CreatedAt: time.Now().UTC(),
	})
	var notification userNotificationWSEvent
	if err := connection.ReadJSON(&notification); err != nil {
		t.Fatalf("read owner notification: %v", err)
	}
	if notification.Type != "notification" || notification.ID != "live-notification" || notification.Title != "API token created" {
		t.Fatalf("notification event = %#v", notification)
	}
	if err := connection.ReadJSON(&notification); err != nil {
		t.Fatalf("read unread-count event: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 1 {
		t.Fatalf("unread-count event = %#v", notification)
	}
	userID := model.UserIDString(account.ID)
	notificationStore := server.Store.(store.UserNotificationStore)
	if err := notificationStore.CreateUserNotification(context.Background(), &model.Notification{ID: "api-unread", UserID: userID, Type: "info", Title: "notifications.api_token_created", Message: "notifications.api_token_created_message", CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	token := addTestUserBearer(t, server.Store, userID)
	apiPath := "/api/v1/users/notifications/ws"
	apiHeaders := http.Header{"Authorization": []string{"Bearer " + token}}
	apiConnection, apiResponse, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(httpServer.URL, "http")+apiPath, apiHeaders)
	if err != nil {
		if apiResponse != nil {
			t.Fatalf("dial bearer notification socket: %v (HTTP %d)", err, apiResponse.StatusCode)
		}
		t.Fatalf("dial bearer notification socket: %v", err)
	}
	defer func() { _ = apiConnection.Close() }()
	_ = apiConnection.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := apiConnection.ReadJSON(&notification); err != nil {
		t.Fatalf("read bearer unread count: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 1 {
		t.Fatalf("bearer unread count = %#v", notification)
	}
	if err := apiConnection.WriteJSON(map[string]string{"type": "read", "id": "api-unread"}); err != nil {
		t.Fatalf("send read action: %v", err)
	}
	if err := apiConnection.ReadJSON(&notification); err != nil {
		t.Fatalf("read updated unread count: %v", err)
	}
	if notification.Type != "unread_count" || notification.Count == nil || *notification.Count != 0 {
		t.Fatalf("updated unread count = %#v", notification)
	}
	if err := apiConnection.WriteJSON(map[string]string{"type": "subscribe", "user_id": account.Username}); err != nil {
		t.Fatalf("send invalid action: %v", err)
	}
	if _, _, err := apiConnection.ReadMessage(); err == nil {
		t.Fatal("unknown WebSocket action did not close the connection")
	} else if closeError, ok := err.(*websocket.CloseError); !ok || closeError.Code != websocket.ClosePolicyViolation {
		t.Fatalf("unknown action close error = %v", err)
	}
}
