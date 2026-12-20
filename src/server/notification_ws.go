package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

const notificationWSFrameLimit = 64 * 1024
const notificationWSMaxConnections = 5

var errNotificationWSProtocol = errors.New("invalid notification WebSocket message")

type notificationWSMessage struct {
	Type      string     `json:"type"`
	ID        string     `json:"id,omitempty"`
	Level     string     `json:"level,omitempty"`
	Title     string     `json:"title,omitempty"`
	Body      string     `json:"body,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	Count     *int       `json:"count,omitempty"`
}

func notificationWSCount(count int) *int { return &count }

func notificationWSTime(value time.Time) *time.Time { return &value }

func readNotificationWSAction(conn *websocket.Conn) (notificationWSMessage, error) {
	kind, payload, err := conn.ReadMessage()
	if err != nil {
		if errors.Is(err, websocket.ErrReadLimit) {
			closeNotificationWS(conn, websocket.ClosePolicyViolation, "frame exceeds 64 KiB")
		}
		return notificationWSMessage{}, err
	}
	if kind != websocket.TextMessage {
		closeNotificationWS(conn, websocket.ClosePolicyViolation, "text JSON messages required")
		return notificationWSMessage{}, errNotificationWSProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var message notificationWSMessage
	if err := decoder.Decode(&message); err != nil {
		closeNotificationWS(conn, websocket.ClosePolicyViolation, "invalid message")
		return notificationWSMessage{}, errNotificationWSProtocol
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		closeNotificationWS(conn, websocket.ClosePolicyViolation, "invalid message")
		return notificationWSMessage{}, errNotificationWSProtocol
	}
	message.ID = strings.TrimSpace(message.ID)
	switch message.Type {
	case "read":
		if message.ID == "" || message.Level != "" || message.Title != "" || message.Body != "" || message.CreatedAt != nil || message.Count != nil {
			closeNotificationWS(conn, websocket.ClosePolicyViolation, "invalid read message")
			return notificationWSMessage{}, errNotificationWSProtocol
		}
	case "read_all", "pong":
		if message.ID != "" || message.Level != "" || message.Title != "" || message.Body != "" || message.CreatedAt != nil || message.Count != nil {
			closeNotificationWS(conn, websocket.ClosePolicyViolation, "unexpected message fields")
			return notificationWSMessage{}, errNotificationWSProtocol
		}
	default:
		closeNotificationWS(conn, websocket.ClosePolicyViolation, "unknown message type")
		return notificationWSMessage{}, errNotificationWSProtocol
	}
	return message, nil
}

func closeNotificationWS(conn *websocket.Conn, code int, reason string) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	_ = conn.Close()
}
