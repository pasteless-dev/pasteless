package protocol_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pasteless-dev/pasteless/protocol"
	"golang.org/x/net/websocket"
)

// The WebSocket library answers a ping with a pong inside Read. The read must
// not fail when the ping comes after the write deadline of an earlier write.
func TestWriteLineDeadlineClears(t *testing.T) {
	old := protocol.WriteTimeout
	protocol.WriteTimeout = 100 * time.Millisecond
	defer func() { protocol.WriteTimeout = old }()

	srv := httptest.NewServer(websocket.Handler(func(ws *websocket.Conn) {
		time.Sleep(400 * time.Millisecond)
		ws.PayloadType = websocket.PingFrame
		ws.Write(nil)
		ws.PayloadType = websocket.TextFrame
		buf := make([]byte, 16)
		for { // a pong frame is not a message: Read skips it, and the client closes at the end
			if _, err := ws.Read(buf); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	ws, err := websocket.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), "", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err := protocol.WriteLineDeadline(ws, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	ws.SetReadDeadline(time.Now().Add(900 * time.Millisecond))
	_, err = ws.Read(make([]byte, 16))
	if err == nil || !strings.Contains(err.Error(), "read") {
		t.Fatalf("Read returned %v, want a read timeout", err)
	}
}
