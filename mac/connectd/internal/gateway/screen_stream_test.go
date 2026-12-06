package gateway

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestScreenStreamWSRejectsUnauthorizedAndBridgesAuthenticatedFrames(t *testing.T) {
	// Unix socket paths on darwin must be <= 104 bytes; use /tmp directly.
	tmpDir, err := os.MkdirTemp("/tmp", "pl-scr-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	sockPath := filepath.Join(tmpDir, "screen-media.sock")
	unixLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("Listen unix: %v", err)
	}
	defer unixLn.Close()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatalf("Chmod sock: %v", err)
	}

	var helperConnections atomic.Int32
	handshakeCh := make(chan screenMediaHandshake, 1)
	helperInboundCh := make(chan []byte, 4)

	go func() {
		conn, acceptErr := unixLn.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		helperConnections.Add(1)

		hsFrame, rerr := readLengthPrefixedFrame(conn, 16*1024)
		if rerr != nil || len(hsFrame) < 2 || hsFrame[0] != screenHandshakeTag {
			return
		}
		var hs screenMediaHandshake
		if json.Unmarshal(hsFrame[1:], &hs) == nil {
			handshakeCh <- hs
		}

		// Emit status + video frame from helper to client.
		statusFrame := append([]byte{screenStreamStatusTag}, []byte(`{"state":"streaming","control_mode":"view_only"}`)...)
		_ = writeLengthPrefixedFrame(conn, statusFrame, time.Second)
		videoFrame := []byte{screenVideoFrameTag, 0x03, 0xAA, 0xBB, 0xCC, 0xDD}
		_ = writeLengthPrefixedFrame(conn, videoFrame, time.Second)

		inFrame, rerr := readLengthPrefixedFrame(conn, 64*1024)
		if rerr == nil {
			helperInboundCh <- inFrame
		}
	}()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/routez" {
			if r.Header.Get("Authorization") != "Bearer valid-device-token" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"schema_version":1,"contract_version":"pairling-runtime-v1","runtime":{"verified":true,"contract_version":"pairling-runtime-v1"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}

	handler, err := NewHandler(Options{
		Upstream:               upstreamURL,
		Mode:                   ExposureModePairlingConnect,
		GatewayToken:           func() string { return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
		ScreenStreamSocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	gwServer := httptest.NewServer(handler)
	defer gwServer.Close()
	wsURL := "ws" + gwServer.URL[len("http"):] + "/screen-stream/ws"
	validTicket := "scr_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"

	// 1. Bad bearer token must fail closed without touching helper unix socket.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, badResp, badErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":            []string{"Bearer wrong-token"},
			"X-Pairling-Screen-Ticket": []string{validTicket},
		},
	})
	if badErr == nil {
		t.Fatal("expected unauthorized websocket dial to fail")
	}
	if badResp != nil && badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want 401", badResp.StatusCode)
	}
	if helperConnections.Load() != 0 {
		t.Fatalf("unauthorized request touched screen-media.sock (%d connections)", helperConnections.Load())
	}

	// 2. Authorized bearer + valid ticket upgrades and bridges binary frames in both directions.
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":             []string{"Bearer valid-device-token"},
			"X-Pairling-Screen-Ticket":  []string{validTicket},
			"X-Pairling-Route-Hint":     []string{"derp"},
			"X-Pairling-Screen-Channel": []string{"control"},
		},
	})
	if err != nil {
		t.Fatalf("authorized websocket dial failed: %v", err)
	}
	defer wsConn.CloseNow()

	select {
	case hs := <-handshakeCh:
		if hs.Ticket != validTicket {
			t.Fatalf("handshake ticket = %q, want %q", hs.Ticket, validTicket)
		}
		if hs.RouteHint != "derp" {
			t.Fatalf("handshake route_hint = %q, want derp", hs.RouteHint)
		}
		if hs.Channel != "control" {
			t.Fatalf("handshake channel = %q, want control", hs.Channel)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for helper handshake")
	}

	// Read status + video frames on client WS.
	_, msg1, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read 1: %v", err)
	}
	if len(msg1) == 0 || msg1[0] != screenStreamStatusTag {
		t.Fatalf("msg1 tag = %v, want status tag 0x03", msg1)
	}

	_, msg2, err := wsConn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read 2: %v", err)
	}
	if len(msg2) != 6 || msg2[0] != screenVideoFrameTag {
		t.Fatalf("msg2 = %x, want 6-byte video frame", msg2)
	}

	// Send binary pointer frame from client WS to helper.
	pointerPayload := []byte{0x11, 0x03, 0x00, 0x00, 0x01, 0x02}
	if err := wsConn.Write(ctx, websocket.MessageBinary, pointerPayload); err != nil {
		t.Fatalf("ws write pointer: %v", err)
	}

	select {
	case got := <-helperInboundCh:
		if string(got) != string(pointerPayload) {
			t.Fatalf("helper inbound = %x, want %x", got, pointerPayload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for helper inbound frame")
	}
}
