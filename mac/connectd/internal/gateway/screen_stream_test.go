package gateway

import (
	"bufio"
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

	"dev.pairling/connectd/internal/ssehub"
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
		if r.URL.Path == "/internal/screen-stream-auth" {
			if r.Header.Get("Authorization") != "Bearer valid-device-token" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"unauthorized"}}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"device_id":"dev-screen-1","token_hash":"tokhash-screen-1","revocation_epoch":1}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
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

func TestLatestOnlyWSSenderCoalescesPLIOnDropBurst(t *testing.T) {
	var pliCount atomic.Int32
	s := &latestOnlyWSSender{
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		pliCooldown: 80 * time.Millisecond,
		onVideoDrop: func() {
			pliCount.Add(1)
		},
	}

	// Enqueue 50 frames back-to-back without draining: 49 drops should coalesce into 1 PLI.
	for i := 0; i < 50; i++ {
		s.EnqueueOwnedVideo([]byte{screenVideoFrameTag, byte(i)}, nil)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for pliCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := pliCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced PLI during burst, got %d", got)
	}

	// After cooldown elapses, a subsequent drop triggers one more PLI.
	time.Sleep(100 * time.Millisecond)
	s.EnqueueOwnedVideo([]byte{screenVideoFrameTag, 0xFF}, nil)
	deadline = time.Now().Add(500 * time.Millisecond)
	for pliCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := pliCount.Load(); got != 2 {
		t.Fatalf("expected 2nd PLI after cooldown, got %d", got)
	}
}

func TestScreenStreamWSRejectsPendingAndHealthOnlyAndClosesOnOpRevoke(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "pl-scr-rev-")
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

	busSecret := "screen-revoke-bus-secret"
	hub, err := ssehub.NewHub(filepath.Join(tmpDir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	defer hub.Close()

	busConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatalf("DialUnix bus: %v", err)
	}
	defer busConn.Close()
	helloBytes, _ := json.Marshal(ssehub.HelloPayload{
		Token: busSecret, InstanceID: "py-scr", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := ssehub.WriteFrame(busConn, &ssehub.Frame{Opcode: ssehub.OpHello, Payload: helloBytes}); err != nil {
		t.Fatalf("WriteFrame hello: %v", err)
	}
	if ack, err := ssehub.ReadFrame(bufio.NewReader(busConn)); err != nil || ack.Opcode != ssehub.OpHelloAck {
		t.Fatalf("bus hello failed: %v / %+v", err, ack)
	}

	var helperConnections atomic.Int32
	helperClosed := make(chan struct{}, 1)
	go func() {
		conn, acceptErr := unixLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			helperClosed <- struct{}{}
		}()
		helperConnections.Add(1)
		if _, rerr := readLengthPrefixedFrame(conn, 16*1024); rerr != nil {
			return
		}
		statusFrame := append([]byte{screenStreamStatusTag}, []byte(`{"state":"streaming"}`)...)
		_ = writeLengthPrefixedFrame(conn, statusFrame, time.Second)
		// Block reading until gateway closes helper socket on OpRevoke.
		_, _ = readLengthPrefixedFrame(conn, 64*1024)
	}()

	var sawAuthPath atomic.Bool
	var sawReqID atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/screen-stream-auth" {
			t.Errorf("unexpected auth path %q (must use /internal/screen-stream-auth, not /routez)", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sawAuthPath.Store(true)
		sawReqID.Store(r.Header.Get("X-Pairling-Request-ID"))
		w.Header().Set("Content-Type", "application/json")
		switch r.Header.Get("Authorization") {
		case "Bearer pending-token":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"device_pending"}}`))
		case "Bearer health-only-token":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"insufficient_scope"}}`))
		case "Bearer sessions-read-token":
			_, _ = w.Write([]byte(`{"ok":true,"device_id":"dev-rev-target","token_hash":"tokhash-rev-target","revocation_epoch":1}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"unauthorized"}}`))
		}
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	handler, err := NewHandler(Options{
		Upstream:               u,
		Mode:                   ExposureModePairlingConnect,
		GatewayToken:           func() string { return "gw-token-123" },
		BusToken:               func() string { return busSecret },
		SSEHub:                 hub,
		ScreenStreamSocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gwServer := httptest.NewServer(handler)
	defer gwServer.Close()

	wsURL := "ws" + gwServer.URL[len("http"):] + "/screen-stream/ws"
	validTicket := "scr_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Pending token and health:read-only token MUST be rejected with 403 before dialing screen-media.sock!
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"pending", "Bearer pending-token"},
		{"health_only", "Bearer health-only-token"},
	} {
		_, resp, dialErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Authorization":            []string{tc.token},
				"X-Pairling-Screen-Ticket": []string{validTicket},
				"X-Pairling-Request-ID":    []string{"req_scr_" + tc.name},
			},
		})
		if dialErr == nil {
			t.Fatalf("%s token must fail screen-stream WS upgrade", tc.name)
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s token status = %v, want 403", tc.name, resp)
		}
		if resp.Header.Get("X-Pairling-Request-ID") != "req_scr_"+tc.name {
			t.Fatalf("%s response missing echoed X-Pairling-Request-ID: %q", tc.name, resp.Header.Get("X-Pairling-Request-ID"))
		}
	}
	if helperConnections.Load() != 0 {
		t.Fatalf("rejected tokens must never dial screen-media.sock (got %d connections)", helperConnections.Load())
	}
	if !sawAuthPath.Load() {
		t.Fatal("expected /internal/screen-stream-auth to be called")
	}

	// 2. Active sessions:read WebSocket MUST close promptly (<< 2s) when OpRevoke fires on ssehub!
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization":            []string{"Bearer sessions-read-token"},
			"X-Pairling-Screen-Ticket": []string{validTicket},
			"X-Pairling-Request-ID":    []string{"req_scr_live"},
		},
	})
	if err != nil {
		t.Fatalf("authorized screen-stream WS dial failed: %v", err)
	}
	defer wsConn.CloseNow()
	if gotReqID, _ := sawReqID.Load().(string); gotReqID != "req_scr_live" {
		t.Fatalf("screen-stream-auth X-Pairling-Request-ID = %q, want req_scr_live", gotReqID)
	}

	// Confirm initial status frame arrives on live WS.
	_, msg, err := wsConn.Read(ctx)
	if err != nil || len(msg) == 0 || msg[0] != screenStreamStatusTag {
		t.Fatalf("initial status read failed: err=%v msg=%x", err, msg)
	}

	// Push OpRevoke for dev-rev-target and assert both client WS and helper Unix conn close within <= 2s!
	revokedAt := time.Now()
	revPayload, _ := json.Marshal(ssehub.RevokePayload{
		Scope:           "device",
		DeviceID:        "dev-rev-target",
		RevocationEpoch: 2,
	})
	if err := ssehub.WriteFrame(busConn, &ssehub.Frame{Opcode: ssehub.OpRevoke, Payload: revPayload}); err != nil {
		t.Fatalf("WriteFrame OpRevoke: %v", err)
	}

	wsClosed := make(chan error, 1)
	go func() {
		_, _, rerr := wsConn.Read(ctx)
		wsClosed <- rerr
	}()

	select {
	case rerr := <-wsClosed:
		if rerr == nil {
			t.Fatal("expected WebSocket read error after OpRevoke")
		}
		if elapsed := time.Since(revokedAt); elapsed > 2*time.Second {
			t.Fatalf("WebSocket teardown after OpRevoke took %v (> 2s)", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active screen-stream WebSocket remained open > 2s after OpRevoke")
	}

	select {
	case <-helperClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("screen-media.sock connection to helper was not closed after OpRevoke")
	}
}
