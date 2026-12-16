package ssehub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeBrokerServer struct {
	sockPath string
	token    string
	ln       *net.UnixListener

	mu           sync.Mutex
	subConns     []net.Conn
	rawTailCount atomic.Int32
	deltaCount   atomic.Int32
	dropNextRPC  atomic.Int32
	rejectSubAck atomic.Bool

	rawTailFn    func(sessionID string, since int64) (map[string]any, bool)
	deltaV2Fn    func(sessionID string, sinceGen int64, publicID string) (delta map[string]any, found bool)
	snapshotV2Fn func(sessionID string, publicID string) (surface map[string]any, found bool)
}

func startFakeBrokerServer(t *testing.T, dir, token string) *fakeBrokerServer {
	return startFakeBrokerServerInit(t, dir, token, nil)
}

func startFakeBrokerServerInit(t *testing.T, dir, token string, initFn func(*fakeBrokerServer)) *fakeBrokerServer {
	t.Helper()
	sock := filepath.Join(dir, "pty-broker.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatalf("listen fake broker: %v", err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		t.Fatalf("chmod fake broker sock: %v", err)
	}
	srv := &fakeBrokerServer{sockPath: sock, token: token, ln: ln}
	if initFn != nil {
		initFn(srv)
	}
	go srv.acceptLoop()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.mu.Lock()
		for _, c := range srv.subConns {
			_ = c.Close()
		}
		srv.subConns = nil
		srv.mu.Unlock()
	})
	return srv
}

func (s *fakeBrokerServer) acceptLoop() {
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *fakeBrokerServer) handleConn(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	for {
		raw, err := readBrokerRPCFrame(reader)
		if err != nil {
			return
		}
		var req map[string]any
		if json.Unmarshal(raw, &req) != nil {
			return
		}
		if req["token"] != s.token {
			_ = writeBrokerRPCFrame(conn, map[string]any{"ok": false, "error": map[string]any{"code": "unauthorized"}})
			return
		}
		op, _ := req["op"].(string)
		switch op {
		case "subscribe_output":
			if s.rejectSubAck.Load() {
				_ = writeBrokerRPCFrame(conn, map[string]any{"ok": false, "subscribed": false})
				return
			}
			_ = writeBrokerRPCFrame(conn, map[string]any{"ok": true, "subscribed": true})
			s.mu.Lock()
			s.subConns = append(s.subConns, conn)
			s.mu.Unlock()
			// Park until closed.
			buf := make([]byte, 1)
			_, _ = conn.Read(buf)
			return
		case "raw_tail":
			s.rawTailCount.Add(1)
			sid, _ := req["session_id"].(string)
			sinceF, _ := req["since"].(float64)
			var tail map[string]any
			var found bool
			if s.rawTailFn != nil {
				tail, found = s.rawTailFn(sid, int64(sinceF))
			}
			if !found {
				_ = writeBrokerRPCFrame(conn, map[string]any{"ok": true, "tail": nil})
			} else {
				_ = writeBrokerRPCFrame(conn, map[string]any{"ok": true, "tail": tail})
			}
		case "delta_v2":
			if s.dropNextRPC.Add(-1) >= 0 {
				return
			}
			s.deltaCount.Add(1)
			sid, _ := req["session_id"].(string)
			pub, _ := req["public_session_id"].(string)
			sinceF, _ := req["since_generation"].(float64)
			var delta map[string]any
			found := true
			if s.deltaV2Fn != nil {
				delta, found = s.deltaV2Fn(sid, int64(sinceF), pub)
			}
			_ = writeBrokerRPCFrame(conn, map[string]any{"ok": true, "delta": delta, "found": found})
		case "snapshot_v2":
			sid, _ := req["session_id"].(string)
			pub, _ := req["public_session_id"].(string)
			var surf map[string]any
			if s.snapshotV2Fn != nil {
				surf, _ = s.snapshotV2Fn(sid, pub)
			}
			_ = writeBrokerRPCFrame(conn, map[string]any{"ok": true, "surface": surf})
		default:
			_ = writeBrokerRPCFrame(conn, map[string]any{"ok": false, "error": map[string]any{"code": "unknown_op"}})
		}
	}
}

func (s *fakeBrokerServer) waitForSubscriber(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		n := len(s.subConns)
		s.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for Go brokerMux subscribe_output connection")
}

func (s *fakeBrokerServer) pushOutput(sessionID string, rawOffset int64, startOffset *int64, chunk []byte) {
	frame := map[string]any{
		"event":      "output",
		"session_id": sessionID,
		"raw_offset": rawOffset,
		"feed_at":    float64(time.Now().UnixNano()) / 1e9,
	}
	if startOffset != nil && len(chunk) > 0 {
		frame["start_offset"] = *startOffset
		frame["chunk_b64"] = base64.StdEncoding.EncodeToString(chunk)
	}
	s.mu.Lock()
	conns := append([]net.Conn(nil), s.subConns...)
	s.mu.Unlock()
	for _, c := range conns {
		_ = writeBrokerRPCFrame(c, frame)
	}
}

type syncBufferRecorder struct {
	mu      sync.Mutex
	headers http.Header
	code    int
	buf     bytes.Buffer
	ch      chan struct{}
}

func newSyncBufferRecorder() *syncBufferRecorder {
	return &syncBufferRecorder{
		headers: make(http.Header),
		ch:      make(chan struct{}, 64),
	}
}

func (r *syncBufferRecorder) Header() http.Header { return r.headers }
func (r *syncBufferRecorder) WriteHeader(code int) {
	r.mu.Lock()
	r.code = code
	r.mu.Unlock()
}
func (r *syncBufferRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	n, err := r.buf.Write(p)
	r.mu.Unlock()
	select {
	case r.ch <- struct{}{}:
	default:
	}
	return n, err
}
func (r *syncBufferRecorder) Flush() {}
func (r *syncBufferRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}
func (r *syncBufferRecorder) waitForSubstring(t *testing.T, sub string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if strings.Contains(r.String(), sub) {
			return
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("timed out waiting for %q in SSE output:\n%s", sub, r.String())
		}
		select {
		case <-r.ch:
		case <-time.After(min(rem, 20*time.Millisecond)):
		}
	}
}

func dialAndHelloBus(t *testing.T, hub *Hub, secret string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	hello, _ := json.Marshal(HelloPayload{
		Token: secret, InstanceID: "py-splice-test", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := WriteFrame(conn, &Frame{Opcode: OpHello, Payload: hello}); err != nil {
		t.Fatal(err)
	}
	ack, err := ReadFrame(bufio.NewReader(conn))
	if err != nil || ack.Opcode != OpHelloAck {
		t.Fatalf("hello ack failed: %v / %+v", err, ack)
	}
	return conn
}

func TestFormatBoundedTerminalChunkUTF8AndBounds(t *testing.T) {
	// 1. 48 KiB of 0xFF shrinks cleanly so the JSON SSE frame stays <= 64 KiB.
	bad := bytes.Repeat([]byte{0xff}, maxTerminalChunkBytes)
	consumed, frame := formatBoundedTerminalChunk(bad, 10, 10+int64(len(bad)), 0)
	if consumed <= 0 || consumed >= len(bad) {
		t.Fatalf("expected shrunk consumed in (0, %d), got %d", len(bad), consumed)
	}
	if len(frame) > maxSSEEventBytes {
		t.Fatalf("frame size %d exceeds %d", len(frame), maxSSEEventBytes)
	}

	// 2. Multi-byte UTF-8 scalars straddling 48 KiB never split or produce U+FFFD.
	for _, scalar := range []string{"¢", "€", "🚀"} {
		data := append(bytes.Repeat([]byte{'a'}, maxTerminalChunkBytes-1), []byte(scalar+"\n")...)
		c1, f1 := formatBoundedTerminalChunk(data, 0, int64(len(data)), 0)
		c2, f2 := formatBoundedTerminalChunk(data[c1:], int64(c1), int64(len(data)), 0)
		if c1+c2 != len(data) {
			t.Fatalf("scalar %q: consumed %d+%d != %d", scalar, c1, c2, len(data))
		}
		combined := string(f1) + string(f2)
		if !strings.Contains(combined, scalar) || strings.Contains(combined, "\uFFFD") {
			t.Fatalf("scalar %q corrupted across split", scalar)
		}
	}

	// 3. Leading continuation bytes surface as gap_bytes.
	c, f := formatBoundedTerminalChunk([]byte{0x9f, 0x9a, 0x80, '\n'}, 101, 105, 0)
	if c != 4 {
		t.Fatalf("expected consumed=4, got %d", c)
	}
	if !strings.Contains(string(f), `"gap_bytes":3`) || !strings.Contains(string(f), `"next_since":105`) {
		t.Fatalf("unexpected continuation gap frame: %s", string(f))
	}

	// 4. Incomplete trailing UTF-8 scalar waits without advancing.
	c, f = formatBoundedTerminalChunk([]byte{0xf0, 0x9f}, 41, 43, 0)
	if c != 0 || f != nil {
		t.Fatalf("expected wait on incomplete scalar, got consumed=%d frame=%q", c, string(f))
	}
}

func TestBrokerSpliceRawTailInlineZeroRPCFastPath(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-raw-tail"
	const brokerSecret = "broker-secret-raw-tail"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	var sessionAlive atomic.Bool
	sessionAlive.Store(true)
	broker.rawTailFn = func(_ string, since int64) (map[string]any, bool) {
		if !sessionAlive.Load() {
			return nil, false
		}
		return map[string]any{
			"b64": "", "next_offset": since, "total": since, "reset": false, "gap_bytes": 0,
		}, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/terminal-stream?session=codex:s1", nil).WithContext(ctx)
	plan := &StreamPlan{
		Mode:        "stream",
		AuthBinding: AuthBinding{DeviceID: "dev-1", RevocationEpoch: 1},
		Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		BrokerSplice: &BrokerSpliceSpec{
			Mode:            "raw_tail",
			BrokerID:        "codex:s1",
			PublicSessionID: "codex:s1",
			SinceOffset:     0,
		},
	}

	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, req, plan)
	}()

	broker.waitForSubscriber(t)
	// Wait briefly for initial empty raw_tail drain to complete.
	deadline := time.Now().Add(time.Second)
	for broker.rawTailCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	beforeInlineRPCs := broker.rawTailCount.Load()

	// Push 3 contiguous inline chunks, splitting a 4-byte emoji across chunks 2 and 3.
	s0 := int64(0)
	broker.pushOutput("codex:s1", 6, &s0, []byte("hello\r"))
	rec.waitForSubstring(t, `"text":"hello\n"`, time.Second)

	rocket := []byte("🚀")
	s1 := int64(6)
	broker.pushOutput("codex:s1", 8, &s1, rocket[:2]) // incomplete 2-byte prefix
	s2 := int64(8)
	broker.pushOutput("codex:s1", 11, &s2, append(rocket[2:], '\n'))
	rec.waitForSubstring(t, `"text":"🚀\n"`, time.Second)

	// Prove inline fast path executed ZERO extra raw_tail RPCs!
	if got := broker.rawTailCount.Load(); got != beforeInlineRPCs {
		t.Fatalf("expected 0 extra raw_tail RPCs during inline push, got %d -> %d", beforeInlineRPCs, got)
	}

	// Mark session gone and verify fallback closes cleanly with event: done.
	sessionAlive.Store(false)
	select {
	case status := <-done:
		if status != http.StatusOK {
			t.Fatalf("expected 200 on broker exit, got %d", status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not close after broker session exit")
	}
	if !strings.Contains(rec.String(), "event: done") {
		t.Fatalf("expected event: done in %s", rec.String())
	}
}

func TestBrokerSpliceSurfaceV2DeltaChunkingSingleflightAndRevoke(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "sv-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-surface"
	const brokerSecret = "broker-secret-surface"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	busConn := dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	var stateMu sync.Mutex
	curGen := int64(1)
	curPayload := map[string]any(nil)
	sessionFound := true

	broker.deltaV2Fn = func(sessionID string, sinceGen int64, publicID string) (map[string]any, bool) {
		stateMu.Lock()
		defer stateMu.Unlock()
		if !sessionFound {
			return nil, false
		}
		if curGen <= sinceGen || curPayload == nil {
			return nil, true
		}
		out := make(map[string]any, len(curPayload)+2)
		for k, v := range curPayload {
			out[k] = v
		}
		out["session_id"] = publicID
		out["base_generation"] = sinceGen
		out["generation"] = curGen
		return out, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	plan := func() *StreamPlan {
		return &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-surface", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			InitialFrames: []string{"event: snapshot\ndata: {\"generation\":1,\"screen_hash\":\"h1\"}\n\n"},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "surface_v2",
				BrokerID:        "claude:s9",
				PublicSessionID: "claude:public-s9",
				SinceGeneration: 1,
				SinceOffset:     10,
				LastScreenHash:  "h1",
				Deltas:          true,
			},
		}
	}

	rec1 := newSyncBufferRecorder()
	rec2 := newSyncBufferRecorder()
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	done1 := make(chan int, 1)
	done2 := make(chan int, 1)
	go func() {
		done1 <- hub.ServeStream(rec1, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil).WithContext(ctx1), plan())
	}()
	go func() {
		done2 <- hub.ServeStream(rec2, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil).WithContext(ctx2), plan())
	}()

	broker.waitForSubscriber(t)
	rec1.waitForSubstring(t, `"screen_hash":"h1"`, time.Second)
	rec2.waitForSubstring(t, `"screen_hash":"h1"`, time.Second)

	// 1. Burst 8 output notifications in 4ms -> coalesces into delta_v2 and delivers to BOTH viewers!
	stateMu.Lock()
	curGen = 2
	curPayload = map[string]any{
		"schema_version": 2,
		"event":          "delta",
		"raw_offset":     42,
		"screen_hash":    "h2",
		"dirty_rows":     []map[string]any{{"index": 0, "text": "burst-coalesced"}},
	}
	stateMu.Unlock()
	for i := 0; i < 8; i++ {
		broker.pushOutput("claude:s9", int64(20+i), nil, nil)
	}
	rec1.waitForSubstring(t, `"burst-coalesced"`, time.Second)
	rec2.waitForSubstring(t, `"burst-coalesced"`, time.Second)
	if !strings.Contains(rec1.String(), `"session_id":"claude:public-s9"`) {
		t.Fatalf("expected public_session_id in delta, got:\n%s", rec1.String())
	}

	// 2. Oversized delta (> 48 KiB) triggers exact surface_begin / surface_chunk / surface_end!
	bigText := strings.Repeat("Z", 55*1024)
	stateMu.Lock()
	curGen = 3
	curPayload = map[string]any{
		"schema_version": 2,
		"event":          "delta",
		"raw_offset":     60000,
		"screen_hash":    "h3",
		"dirty_rows":     []map[string]any{{"index": 0, "text": bigText}},
	}
	stateMu.Unlock()
	broker.pushOutput("claude:s9", 60000, nil, nil)
	rec1.waitForSubstring(t, "event: surface_end", 2*time.Second)

	// Verify chunked reassembly + SHA-256 matches exactly!
	reassembled := reassembleChunkedSurface(t, rec1.String())
	if !strings.Contains(string(reassembled), bigText) {
		t.Fatal("chunked surface reassembly did not preserve oversized payload")
	}

	// 3. Instant push OpRevoke closes both active broker-spliced streams cleanly!
	revBytes, _ := json.Marshal(RevokePayload{Scope: "device", DeviceID: "dev-surface", RevocationEpoch: 2})
	if err := WriteFrame(busConn, &Frame{Opcode: OpRevoke, Payload: revBytes}); err != nil {
		t.Fatal(err)
	}
	for idx, ch := range []chan int{done1, done2} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("stream %d did not close on OpRevoke", idx+1)
		}
	}
}

func reassembleChunkedSurface(t *testing.T, sse string) []byte {
	t.Helper()
	var wantSHA string
	var wantTotal int
	var chunks [][]byte
	blocks := strings.Split(sse, "\n\n")
	for _, blk := range blocks {
		var ev, data string
		for _, line := range strings.Split(blk, "\n") {
			if strings.HasPrefix(line, "event: ") {
				ev = strings.TrimPrefix(line, "event: ")
			} else if strings.HasPrefix(line, "data: ") {
				data = strings.TrimPrefix(line, "data: ")
			}
		}
		switch ev {
		case "surface_begin":
			var m struct {
				SHA256     string `json:"sha256"`
				TotalBytes int    `json:"total_bytes"`
				ChunkCount int    `json:"chunk_count"`
			}
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Fatalf("decode surface_begin: %v", err)
			}
			wantSHA = m.SHA256
			wantTotal = m.TotalBytes
			chunks = make([][]byte, m.ChunkCount)
		case "surface_chunk":
			var m struct {
				Index int    `json:"index"`
				B64   string `json:"b64"`
			}
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Fatalf("decode surface_chunk: %v", err)
			}
			dec, err := base64.StdEncoding.DecodeString(m.B64)
			if err != nil {
				t.Fatalf("decode chunk b64: %v", err)
			}
			chunks[m.Index] = dec
		}
	}
	var out bytes.Buffer
	for _, c := range chunks {
		_, _ = out.Write(c)
	}
	if out.Len() != wantTotal {
		t.Fatalf("reassembled len=%d, want %d", out.Len(), wantTotal)
	}
	sum := sha256.Sum256(out.Bytes())
	if got := hex.EncodeToString(sum[:]); got != wantSHA {
		t.Fatalf("reassembled sha256=%s, want %s", got, wantSHA)
	}
	return out.Bytes()
}

func TestBrokerSpliceSurfaceV2FoundFalseEmitsRetryableError(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-gone"
	const brokerSecret = "broker-secret-gone"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	broker.deltaV2Fn = func(string, int64, string) (map[string]any, bool) {
		return nil, false
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	rec := newSyncBufferRecorder()
	req := httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil)
	status := hub.ServeStream(rec, req, &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-1", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: snapshot\ndata: {\"generation\":5}\n\n"},
		BrokerSplice: &BrokerSpliceSpec{
			Mode:            "surface_v2",
			BrokerID:        "codex:gone",
			PublicSessionID: "codex:gone",
			SinceGeneration: 5,
			Deltas:          true,
		},
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d", status)
	}
	body := rec.String()
	if !strings.Contains(body, `"reason":"terminal_surface_unavailable"`) || !strings.Contains(body, `"retryable":true`) || !strings.Contains(body, "event: done") {
		t.Fatalf("unexpected gone body:\n%s", body)
	}
	_ = io.EOF
}

func TestBrokerDialRejectsPermissiveAndSymlinkSockets(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bssec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// 1. Permissive 0644 socket must be rejected BEFORE dialing / sending token.
	sock := filepath.Join(dir, "loose.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sock, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := dialVerifiedBrokerUnix(context.Background(), sock); err == nil {
		t.Fatal("expected 0644 socket to be rejected")
	}

	// 2. Symlink to a 0600 socket must also be rejected (Lstat check).
	if err := os.Chmod(sock, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(sock, link); err != nil {
		t.Fatal(err)
	}
	if _, err := dialVerifiedBrokerUnix(context.Background(), link); err == nil {
		t.Fatal("expected symlinked socket to be rejected")
	}
}

func TestBrokerRPCPoolRecoversAfterMultipleDeadIdleConnections(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bspool-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const tok = "pool-secret-tok"
	broker := startFakeBrokerServer(t, dir, tok)
	broker.rawTailFn = func(_ string, since int64) (map[string]any, bool) {
		return map[string]any{"b64": "", "next_offset": since, "total": since, "reset": false, "gap_bytes": 0}, true
	}

	stopCh := make(chan struct{})
	mux := newBrokerMux(broker.sockPath, func() string { return tok }, stopCh)
	defer func() {
		close(stopCh)
		mux.closeAll()
	}()

	// Seed 4 dead (already closed) sockets into idlePool with fresh timestamps.
	for i := 0; i < brokerRPCPoolMaxIdle; i++ {
		c, err := dialVerifiedBrokerUnix(context.Background(), broker.sockPath)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.Close()
		mux.releaseRPCConn(&brokerRPCConn{conn: c, reader: bufio.NewReader(c)})
	}

	// Single callRawTail must drain dead sockets and succeed via a fresh dial.
	tail, found, err := mux.callRawTail(context.Background(), "codex:pool", 0)
	if err != nil || !found || tail == nil {
		t.Fatalf("expected recovery after dead pool, got tail=%v found=%v err=%v", tail, found, err)
	}
}

func TestSingleflightCancellationDoesNotPoisonHealthySibling(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bssf-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const tok = "sf-secret-tok"
	broker := startFakeBrokerServer(t, dir, tok)
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	broker.deltaV2Fn = func(_ string, sinceGen int64, pub string) (map[string]any, bool) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return map[string]any{
			"schema_version": 2, "event": "delta", "session_id": pub,
			"generation": sinceGen + 1, "base_generation": sinceGen, "screen_hash": "h-ok",
		}, true
	}

	stopCh := make(chan struct{})
	mux := newBrokerMux(broker.sockPath, func() string { return tok }, stopCh)
	defer func() {
		close(stopCh)
		mux.closeAll()
	}()

	ctxA, cancelA := context.WithCancel(context.Background())
	resA := make(chan surfaceDeltaResult, 1)
	resB := make(chan surfaceDeltaResult, 1)
	go func() { resA <- mux.callSurfaceUpdate(ctxA, "s1", "pub1", 5, true) }()
	<-entered
	go func() { resB <- mux.callSurfaceUpdate(context.Background(), "s1", "pub1", 5, true) }()
	time.Sleep(25 * time.Millisecond)

	// Cancel leader A while broker RPC is still in flight; then release broker.
	cancelA()
	rA := <-resA
	if rA.err == nil {
		t.Fatal("expected cancelled error for viewer A")
	}
	close(release)
	rB := <-resB
	if rB.err != nil || !rB.found || rB.generation != 6 {
		t.Fatalf("healthy sibling B was poisoned by A's cancel: %+v", rB)
	}
}

func TestSurfaceV2GoDirectMultiMiBInitialSnapshotAndSingleRPCRawDrain(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsbig-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-big"
	const brokerSecret = "broker-secret-big"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	// 3.5 MiB snapshot (> old 3.0 MiB /internal/stream-open limit!).
	bigPayload := strings.Repeat("M", 3500*1024)
	broker.snapshotV2Fn = func(_ string, pub string) (map[string]any, bool) {
		return map[string]any{
			"schema_version": 2,
			"event":          "snapshot",
			"session_id":     pub,
			"generation":     10,
			"raw_offset":     999,
			"screen_hash":    "h-big",
			"rows":           []map[string]any{{"index": 0, "text": bigPayload}},
		}, true
	}
	broker.deltaV2Fn = func(_ string, _ int64, _ string) (map[string]any, bool) {
		return nil, true
	}
	// 120 KiB raw_tail catch-up must drain in ONE single raw_tail RPC!
	rawBlob := bytes.Repeat([]byte("A"), 120*1024)
	broker.rawTailFn = func(_ string, since int64) (map[string]any, bool) {
		if since >= int64(len(rawBlob)) {
			return map[string]any{"b64": "", "next_offset": since, "total": len(rawBlob), "reset": false, "gap_bytes": 0}, true
		}
		return map[string]any{
			"b64":         base64.StdEncoding.EncodeToString(rawBlob[since:]),
			"next_offset": len(rawBlob),
			"total":       len(rawBlob),
			"reset":       false,
			"gap_bytes":   0,
		}, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	// 1. Direct Go-fetched 3.5 MiB snapshot_v2 succeeds without touching /internal/stream-open size cap!
	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil).WithContext(ctx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-big", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "surface_v2",
				BrokerID:        "codex:big",
				PublicSessionID: "codex:pub-big",
				SinceGeneration: 0,
				Deltas:          true,
			},
		})
	}()
	rec.waitForSubstring(t, "event: surface_end", 3*time.Second)
	cancel()
	<-done
	reassembled := reassembleChunkedSurface(t, rec.String())
	if len(reassembled) < 3500*1024 {
		t.Fatalf("expected >= 3.5 MiB reassembled snapshot, got %d", len(reassembled))
	}

	// 2. 120 KiB raw_tail catch-up finishes in exactly 1 raw_tail RPC!
	rawRec := newSyncBufferRecorder()
	rCtx, rCancel := context.WithCancel(context.Background())
	rDone := make(chan int, 1)
	go func() {
		rDone <- hub.ServeStream(rawRec, httptest.NewRequest(http.MethodGet, "/terminal-stream", nil).WithContext(rCtx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-raw", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "raw_tail",
				BrokerID:        "codex:big",
				PublicSessionID: "codex:pub-big",
				SinceOffset:     0,
			},
		})
	}()
	rawRec.waitForSubstring(t, `"next_since":122880`, 2*time.Second)
	rCancel()
	<-rDone
	if got := broker.rawTailCount.Load(); got != 1 {
		t.Fatalf("expected 1 single raw_tail RPC for 120 KiB drain, got %d", got)
	}
}

func TestBrokerMuxConcurrentCloseAllWatchAndCallSurfaceUpdateNoRace(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsclose-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const tok = "close-race-tok"
	broker := startFakeBrokerServer(t, dir, tok)
	broker.deltaV2Fn = func(_ string, sinceGen int64, pub string) (map[string]any, bool) {
		return map[string]any{
			"schema_version": 2, "event": "delta", "session_id": pub,
			"generation": sinceGen + 1, "base_generation": sinceGen, "screen_hash": "h",
		}, true
	}

	for round := 0; round < 10; round++ {
		stopCh := make(chan struct{})
		mux := newBrokerMux(broker.sockPath, func() string { return tok }, stopCh)
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				_, unwatch := mux.watch("codex:close")
				defer unwatch()
				_ = mux.callSurfaceUpdate(context.Background(), "codex:close", "codex:close", uint64(id+1), true)
			}(i)
		}
		time.Sleep(time.Duration(round%3) * time.Millisecond)
		close(stopCh)
		mux.closeAll()
		wg.Wait()
	}
}

func (s *fakeBrokerServer) pushReexecAndCloseSubscribers() {
	s.mu.Lock()
	conns := s.subConns
	s.subConns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = writeBrokerRPCFrame(c, map[string]any{"event": "broker_reexec"})
		_ = c.Close()
	}
}

func TestBrokerSpliceSurvivesHotHandoverReexecLosslessly(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsreexec-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-reexec"
	const brokerSecret = "broker-secret-reexec"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	var tailMu sync.Mutex
	tailBuf := []byte("BEFORE_REEXEC\n")
	broker := startFakeBrokerServer(t, dir, brokerSecret)
	broker.rawTailFn = func(_ string, since int64) (map[string]any, bool) {
		tailMu.Lock()
		defer tailMu.Unlock()
		if since >= int64(len(tailBuf)) {
			return map[string]any{"b64": "", "next_offset": since, "total": len(tailBuf), "reset": false, "gap_bytes": 0}, true
		}
		return map[string]any{
			"b64":         base64.StdEncoding.EncodeToString(tailBuf[since:]),
			"next_offset": len(tailBuf),
			"total":       len(tailBuf),
			"reset":       false,
			"gap_bytes":   0,
		}, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/terminal-stream", nil).WithContext(ctx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-reexec", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "raw_tail",
				BrokerID:        "claude:reexec-1",
				PublicSessionID: "claude:reexec-1",
				SinceOffset:     0,
			},
		})
	}()

	rec.waitForSubstring(t, "BEFORE_REEXEC", 3*time.Second)
	broker.waitForSubscriber(t)

	// Append output produced right during os.execve hot-handover, then emit broker_reexec.
	tailMu.Lock()
	tailBuf = append(tailBuf, []byte("DURING_REEXEC_GAP\n")...)
	tailMu.Unlock()
	broker.pushReexecAndCloseSubscribers()

	// Stream MUST NOT exit or emit an error frame; it must quietly reconnect and
	// catch up DURING_REEXEC_GAP losslessly!
	rec.waitForSubstring(t, "DURING_REEXEC_GAP", 4*time.Second)
	select {
	case status := <-done:
		t.Fatalf("terminal stream closed prematurely during broker_reexec (status=%d body=%s)", status, rec.String())
	default:
	}
	if strings.Contains(rec.String(), "event: error") {
		t.Fatalf("unexpected error frame during broker_reexec: %s", rec.String())
	}

	cancel()
	<-done
}

func TestBrokerSpliceSurvivesFreshRPCEOFDuringReexec(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsreexec-eof-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-reexec-eof"
	const brokerSecret = "broker-secret-reexec-eof"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	broker.snapshotV2Fn = func(_ string, pub string) (map[string]any, bool) {
		return map[string]any{
			"schema_version": 2, "event": "snapshot", "session_id": pub,
			"generation": 1, "raw_offset": 10, "screen_hash": "h1",
			"rows": []map[string]any{{"index": 0, "text": "INIT_EOF_OK"}},
		}, true
	}
	broker.deltaV2Fn = func(_ string, sinceGen int64, pub string) (map[string]any, bool) {
		return map[string]any{
			"schema_version": 2, "event": "delta", "session_id": pub,
			"generation": sinceGen + 1, "base_generation": sinceGen, "screen_hash": "h2",
			"dirty_rows": []map[string]any{{"index": 0, "text": "SURVIVED_FRESH_EOF"}},
		}, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil).WithContext(ctx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-eof", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "surface_v2",
				BrokerID:        "codex:eof-1",
				PublicSessionID: "codex:eof-1",
				SinceGeneration: 0,
				Deltas:          true,
			},
		})
	}()

	rec.waitForSubstring(t, "INIT_EOF_OK", 3*time.Second)
	broker.waitForSubscriber(t)

	// Drain idle RPC pool so the next delta_v2 uses a FRESH (!reused) socket,
	// and make the broker drop that fresh connection with io.EOF (simulating os.execve cloexec).
	hub.broker.drainIdlePool()
	broker.dropNextRPC.Store(1)
	broker.pushOutput("codex:eof-1", 20, nil, nil)

	rec.waitForSubstring(t, "SURVIVED_FRESH_EOF", 3*time.Second)
	select {
	case status := <-done:
		t.Fatalf("surface_v2 died on fresh-RPC EOF during reexec (status=%d body=%s)", status, rec.String())
	default:
	}
	if strings.Contains(rec.String(), "terminal_surface_unavailable") {
		t.Fatalf("unexpected terminal_surface_unavailable on fresh-RPC EOF: %s", rec.String())
	}

	cancel()
	<-done
}

func TestBrokerSpliceSurvives800msReexecDowntimePastFallbackTicker(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsreexec-800-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-800"
	const brokerSecret = "broker-secret-800"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	var tailMu sync.Mutex
	tailBuf := []byte("BEFORE_800MS\n")
	broker := startFakeBrokerServer(t, dir, brokerSecret)
	rawTailHandler := func(_ string, since int64) (map[string]any, bool) {
		tailMu.Lock()
		defer tailMu.Unlock()
		if since >= int64(len(tailBuf)) {
			return map[string]any{"b64": "", "next_offset": since, "total": len(tailBuf), "reset": false, "gap_bytes": 0}, true
		}
		return map[string]any{
			"b64":         base64.StdEncoding.EncodeToString(tailBuf[since:]),
			"next_offset": len(tailBuf),
			"total":       len(tailBuf),
			"reset":       false,
			"gap_bytes":   0,
		}, true
	}
	broker.rawTailFn = rawTailHandler
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })

	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/terminal-stream", nil).WithContext(ctx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-800", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "raw_tail",
				BrokerID:        "claude:800ms",
				PublicSessionID: "claude:800ms",
				SinceOffset:     0,
			},
		})
	}()

	rec.waitForSubstring(t, "BEFORE_800MS", 3*time.Second)
	broker.waitForSubscriber(t)

	// Emit broker_reexec and completely tear down the broker socket for 800ms
	// (longer than the 500ms fallbackTicker, inside the 5s reexec grace window).
	broker.pushReexecAndCloseSubscribers()
	_ = broker.ln.Close()
	_ = os.Remove(broker.sockPath)
	time.Sleep(800 * time.Millisecond)

	// Bring the new re-execed broker back on the same socket path with new output.
	tailMu.Lock()
	tailBuf = append(tailBuf, []byte("AFTER_800MS_DOWNTIME\n")...)
	tailMu.Unlock()
	broker2 := startFakeBrokerServerInit(t, dir, brokerSecret, func(s *fakeBrokerServer) {
		s.rawTailFn = rawTailHandler
	})
	_ = broker2

	rec.waitForSubstring(t, "AFTER_800MS_DOWNTIME", 4*time.Second)
	select {
	case status := <-done:
		t.Fatalf("terminal stream closed prematurely during 800ms reexec downtime (status=%d body=%s)", status, rec.String())
	default:
	}

	cancel()
	<-done
}

func TestBrokerSpliceReexecHandshakeFailEnforcesGraceExpiry(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "bsreexec-fail-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const busSecret = "bus-secret-hfail"
	const brokerSecret = "broker-secret-hfail"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)

	broker := startFakeBrokerServer(t, dir, brokerSecret)
	broker.snapshotV2Fn = func(_ string, pub string) (map[string]any, bool) {
		return map[string]any{
			"schema_version": 2, "event": "snapshot", "session_id": pub,
			"generation": 1, "raw_offset": 10, "screen_hash": "h1",
			"rows": []map[string]any{{"index": 0, "text": "BEFORE_HANDSHAKE_FAIL"}},
		}, true
	}
	broker.deltaV2Fn = func(_ string, _ int64, _ string) (map[string]any, bool) {
		return nil, true
	}
	hub.AttachBroker(broker.sockPath, func() string { return brokerSecret })
	hub.broker.reexecGraceOverride.Store(int64(250 * time.Millisecond))

	rec := newSyncBufferRecorder()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2", nil).WithContext(ctx), &StreamPlan{
			Mode:        "stream",
			AuthBinding: AuthBinding{DeviceID: "dev-hfail", RevocationEpoch: 1},
			Lifecycle:   LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			BrokerSplice: &BrokerSpliceSpec{
				Mode:            "surface_v2",
				BrokerID:        "codex:hfail",
				PublicSessionID: "codex:hfail",
				SinceGeneration: 0,
				Deltas:          true,
			},
		})
	}()

	rec.waitForSubstring(t, "BEFORE_HANDSHAKE_FAIL", 3*time.Second)
	broker.waitForSubscriber(t)

	// Broker accepts dial after reexec, but permanently rejects subscribe_output ack.
	broker.rejectSubAck.Store(true)
	broker.pushReexecAndCloseSubscribers()

	// Must broadcast disconnected after the 250ms grace window expires instead of hanging forever.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("surface_v2 hung past reexec grace when subscribe_output ack failed; body=%s", rec.String())
	}
	if !strings.Contains(rec.String(), "pty broker disconnected") {
		t.Fatalf("expected pty broker disconnected after grace expiry, got: %s", rec.String())
	}
}
