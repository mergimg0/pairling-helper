package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"dev.pairling/connectd/internal/ssehub"
)

func TestEdgeSSEStreamOpenHandsOffToGoHubAndRespectsPassthrough(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	busSecret := "edge-bus-secret"
	hub, err := ssehub.NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })

	// Connect simulated Python bus client.
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	helloBytes, _ := json.Marshal(ssehub.HelloPayload{
		Token: busSecret, InstanceID: "py-1", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := ssehub.WriteFrame(conn, &ssehub.Frame{Opcode: ssehub.OpHello, Payload: helloBytes}); err != nil {
		t.Fatal(err)
	}
	ack, err := ssehub.ReadFrame(bufio.NewReader(conn))
	if err != nil || ack.Opcode != ssehub.OpHelloAck {
		t.Fatalf("bus hello failed: %v / %+v", err, ack)
	}

	var gotBusHeader string
	var gotRingBounds map[string]ssehub.RingBound
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/stream-open" {
			gotBusHeader = r.Header.Get("X-Pairling-Bus-Token")
			var req ssehub.StreamOpenRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotRingBounds = req.RingBounds
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ssehub.StreamPlan{
				Mode:          "stream",
				AuthBinding:   ssehub.AuthBinding{DeviceID: "dev-9", RevocationEpoch: 1},
				Lifecycle:     ssehub.LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
				InitialFrames: []string{"event: hello\ndata: {\"via\":\"go_edge\"}\n\n"},
				Subscriptions: []ssehub.SubscriptionSpec{{Topic: "catalog:all", Kind: "ordered_ring"}},
			})
			return
		}
		// Passthrough for once=1
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"passthrough":true}`)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(Options{
		Upstream:     u,
		Mode:         ExposureModePostPair,
		GatewayToken: func() string { return "gw-tok" },
		BusToken:     func() string { return busSecret },
		SSEHub:       hub,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. once=1 bypasses SSE edge and proxies directly.
	onceReq := httptest.NewRequest(http.MethodGet, "/session-events-v2?session=claude:s1&once=1", nil)
	onceRec := httptest.NewRecorder()
	h.ServeHTTP(onceRec, onceReq)
	if !strings.Contains(onceRec.Body.String(), `"passthrough":true`) {
		t.Fatalf("expected once=1 passthrough, got %q", onceRec.Body.String())
	}

	// 2. Live /device-events hits /internal/stream-open and streams from Go Hub!
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sseReq := httptest.NewRequest(http.MethodGet, "/device-events", nil).WithContext(ctx)
	sseReq.Header.Set("Authorization", "Bearer dev-tok")
	sseRec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(sseRec, sseReq)
		close(done)
	}()

	time.Sleep(40 * time.Millisecond)
	_ = ssehub.WriteFrame(conn, &ssehub.Frame{
		Opcode:     ssehub.OpPublish,
		Flags:      ssehub.FlagReplayable | ssehub.FlagPreformattedSSE | ssehub.FlagTerminal,
		Generation: 1,
		Seq:        1,
		Topic:      "catalog:all",
		Payload:    []byte("event: session.updated\ndata: {\"id\":\"s1\"}\n\n"),
	})

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("edge SSE stream did not finish on terminal frame")
	}

	if gotBusHeader != busSecret {
		t.Fatalf("bus token header = %q, want %q", gotBusHeader, busSecret)
	}
	if gotRingBounds == nil {
		t.Fatal("expected non-nil ring_bounds map")
	}
	body := sseRec.Body.String()
	if !strings.Contains(body, `"via":"go_edge"`) || !strings.Contains(body, "event: session.updated") {
		t.Fatalf("unexpected SSE body: %q", body)
	}
}

func TestEdgeSSEBrokerSpliceRoutesRequireConfiguredBrokerAndBlockFunnel(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pb-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	busSecret := "edge-broker-secret"
	hub, err := ssehub.NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	helloBytes, _ := json.Marshal(ssehub.HelloPayload{
		Token: busSecret, InstanceID: "py-2", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := ssehub.WriteFrame(conn, &ssehub.Frame{Opcode: ssehub.OpHello, Payload: helloBytes}); err != nil {
		t.Fatal(err)
	}
	_, _ = ssehub.ReadFrame(bufio.NewReader(conn))

	var streamOpenHits int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/stream-open" {
			streamOpenHits++
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ssehub.StreamPlan{Mode: "passthrough"})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: done\ndata: {\"proxied\":true}\n\n")
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(Options{
		Upstream:     u,
		Mode:         ExposureModePostPair,
		GatewayToken: func() string { return "gw-tok" },
		BusToken:     func() string { return busSecret },
		SSEHub:       hub,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Without AttachBroker, /terminal-surface-stream-v2 skips stream-open and proxies directly.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2?session=codex:s1", nil))
	if streamOpenHits != 0 || !strings.Contains(rec.Body.String(), `"proxied":true`) {
		t.Fatalf("expected direct proxy when broker not configured, hits=%d body=%q", streamOpenHits, rec.Body.String())
	}

	// 2. With AttachBroker, /terminal-surface-stream-v2 calls /internal/stream-open (and honors passthrough).
	hub.AttachBroker(filepath.Join(dir, "pty-broker.sock"), func() string { return "tok" })
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2?session=codex:s1", nil))
	if streamOpenHits != 1 || !strings.Contains(rec2.Body.String(), `"proxied":true`) {
		t.Fatalf("expected stream-open hit + passthrough fallback, hits=%d body=%q", streamOpenHits, rec2.Body.String())
	}

	// 3. Funnel mode MUST NEVER route /terminal-surface-stream-v2 or /terminal-stream.
	funnel, err := NewHandler(Options{
		Upstream: u,
		Mode:     ExposureModeFunnelBootstrap,
	})
	if err != nil {
		t.Fatal(err)
	}
	funnel.AttachSSEHub(hub, func() string { return busSecret })
	rec3 := httptest.NewRecorder()
	funnel.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2?session=codex:s1", nil))
	if rec3.Code != http.StatusNotFound && rec3.Code != http.StatusForbidden {
		t.Fatalf("funnel mode must reject terminal stream, got status=%d", rec3.Code)
	}
}

func startConnectedEdgeHub(t *testing.T, secret string) (*ssehub.Hub, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pe-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	hub, err := ssehub.NewHub(filepath.Join(dir, "bus.sock"), func() string { return secret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	helloBytes, _ := json.Marshal(ssehub.HelloPayload{
		Token: secret, InstanceID: "py-edge", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := ssehub.WriteFrame(conn, &ssehub.Frame{Opcode: ssehub.OpHello, Payload: helloBytes}); err != nil {
		t.Fatal(err)
	}
	ack, err := ssehub.ReadFrame(bufio.NewReader(conn))
	if err != nil || ack.Opcode != ssehub.OpHelloAck {
		t.Fatalf("bus hello failed: %v / %+v", err, ack)
	}
	return hub, conn
}

func TestCandidateTopicsForAllSSEPaths(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		path string
		want []string
	}{
		{name: "device events default", raw: "/device-events", path: "/device-events", want: []string{"catalog:all"}},
		{name: "device events live", raw: "/device-events?scope=live", path: "/device-events", want: []string{"catalog:live"}},
		{name: "session events missing session", raw: "/session-events-v2", path: "/session-events-v2", want: nil},
		{name: "session events raw default", raw: "/session-events-v2?session=claude:s1", path: "/session-events-v2", want: []string{"log:claude:s1:raw"}},
		{name: "session events slim", raw: "/session-events-v2?session=claude:s1&raw=0", path: "/session-events-v2", want: []string{"log:claude:s1:slim"}},
		{name: "agent activity", raw: "/agent-activity-stream", path: "/agent-activity-stream", want: []string{"agent-activity"}},
		{name: "pairdrop events", raw: "/pairdrop/events-stream", path: "/pairdrop/events-stream", want: []string{"pairdrop:events"}},
		{name: "terminal splice has no hub topic", raw: "/terminal-stream?session=claude:s1", path: "/terminal-stream", want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.raw, nil)
			got := candidateTopicsForRequest(tc.path, req)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("candidateTopicsForRequest(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestEdgeSSEForwardsStreamOpenErrorsAndRetryAfter(t *testing.T) {
	hub, _ := startConnectedEdgeHub(t, "edge-err-secret")

	for _, tc := range []struct {
		name       string
		status     int
		retryAfter string
		body       string
	}{
		{name: "401 unauthorized", status: http.StatusUnauthorized, body: `{"ok":false,"error":{"code":"invalid_token","message":"bad token"}}`},
		{name: "403 forbidden", status: http.StatusForbidden, body: `{"ok":false,"error":{"code":"missing_operation_scope","message":"scope missing"}}`},
		{name: "409 conflict", status: http.StatusConflict, body: `{"ok":false,"error":{"code":"stream_conflict","message":"conflict"}}`},
		{name: "429 rate limited", status: http.StatusTooManyRequests, retryAfter: "17", body: `{"ok":false,"error":{"code":"rate_limited","message":"slow down"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/internal/stream-open" {
					t.Fatalf("unexpected direct path %s", r.URL.Path)
				}
				if tc.retryAfter != "" {
					w.Header().Set("Retry-After", tc.retryAfter)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer upstream.Close()

			var mu sync.Mutex
			var events []Event
			u, _ := url.Parse(upstream.URL)
			h, err := NewHandler(Options{
				Upstream:     u,
				Mode:         ExposureModePostPair,
				GatewayToken: func() string { return "gw-tok" },
				BusToken:     func() string { return "edge-err-secret" },
				SSEHub:       hub,
				Logger: funcLogger(func(ev Event) {
					mu.Lock()
					events = append(events, ev)
					mu.Unlock()
				}),
			})
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodGet, "/device-events", nil)
			req.Header.Set("Authorization", "Bearer dev-tok")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d (body=%q)", rec.Code, tc.status, rec.Body.String())
			}
			if rec.Body.String() != tc.body {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.body)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.retryAfter {
				t.Fatalf("Retry-After = %q, want %q", got, tc.retryAfter)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(events) != 1 || events[0].Status != tc.status || events[0].Outcome != "stream_open_rejected" {
				t.Fatalf("unexpected logged events: %+v", events)
			}
		})
	}
}

func TestEdgeSSEOversizedPlanBadJSONUnknownModeAndCancel(t *testing.T) {
	hub, _ := startConnectedEdgeHub(t, "edge-fallback-secret")

	t.Run("oversized_plan_falls_back_to_passthrough", func(t *testing.T) {
		var sawDirect bool
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/internal/stream-open" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, `{"mode":"stream","padding":"`+strings.Repeat("x", streamOpenMaxBytes+64)+`"}`)
				return
			}
			sawDirect = true
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: hello\ndata: {\"fallback\":true}\n\n")
		}))
		defer upstream.Close()

		u, _ := url.Parse(upstream.URL)
		h, err := NewHandler(Options{
			Upstream: u, Mode: ExposureModePostPair,
			BusToken: func() string { return "edge-fallback-secret" }, SSEHub: hub,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/session-events-v2?session=claude:big", nil))
		if rec.Code != http.StatusOK || !sawDirect || !strings.Contains(rec.Body.String(), `"fallback":true`) {
			t.Fatalf("expected 200 passthrough fallback on >4MiB StreamPlan, code=%d direct=%v body=%q", rec.Code, sawDirect, rec.Body.String())
		}
	})

	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "malformed_json", body: `{not valid json`},
		{name: "unknown_mode", body: `{"mode":"bogus_mode"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.body)
			}))
			defer upstream.Close()

			u, _ := url.Parse(upstream.URL)
			h, err := NewHandler(Options{
				Upstream: u, Mode: ExposureModePostPair,
				BusToken: func() string { return "edge-fallback-secret" }, SSEHub: hub,
			})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/agent-activity-stream", nil))
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("expected 502 on %s, got %d (%s)", tc.name, rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("upstream_unreachable_returns_502", func(t *testing.T) {
		closedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		closedURL := closedServer.URL
		closedServer.Close()

		u, _ := url.Parse(closedURL)
		h, err := NewHandler(Options{
			Upstream: u, Mode: ExposureModePostPair,
			BusToken: func() string { return "edge-fallback-secret" }, SSEHub: hub,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/pairdrop/events-stream", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("expected 502 when stream-open upstream is down, got %d", rec.Code)
		}
	})

	t.Run("client_cancel_returns_499", func(t *testing.T) {
		entered := make(chan struct{})
		release := make(chan struct{})
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() {
			close(release)
			upstream.Close()
		}()

		var logged []Event
		u, _ := url.Parse(upstream.URL)
		h, err := NewHandler(Options{
			Upstream: u, Mode: ExposureModePostPair,
			BusToken: func() string { return "edge-fallback-secret" }, SSEHub: hub,
			Logger: funcLogger(func(ev Event) { logged = append(logged, ev) }),
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		req := httptest.NewRequest(http.MethodGet, "/device-events", nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			h.ServeHTTP(rec, req)
			close(done)
		}()

		<-entered
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("ServeHTTP did not exit after client cancel")
		}
		if rec.Code != 499 {
			t.Fatalf("status = %d, want 499", rec.Code)
		}
		if len(logged) == 0 || logged[0].Status != 499 || logged[0].Outcome != "client_cancelled" {
			t.Fatalf("expected 499 client_cancelled log event, got %+v", logged)
		}
	})
}

func TestEdgeSSESSHProvenanceAndAllFourSSEPaths(t *testing.T) {
	hub, conn := startConnectedEdgeHub(t, "edge-ssh-secret")

	// Seed one frame per topic so RingBounds populates for all 4 SSE paths.
	for _, topic := range []string{"catalog:live", "log:claude:s9:slim", "agent-activity", "pairdrop:events"} {
		if err := ssehub.WriteFrame(conn, &ssehub.Frame{
			Opcode:     ssehub.OpPublish,
			Flags:      ssehub.FlagReplayable | ssehub.FlagPreformattedSSE,
			Generation: 1,
			Seq:        1,
			Topic:      topic,
			Payload:    []byte("event: ping\ndata: {\"topic\":\"" + topic + "\"}\n\n"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(hub.RingBounds(nil)) == 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	var mu sync.Mutex
	var gotProvenance string
	var gotLastEventID string
	var gotBounds map[string]ssehub.RingBound

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/stream-open" {
			var openReq ssehub.StreamOpenRequest
			_ = json.NewDecoder(r.Body).Decode(&openReq)
			mu.Lock()
			gotProvenance = r.Header.Get("X-Pairling-Peer-Provenance")
			gotLastEventID = r.Header.Get("Last-Event-ID")
			gotBounds = openReq.RingBounds
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ssehub.StreamPlan{
				Mode:          "stream",
				AuthBinding:   ssehub.AuthBinding{DeviceID: "dev-ssh", RevocationEpoch: 1},
				Lifecycle:     ssehub.LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
				InitialFrames: []string{"event: hello\ndata: {\"path\":\"" + openReq.Path + "\"}\n\n"},
				Subscriptions: []ssehub.SubscriptionSpec{{Topic: "agent-activity", Kind: "ordered_ring"}},
			})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"ack_only":true}`)
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(Options{
		Upstream:     u,
		Mode:         ExposureModeSSH,
		GatewayToken: func() string { return "gw-tok" },
		BusToken:     func() string { return "edge-ssh-secret" },
		SSEHub:       hub,
	})
	if err != nil {
		t.Fatal(err)
	}

	// ack_only=1 must bypass edge SSE and proxy directly.
	ackReq := httptest.NewRequest(http.MethodGet, "/device-events?ack_only=1", nil)
	ackReq.Header.Set("Authorization", "Bearer dev-tok")
	ackRec := httptest.NewRecorder()
	h.ServeHTTP(ackRec, ackReq)
	if !strings.Contains(ackRec.Body.String(), `"ack_only":true`) {
		t.Fatalf("expected ack_only=1 to bypass edge SSE, got %q", ackRec.Body.String())
	}

	paths := []struct {
		raw       string
		wantTopic string
	}{
		{raw: "/device-events?scope=live", wantTopic: "catalog:live"},
		{raw: "/session-events-v2?session=claude:s9&raw=0", wantTopic: "log:claude:s9:slim"},
		{raw: "/agent-activity-stream", wantTopic: "agent-activity"},
		{raw: "/pairdrop/events-stream", wantTopic: "pairdrop:events"},
	}

	for _, tc := range paths {
		t.Run(tc.wantTopic, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req := httptest.NewRequest(http.MethodGet, tc.raw, nil).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer dev-tok")
			req.Header.Set("Last-Event-ID", "ev-42")
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				h.ServeHTTP(rec, req)
				close(done)
			}()
			time.Sleep(25 * time.Millisecond)
			cancel()
			<-done

			mu.Lock()
			prov := gotProvenance
			lastID := gotLastEventID
			_, hasTopic := gotBounds[tc.wantTopic]
			mu.Unlock()
			if prov != "ssh_gateway" {
				t.Fatalf("SSH provenance = %q, want ssh_gateway", prov)
			}
			if lastID != "ev-42" {
				t.Fatalf("Last-Event-ID = %q, want ev-42", lastID)
			}
			if !hasTopic {
				t.Fatalf("RingBounds missing expected topic %q", tc.wantTopic)
			}
		})
	}
}

func TestEdgeSSEForwardsRequestIDAndLogsStreamIDAndRootCause(t *testing.T) {
	hub, _ := startConnectedEdgeHub(t, "edge-obs-secret")

	var gotStreamOpenReqID string
	var gotStreamOpenStreamID string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotStreamOpenReqID = r.Header.Get("X-Pairling-Request-ID")
		var openReq ssehub.StreamOpenRequest
		_ = json.NewDecoder(r.Body).Decode(&openReq)
		gotStreamOpenStreamID = openReq.StreamID
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{invalid-json`)
	}))
	defer upstream.Close()

	var mu sync.Mutex
	var events []Event
	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(Options{
		Upstream: u,
		Mode:     ExposureModePostPair,
		BusToken: func() string { return "edge-obs-secret" },
		SSEHub:   hub,
		Logger: funcLogger(func(ev Event) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/device-events", nil)
	req.Header.Set("Authorization", "Bearer dev-tok")
	req.Header.Set("X-Pairling-Request-ID", "req_edge_corr_99")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if rec.Header().Get("X-Pairling-Request-ID") != "req_edge_corr_99" {
		t.Fatalf("echoed X-Pairling-Request-ID = %q", rec.Header().Get("X-Pairling-Request-ID"))
	}
	if gotStreamOpenReqID != "req_edge_corr_99" {
		t.Fatalf("/internal/stream-open X-Pairling-Request-ID = %q, want req_edge_corr_99", gotStreamOpenReqID)
	}
	if !strings.HasPrefix(gotStreamOpenStreamID, "st_") {
		t.Fatalf("unexpected StreamID %q", gotStreamOpenStreamID)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.RequestID != "req_edge_corr_99" || ev.StreamID != gotStreamOpenStreamID || ev.Err == "" {
		t.Fatalf("expected RequestID + StreamID + non-empty Err in event, got %+v", ev)
	}
}
