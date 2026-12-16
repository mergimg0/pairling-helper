package main

// SPEC-p5 §2.1 — the SSH gateway listener: loopback 127.0.0.1:7775 running
// the same gateway Handler in ExposureModeSSH, off by default. Binding
// anywhere but loopback is refused — the tunnel's remote end is the ONLY
// intended client.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"dev.pairling/connectd/internal/gateway"
	"dev.pairling/connectd/internal/ssehub"
	"dev.pairling/connectd/internal/status"
)

func TestSSHGatewayRefusesNonLoopbackBind(t *testing.T) {
	upstream, _ := url.Parse("http://127.0.0.1:7773")
	for _, addr := range []string{"0.0.0.0:7775", ":7775", "192.168.1.10:7775", "[::]:7775"} {
		if _, err := newSSHGatewayHandler(upstream, 1024, addr, nil, nil); err == nil {
			t.Fatalf("ssh gateway must refuse non-loopback bind %q", addr)
		}
	}
}

func TestSSHGatewayBuildsHandlerInSSHMode(t *testing.T) {
	upstream, _ := url.Parse("http://127.0.0.1:7773")
	for _, addr := range []string{"127.0.0.1:7775", "localhost:7775", "[::1]:7775"} {
		handler, err := newSSHGatewayHandler(upstream, 1024, addr, nil, nil)
		if err != nil {
			t.Fatalf("loopback bind %q rejected: %v", addr, err)
		}
		if handler == nil {
			t.Fatalf("no handler for %q", addr)
		}
	}
}

func TestSSHGatewayEnabledDefaultsOff(t *testing.T) {
	if sshGatewayEnabledFromEnv("") {
		t.Fatal("ssh gateway must default off")
	}
	if sshGatewayEnabledFromEnv("0") || sshGatewayEnabledFromEnv("off") || sshGatewayEnabledFromEnv("false") {
		t.Fatal("explicit off values must stay off")
	}
	if !sshGatewayEnabledFromEnv("1") || !sshGatewayEnabledFromEnv("true") || !sshGatewayEnabledFromEnv("on") {
		t.Fatal("explicit on values must enable")
	}
}

func TestSSHGatewayAllowsInteractiveLoopbackBurstAboveOldCliff(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := newSSHGatewayHandler(upstreamURL, 1024*1024, "127.0.0.1:7775", nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Previously, 121 requests on 127.0.0.1 within 5 minutes tripped a 429 cliff.
	for i := range 250 {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7775/sessions-catalog", nil)
		req.RemoteAddr = "127.0.0.1:50123"
		req.Header.Set("Authorization", "Bearer paired-device-token")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("loopback SSH request %d failed with status %d: %s", i+1, rec.Code, rec.Body.String())
		}
	}
}

func TestSSHGatewayLogsSingleStructuredEventWithRequestIDAndRecordsFailure(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "pl-ssh-obs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	badSock := filepath.Join(tmpDir, "http.sock")
	ln, err := net.Listen("unix", badSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(badSock, 0o644); err != nil {
		t.Fatal(err)
	}

	upstreamURL, _ := url.Parse("http://127.0.0.1:7773")
	store := status.NewStore("pairling-ssh-test")
	store.RecordGatewayEvent(http.MethodGet, "/routez", http.StatusOK, "route_verified")
	store.RecordGatewayEvent(http.MethodGet, "/routez", http.StatusOK, "route_verified")

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	handler, err := newSSHGatewayHandler(
		upstreamURL,
		1024*1024,
		"127.0.0.1:7775",
		nil,
		gatewayLogger{store: store, mode: "ssh"},
		"",
		badSock,
	)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7775/sessions-catalog", nil)
	req.RemoteAddr = "127.0.0.1:50124"
	req.Header.Set("Authorization", "Bearer paired-token")
	req.Header.Set("X-Pairling-Request-ID", "req_ssh_obs_42")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if rec.Header().Get("X-Pairling-Request-ID") != "req_ssh_obs_42" {
		t.Fatalf("SSH response missing X-Pairling-Request-ID: %q", rec.Header().Get("X-Pairling-Request-ID"))
	}
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 SSH gateway log line (no double-log), got %d:\n%s", len(lines), logBuf.String())
	}
	line := lines[0]
	for _, want := range []string{"mode=ssh", "status=502", "outcome=upstream_error", "req_id=req_ssh_obs_42", "duration_ms=", "unsafe permissions"} {
		if !strings.Contains(line, want) {
			t.Fatalf("SSH log line missing %q: %s", want, line)
		}
	}
	if store.Snapshot().GatewayHealthy {
		t.Fatal("SSH gateway 502 must mark status store GatewayHealthy=false")
	}
}

func TestDrainAndShutdownFlushesDaemonRestartingAndExitsFast(t *testing.T) {
	tmpDir, err := os.MkdirTemp("/tmp", "pl-drain-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	busSecret := "drain-bus-secret"
	hub, err := ssehub.NewHub(filepath.Join(tmpDir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	busConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer busConn.Close()
	helloBytes, _ := json.Marshal(ssehub.HelloPayload{
		Token: busSecret, InstanceID: "py-drain", ProtocolVersion: 1, RevocationEpoch: 1,
	})
	if err := ssehub.WriteFrame(busConn, &ssehub.Frame{Opcode: ssehub.OpHello, Payload: helloBytes}); err != nil {
		t.Fatal(err)
	}
	if _, err := ssehub.ReadFrame(busConn); err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal/stream-open" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ssehub.StreamPlan{
				Mode:          "stream",
				AuthBinding:   ssehub.AuthBinding{DeviceID: "dev-drain", RevocationEpoch: 1},
				Lifecycle:     ssehub.LifecycleSpec{MaxDurationSeconds: 60, KeepaliveSeconds: 30},
				InitialFrames: []string{"event: hello\ndata: {\"ok\":true}\n\n"},
				Subscriptions: []ssehub.SubscriptionSpec{{Topic: "log:claude:drain:slim", Kind: "ordered_ring"}},
			})
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)

	gwHandler, err := gateway.NewHandler(gateway.Options{
		Upstream: u,
		Mode:     gateway.ExposureModePostPair,
		BusToken: func() string { return busSecret },
		SSEHub:   hub,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	baseCtxFn := func(net.Listener) context.Context { return ctx }

	// Also mount a hanging passthrough handler on a second server to verify BaseContext cancellation.
	passthroughEntered := make(chan struct{})
	passthroughExited := make(chan struct{})
	mux := http.NewServeMux()
	mux.Handle("/session-events-v2", gwHandler)
	mux.HandleFunc("/hanging-passthrough", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(passthroughEntered)
		<-r.Context().Done()
		close(passthroughExited)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, BaseContext: baseCtxFn, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()

	// Open active SSE stream AND active passthrough handler.
	sseResp, err := http.Get("http://" + ln.Addr().String() + "/session-events-v2?session=claude:drain")
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()

	ptResp, err := http.Get("http://" + ln.Addr().String() + "/hanging-passthrough")
	if err != nil {
		t.Fatal(err)
	}
	defer ptResp.Body.Close()
	<-passthroughEntered

	// Wait for SSE subscriber registration.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Execute ordered SIGTERM drain!
	started := time.Now()
	drainAndShutdown(hub, cancel, srv, newFunnelHTTPServer(mux, ctx))
	elapsed := time.Since(started)

	bodyBytes, _ := io.ReadAll(sseResp.Body)
	body := string(bodyBytes)
	if !strings.Contains(body, "daemon_restarting") {
		t.Fatalf("active SSE client missed daemon_restarting during shutdown drain: %q", body)
	}
	select {
	case <-passthroughExited:
	case <-time.After(time.Second):
		t.Fatal("passthrough handler did not receive BaseContext cancellation")
	}
	if elapsed >= 500*time.Millisecond {
		t.Fatalf("drainAndShutdown took %v (want < 500ms, old code stalled 3s+)", elapsed)
	}
}

func TestDefaultControlURLReadsEnv(t *testing.T) {
	t.Setenv("PAIRLING_CONTROL_URL", "  https://headscale.example.test  ")
	if got := defaultControlURL(); got != "https://headscale.example.test" {
		t.Fatalf("defaultControlURL() = %q, want https://headscale.example.test", got)
	}
	if mode := controlURLMode(defaultControlURL()); mode != status.CustomControlURLMode {
		t.Fatalf("controlURLMode = %q, want %q", mode, status.CustomControlURLMode)
	}
	t.Setenv("PAIRLING_CONTROL_URL", "")
	if got := defaultControlURL(); got != "" {
		t.Fatalf("defaultControlURL() with empty env = %q, want empty", got)
	}
	if mode := controlURLMode(defaultControlURL()); mode != status.DefaultControlURLMode {
		t.Fatalf("controlURLMode = %q, want %q", mode, status.DefaultControlURLMode)
	}
}
