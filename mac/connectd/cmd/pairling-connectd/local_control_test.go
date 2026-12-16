package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dev.pairling/connectd/internal/status"
)

func shortUnixSocketPath(t *testing.T, pattern string) string {
	t.Helper()
	base := os.TempDir()
	if runtime.GOOS == "darwin" {
		base = "/private/tmp"
	} else {
		var err error
		base, err = filepath.EvalSymlinks(base)
		if err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.MkdirTemp(base, "pairling-socket-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(root)
	})
	return filepath.Join(root, pattern+".sock")
}


func TestPeerAuthorizingUnixListenerDropsUnauthorizedConnection(t *testing.T) {
	path := shortUnixSocketPath(t, "pairling-peer")
	raw, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	var attempts atomic.Int32
	listener := &peerAuthorizingUnixListener{
		UnixListener: raw,
		authorize: func(*net.UnixConn) bool {
			return attempts.Add(1) > 1
		},
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- connection
		}
	}()

	unauthorized, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthorized.SetReadDeadline(time.Now().Add(time.Second))
	if _, writeErr := unauthorized.Write([]byte("must not dispatch")); writeErr == nil {
		buffer := make([]byte, 1)
		if count, readErr := unauthorized.Read(buffer); count != 0 || readErr == nil {
			t.Fatalf("unauthorized peer remained open: count=%d error=%v", count, readErr)
		}
	}
	_ = unauthorized.Close()
	select {
	case connection := <-accepted:
		_ = connection.Close()
		t.Fatal("unauthorized peer reached dispatch")
	default:
	}

	authorized, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer authorized.Close()
	select {
	case connection := <-accepted:
		_ = connection.Close()
	case <-time.After(time.Second):
		t.Fatal("authorized peer was not accepted")
	}
}

func TestPairlingRouteProbeUsesUnixSocketWithoutInternalToken(t *testing.T) {
	path := shortUnixSocketPath(t, "pairling-route")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	var tokenExposed atomic.Bool
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("X-Pairling-Internal-Token") != "" {
			tokenExposed.Store(true)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"schema_version":1,"contract_version":"pairling-runtime-v1","runtime":{"verified":true,"contract_version":"pairling-runtime-v1"}}`)
	})}
	go func() {
		_ = server.Serve(listener)
	}()

	store := status.NewStore("pairling-test")
	for range status.GatewayRecoveryProofs {
		if !probePairlingRoute(context.Background(), path, store) {
			t.Fatal("same-UID Unix route proof failed")
		}
	}
	if !store.Snapshot().GatewayHealthy {
		t.Fatal("verified Unix route proofs did not recover gateway health")
	}
	if tokenExposed.Load() {
		t.Fatal("route probe exposed internal token")
	}
	_ = server.Shutdown(context.Background())
	_ = listener.Close()
}


func TestConnectdControlServerIsPrivateBoundedAndCleanupSafe(t *testing.T) {
	path := shortUnixSocketPath(t, "pairling-control")
	store := status.NewStore("pairling-test")
	server, err := startUnixControlServer(path, store)
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("socket mode = %o, want 600", got)
	}
	if _, err := startUnixControlServer(path, store); err == nil {
		t.Fatal("second server replaced a live control socket")
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	response, err := client.Get("http://localhost/status")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	if response.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("status = %d body = %q", response.StatusCode, body)
	}

	request, err := http.NewRequest(http.MethodPost, "http://localhost/auth/open", io.LimitReader(zeroReader{}, controlRequestBodyLimit+1))
	if err != nil {
		t.Fatal(err)
	}
	request.ContentLength = controlRequestBodyLimit + 1
	oversized, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = oversized.Body.Close()
	if oversized.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want %d", oversized.StatusCode, http.StatusRequestEntityTooLarge)
	}

	server.Close()
	transport.CloseIdleConnections()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("control socket survived close: %v", err)
	}

	blocker := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(blocker, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := startUnixControlServer(blocker, store); err == nil {
		t.Fatal("regular file was replaced by control socket")
	}
	if body, err := os.ReadFile(blocker); err != nil || string(body) != "preserve" {
		t.Fatalf("regular file changed: body=%q error=%v", body, err)
	}
}

type zeroReader struct{}

func (zeroReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = 0
	}
	return len(buffer), nil
}

func TestMonitorUpstreamRecoversAndTracksFailuresOverUnixControlSocket(t *testing.T) {
	path := shortUnixSocketPath(t, "pairling-monitor")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	var healthy atomic.Bool
	healthy.Store(true)
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !healthy.Load() {
			http.Error(writer, `{"ok":false}`, http.StatusServiceUnavailable)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"ok":true,"schema_version":1,"contract_version":"pairling-runtime-v1","runtime":{"verified":true,"contract_version":"pairling-runtime-v1"}}`)
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Shutdown(context.Background())
		_ = listener.Close()
	})

	store := status.NewStore("pairling-test")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go monitorUpstream(ctx, nil, path, store, 30*time.Millisecond, 15*time.Millisecond)

	waitFor := func(desc string, pred func(status.Snapshot) bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if pred(store.Snapshot()) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s; snapshot=%+v", desc, store.Snapshot())
	}

	waitFor("startup upstream & gateway health", func(s status.Snapshot) bool {
		return s.UpstreamReachable && s.GatewayHealthy
	})

	healthy.Store(false)
	waitFor("degraded upstream & gateway health", func(s status.Snapshot) bool {
		return !s.UpstreamReachable && !s.GatewayHealthy
	})

	healthy.Store(true)
	waitFor("recovered upstream & gateway health", func(s status.Snapshot) bool {
		return s.UpstreamReachable && s.GatewayHealthy
	})
}

func TestRefreshUpstreamStatusFallsBackToReadyzWhenSocketAbsent(t *testing.T) {
	var validContract atomic.Bool
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/readyz" {
			http.NotFound(writer, request)
			return
		}
		writer.Header().Set("Content-Type", "application/json")
		if !validContract.Load() {
			_, _ = io.WriteString(writer, `{"ok":true}`)
			return
		}
		_, _ = io.WriteString(writer, `{"ok":true,"schema_version":1,"contract_version":"pairling-runtime-v1"}`)
	}))
	defer upstreamServer.Close()

	parsed, err := url.Parse(upstreamServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	store := status.NewStore("pairling-test")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetListenerRunning(true)
	missingSocket := filepath.Join(t.TempDir(), "missing.sock")

	// Missing contract_version must fail closed (never falsely report healthy).
	if refreshUpstreamStatus(context.Background(), parsed, missingSocket, store) {
		t.Fatal("expected /readyz without contract_version to fail closed")
	}
	failedSnap := store.Snapshot()
	if failedSnap.UpstreamReachable || failedSnap.GatewayHealthy || failedSnap.OK {
		t.Fatalf("invalid /readyz must keep gateway unhealthy: %+v", failedSnap)
	}
	if !strings.Contains(failedSnap.LastGatewayFailure, "validation_failed") {
		t.Fatalf("expected validation_failed recorded on invalid /readyz, got %q", failedSnap.LastGatewayFailure)
	}

	// Valid semantic /readyz recovers gateway after GatewayRecoveryProofs consecutive proofs.
	validContract.Store(true)
	for i := 0; i < status.GatewayRecoveryProofs; i++ {
		if !refreshUpstreamStatus(context.Background(), parsed, missingSocket, store) {
			t.Fatalf("expected valid /readyz fallback attempt %d to succeed", i+1)
		}
	}
	snap := store.Snapshot()
	if !snap.UpstreamReachable || !snap.GatewayHealthy || !snap.OK {
		t.Fatalf("expected /readyz fallback to recover UpstreamReachable & GatewayHealthy: %+v", snap)
	}
	if len(snap.AdvertisedRoutes) != 1 || snap.AdvertisedRoutes[0].Status != status.RouteStatusReady {
		t.Fatalf("expected ready route after /readyz recovery proofs, got %+v", snap.AdvertisedRoutes)
	}
}

func TestProbePairlingRouteRecordsFailureFromBootAndRecovers(t *testing.T) {
	path := shortUnixSocketPath(t, "pairling-boot-fail")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	var mode atomic.Int32 // 0=503, 1=invalid contract, 2=valid
	server := &http.Server{Handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		switch mode.Load() {
		case 0:
			writer.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(writer, `{"ok":false}`)
		case 1:
			_, _ = io.WriteString(writer, `{"ok":true,"schema_version":1,"contract_version":"wrong"}`)
		default:
			_, _ = io.WriteString(writer, `{"ok":true,"schema_version":1,"contract_version":"pairling-runtime-v1","runtime":{"verified":true,"contract_version":"pairling-runtime-v1"}}`)
		}
	})}
	go func() {
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Shutdown(context.Background())
		_ = listener.Close()
	})

	store := status.NewStore("pairling-boot-test")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.11")
	store.SetListenerRunning(true)

	// Failure from boot (upstreamEverReady == false) must still record LastGatewayFailure.
	if probePairlingRoute(context.Background(), path, store) {
		t.Fatal("expected 503 /routez to fail")
	}
	snap := store.Snapshot()
	if snap.OK || snap.GatewayHealthy || !strings.Contains(snap.LastGatewayFailure, "status=503") {
		t.Fatalf("503 from boot must record failure and keep unhealthy: %+v", snap)
	}
	if len(snap.AdvertisedRoutes) != 1 || snap.AdvertisedRoutes[0].Status != status.RouteStatusDegraded {
		t.Fatalf("route must be degraded on 503 from boot: %+v", snap.AdvertisedRoutes)
	}

	mode.Store(1)
	if probePairlingRoute(context.Background(), path, store) {
		t.Fatal("expected invalid contract /routez to fail")
	}
	snap = store.Snapshot()
	if !strings.Contains(snap.LastGatewayFailure, "validation_failed") {
		t.Fatalf("expected validation_failed on invalid contract, got %+v", snap)
	}

	// Recover via 2 consecutive valid proofs through refreshUpstreamStatus.
	mode.Store(2)
	if !refreshUpstreamStatus(context.Background(), nil, path, store) {
		t.Fatal("first valid proof failed")
	}
	if store.Snapshot().GatewayHealthy {
		t.Fatal("single valid proof must not recover gateway")
	}
	if !refreshUpstreamStatus(context.Background(), nil, path, store) {
		t.Fatal("second valid proof failed")
	}
	recovered := store.Snapshot()
	if !recovered.OK || !recovered.GatewayHealthy || !recovered.UpstreamReachable || recovered.LastGatewayFailure != "" {
		t.Fatalf("two valid proofs should recover gateway: %+v", recovered)
	}
	if len(recovered.AdvertisedRoutes) != 1 || recovered.AdvertisedRoutes[0].Status != status.RouteStatusReady {
		t.Fatalf("recovered route should be ready: %+v", recovered.AdvertisedRoutes)
	}
}
