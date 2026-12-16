package gateway

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"dev.pairling/connectd/internal/ssehub"
)

type fixedPeerResolver struct {
	nodeID     string
	provenance string
}

func (f fixedPeerResolver) PeerNodeID(_ context.Context, _ string) (string, string, bool) {
	return f.nodeID, f.provenance, true
}

func findPythonWithCryptography(t *testing.T, repoRoot string) string {
	t.Helper()
	var candidates []string
	seen := make(map[string]struct{})
	addCandidate := func(path string) {
		path = strings.TrimSpace(path)
		if path == "" {
			return
		}
		cleaned := filepath.Clean(path)
		if _, dup := seen[cleaned]; dup {
			return
		}
		seen[cleaned] = struct{}{}
		candidates = append(candidates, cleaned)
	}

	addCandidate(os.Getenv("PAIRLING_TEST_PYTHON"))
	addCandidate(filepath.Join(repoRoot, ".venv", "bin", "python3"))
	if commonOut, err := exec.Command("git", "-C", repoRoot, "rev-parse", "--git-common-dir").Output(); err == nil {
		commonDir := strings.TrimSpace(string(commonOut))
		if commonDir != "" {
			if !filepath.IsAbs(commonDir) {
				commonDir = filepath.Join(repoRoot, commonDir)
			}
			primaryRoot := filepath.Dir(filepath.Clean(commonDir))
			addCandidate(filepath.Join(primaryRoot, ".venv", "bin", "python3"))
		}
	}
	addCandidate(filepath.Join(filepath.Dir(repoRoot), "Pairling", ".venv", "bin", "python3"))
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		addCandidate(filepath.Join(home, "Library", "Application Support", "Pairling", "runtime", "current", "python", "bin", "python3"))
	}
	if p, err := exec.LookPath("python3"); err == nil {
		addCandidate(p)
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		cmd := exec.Command(cand, "-c", "import cryptography")
		if err := cmd.Run(); err == nil {
			return cand
		}
	}
	return ""
}

func reserveFreeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveFreeLoopbackPort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

type sseEvent struct {
	Event string
	Data  string
}

func readSSEEvents(r io.Reader) <-chan sseEvent {
	ch := make(chan sseEvent, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		var evName string
		var dataLines []string
		for sc.Scan() {
			line := sc.Text()
			if line == "" {
				if evName != "" || len(dataLines) > 0 {
					ch <- sseEvent{Event: evName, Data: strings.Join(dataLines, "\n")}
					evName = ""
					dataLines = nil
				}
				continue
			}
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}()
	return ch
}

// TestLiveMultiProcessGoEdgePairlingdAndPTYBroker runs real pairlingd.py, real
// pty_broker.py, and real Go gateway + ssehub processes speaking over real Unix
// domain sockets (http.sock, connectd-bus.sock, pty-broker.sock) with zero mocks.
func TestLiveMultiProcessGoEdgePairlingdAndPTYBroker(t *testing.T) {
	companionDir, err := filepath.Abs(filepath.Join("..", "..", "..", "companiond"))
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(filepath.Dir(companionDir))
	pythonBin := findPythonWithCryptography(t, repoRoot)
	if pythonBin == "" {
		if os.Getenv("PAIRLING_REQUIRE_LIVE_E2E") == "1" {
			t.Fatalf("PAIRLING_REQUIRE_LIVE_E2E=1 set but python3 with cryptography not available (repoRoot=%s)", repoRoot)
		}
		t.Skip("python3 with cryptography not available")
	}

	rawHomeDir, err := os.MkdirTemp("/tmp", "pl-")
	if err != nil {
		t.Fatal(err)
	}
	homeDir, err := filepath.EvalSymlinks(rawHomeDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(homeDir) })

	compDir := filepath.Join(homeDir, ".claude", "companion")
	appSupportDir := filepath.Join(homeDir, "app-support")
	projDir := filepath.Join(homeDir, ".claude", "projects", "-tmp-liveproj")
	for _, d := range []string{compDir, appSupportDir, projDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	busToken := strings.Repeat("a", 64)
	hookToken := strings.Repeat("b", 64)
	brokerToken := strings.Repeat("c", 64)
	for name, val := range map[string]string{
		"connectd-bus-token":  busToken,
		"internal-hook-token": hookToken,
		"pty-broker-token":    brokerToken,
	} {
		if err := os.WriteFile(filepath.Join(compDir, name), []byte(val+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const (
		deviceID     = "dev-live-e2e"
		bearerToken  = "tok-live-e2e-secret"
		nodeID       = "node-live-e2e"
		v2UUID       = "11111111-2222-3333-4444-555555555555"
		termNativeID = "live-term-1"
		termBrokerID = "claude:live-term-1"
	)
	transcriptPath := filepath.Join(projDir, v2UUID+".jsonl")
	initialJSONL := strings.Join([]string{
		`{"type":"user","uuid":"u-1","timestamp":"2026-12-12T10:00:00Z","message":{"role":"user","content":"hello from live e2e"}}`,
		`{"type":"assistant","uuid":"a-1","timestamp":"2026-12-12T10:00:01Z","message":{"role":"assistant","content":[{"type":"text","text":"initial assistant reply"}]}}`,
	}, "\n") + "\n"
	if err := os.WriteFile(transcriptPath, []byte(initialJSONL), 0o600); err != nil {
		t.Fatal(err)
	}

	httpSock := filepath.Join(compDir, "http.sock")
	controlSock := filepath.Join(compDir, "control.sock")
	busSock := filepath.Join(compDir, "connectd-bus.sock")
	brokerSock := filepath.Join(compDir, "pty-broker.sock")
	daemonPort := reserveFreeLoopbackPort(t)

	baseEnv := []string{
		"HOME=" + homeDir,
		"USER=" + os.Getenv("USER"),
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"PAIRLING_APP_SUPPORT_ROOT=" + appSupportDir,
		fmt.Sprintf("PAIRLING_RUNTIME_PORT=%d", daemonPort),
		"PAIRLING_HTTP_SOCKET=" + httpSock,
		"PAIRLING_CONTROL_SOCKET=" + controlSock,
		"PAIRLING_BUS_SOCKET=" + busSock,
		"PAIRLING_BUS_TOKEN_FILE=" + filepath.Join(compDir, "connectd-bus-token"),
		"PAIRLING_KEEP_AWAKE=0",
		"PAIRLING_SUPPRESS_IMPORT_WARNINGS=1",
		"PYTHONPATH=" + companionDir,
	}

	// 1. Seed real DeviceRegistry, PairingStore install_id, and agent_sessions row.
	seedScript := `
import json, os, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from runtime_contract import DEFAULT_DEVICE_SCOPES, PORT
from runtime_paths import app_support_root, devices_db_path
from pairling_devices import DeviceRegistry, ensure_install_identity
from pairling_pairing import PairingStore

install_id = ensure_install_identity(app_support_root(), runtime_port=PORT)
import pairlingd

reg = DeviceRegistry(devices_db_path())
store = PairingStore(app_support_root() / "pair", reg)
reg.create_device(
    device_name="Live E2E iPhone",
    token=sys.argv[2],
    proof_secret="proof-live-e2e",
    device_id=sys.argv[3],
    install_id=store.install_id,
    scopes=list(DEFAULT_DEVICE_SCOPES),
)
reg.set_tailnet_node_id_if_absent(sys.argv[3], sys.argv[4])
pairlingd._agent_registry_upsert(
    "claude",
    sys.argv[5],
    project=sys.argv[6],
    pid=os.getpid(),
    state="running",
    metadata={"broker_id": sys.argv[7]},
)
print(json.dumps({"ok": True, "install_id": install_id}))
`
	seedCmd := exec.Command(pythonBin, "-c", seedScript, companionDir, bearerToken, deviceID, nodeID, termNativeID, homeDir, termBrokerID)
	seedCmd.Env = baseEnv
	if out, err := seedCmd.CombinedOutput(); err != nil {
		t.Fatalf("seed failed: %v\n%s", err, string(out))
	}

	// 2. Start real pty_broker.py subprocess with a live /bin/sh session.
	brokerReady := filepath.Join(homeDir, "broker-ready.json")
	brokerScript := `
import json, signal, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import pty_broker

mgr = pty_broker.PTYBrokerManager(
    socket_path=Path(sys.argv[2]),
    log_dir=Path(sys.argv[3]),
    token=sys.argv[4],
)
mgr.start_attach_server()
mgr.spawn(
    session_id=sys.argv[5],
    provider="claude",
    native_id=sys.argv[6],
    project=sys.argv[7],
    command="/bin/sh",
    rows=24,
    columns=80,
)
time.sleep(0.1)
Path(sys.argv[8]).write_text(json.dumps({"ok": True}), encoding="utf-8")

stop = False
def _stop(_sig, _frm):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
while not stop:
    time.sleep(0.05)
`
	brokerCtx, brokerCancel := context.WithCancel(context.Background())
	defer brokerCancel()
	brokerCmd := exec.CommandContext(
		brokerCtx,
		pythonBin, "-c", brokerScript,
		companionDir, brokerSock, filepath.Join(homeDir, "broker-logs"), brokerToken,
		termBrokerID, termNativeID, homeDir, brokerReady,
	)
	brokerCmd.Env = baseEnv
	var brokerStderr bytes.Buffer
	brokerCmd.Stderr = &brokerStderr
	if err := brokerCmd.Start(); err != nil {
		t.Fatalf("start pty_broker: %v", err)
	}
	t.Cleanup(func() {
		if brokerCmd.Process != nil {
			_ = brokerCmd.Process.Signal(syscall.SIGTERM)
		}
		brokerCancel()
		_ = brokerCmd.Wait()
	})
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(brokerReady); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(brokerReady); err != nil {
		t.Fatalf("pty_broker did not become ready: %s", brokerStderr.String())
	}

	// 3. Start real Go ssehub.Hub + gateway.Handler over http.sock + connectd-bus.sock + pty-broker.sock.
	hub, err := ssehub.NewHub(busSock, func() string { return busToken })
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	hub.AttachBroker(brokerSock, func() string { return brokerToken })

	upstreamURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", daemonPort))
	gwHandler, err := NewHandler(Options{
		Upstream:           upstreamURL,
		UpstreamSocketPath: httpSock,
		Mode:               ExposureModePostPair,
		GatewayToken:     func() string { return hookToken },
		BusToken:         func() string { return busToken },
		SSEHub:           hub,
		PeerNodeResolver: fixedPeerResolver{nodeID: nodeID, provenance: provenanceInteractive},
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	gwServer := httptest.NewServer(gwHandler)
	t.Cleanup(gwServer.Close)

	// 4. Start real pairlingd.py subprocess!
	daemonCmd := exec.Command(pythonBin, filepath.Join(companionDir, "pairlingd.py"))
	daemonCmd.Env = baseEnv
	var daemonStderr bytes.Buffer
	daemonCmd.Stderr = &daemonStderr
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start pairlingd.py: %v", err)
	}
	var daemonWaitErr error
	daemonDone := make(chan struct{})
	go func() {
		daemonWaitErr = daemonCmd.Wait()
		close(daemonDone)
	}()
	t.Cleanup(func() {
		select {
		case <-daemonDone:
		default:
			if daemonCmd.Process != nil {
				_ = daemonCmd.Process.Signal(syscall.SIGTERM)
			}
			select {
			case <-daemonDone:
			case <-time.After(5 * time.Second):
				_ = daemonCmd.Process.Kill()
				<-daemonDone
			}
		}
	})

	// Wait for /readyz via Go gateway (over UDS http.sock) AND live Go bus handshake!
	httpClient := &http.Client{Timeout: 8 * time.Second}
	readyDeadline := time.Now().Add(15 * time.Second)
	ready := false
	for time.Now().Before(readyDeadline) {
		if hub.BusConnected() {
			req, _ := http.NewRequest(http.MethodGet, gwServer.URL+"/readyz", nil)
			if resp, reqErr := httpClient.Do(req); reqErr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					ready = true
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("pairlingd.py did not become ready + bus-connected (bus=%v)\nstderr:\n%s", hub.BusConnected(), daemonStderr.String())
	}

	authReq := func(ctx context.Context, method, path string) *http.Request {
		req, err := http.NewRequestWithContext(ctx, method, gwServer.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		return req
	}

	// Flow 1: UDS hop + Go pooled edge gzip on /health.
	t.Run("uds_and_edge_gzip_health", func(t *testing.T) {
		rawClient := &http.Client{
			Timeout:   8 * time.Second,
			Transport: &http.Transport{DisableCompression: true},
		}
		req := authReq(context.Background(), http.MethodGet, "/health")
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatalf("GET /health: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET /health status=%d body=%s", resp.StatusCode, string(b))
		}
		if resp.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("expected Content-Encoding: gzip from Go edge, got %q", resp.Header.Get("Content-Encoding"))
		}
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatalf("gzip.NewReader: %v", err)
		}
		defer gz.Close()
		var payload map[string]any
		if err := json.NewDecoder(gz).Decode(&payload); err != nil {
			t.Fatalf("decode /health JSON: %v", err)
		}
		if payload["contract_version"] != "pairling-runtime-v1" {
			t.Fatalf("expected contract_version=pairling-runtime-v1 in /health, got %+v", payload)
		}
		daemonObj, _ := payload["daemon"].(map[string]any)
		if daemonObj["name"] != "pairlingd" {
			t.Fatalf("expected daemon.name=pairlingd in /health, got %+v", payload)
		}
	})

	// Flow 2: /device-events via Go ssehub + catalog=1 gate + SilentControlFrames eviction parity.
	ctxDev2, cancelDev2 := context.WithCancel(context.Background())
	defer cancelDev2()
	var dev2Events <-chan sseEvent
	var dev2Resp *http.Response
	t.Run("device_events_silent_eviction", func(t *testing.T) {
		streamClient := &http.Client{}
		// Missing catalog=1 must match native _handle_device_events (HTTP 400 device_catalog_required).
		badReq := authReq(context.Background(), http.MethodGet, "/device-events?since_revision=0")
		badReq.Header.Set("X-Pairling-Device-Stream-Contract", "pairling-device-stream-v2")
		badResp, err := streamClient.Do(badReq)
		if err != nil {
			t.Fatalf("GET /device-events missing catalog: %v", err)
		}
		badBody, _ := io.ReadAll(badResp.Body)
		_ = badResp.Body.Close()
		if badResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(badBody), "device_catalog_required") {
			t.Fatalf("expected 400 device_catalog_required, got status=%d body=%s", badResp.StatusCode, string(badBody))
		}

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		req1 := authReq(ctx1, http.MethodGet, "/device-events?catalog=1&since_revision=0")
		req1.Header.Set("X-Pairling-Device-Stream-Contract", "pairling-device-stream-v2")
		resp1, err := streamClient.Do(req1)
		if err != nil {
			t.Fatalf("GET /device-events #1: %v", err)
		}
		defer resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp1.Body)
			t.Fatalf("/device-events #1 status=%d body=%s", resp1.StatusCode, string(b))
		}
		ev1 := readSSEEvents(resp1.Body)
		var sawHello1 bool
		for !sawHello1 {
			select {
			case ev, ok := <-ev1:
				if !ok {
					t.Fatal("/device-events #1 closed before hello")
				}
				if ev.Event == "hello" {
					sawHello1 = true
				}
			case <-time.After(5 * time.Second):
				t.Fatal("timed out waiting for /device-events #1 hello")
			}
		}

		// Open second /device-events stream for same device -> evicts #1 silently!
		req2 := authReq(ctxDev2, http.MethodGet, "/device-events?catalog=1&since_revision=0")
		req2.Header.Set("X-Pairling-Device-Stream-Contract", "pairling-device-stream-v2")
		var err2 error
		dev2Resp, err2 = streamClient.Do(req2)
		if err2 != nil {
			t.Fatalf("GET /device-events #2: %v", err2)
		}
		if dev2Resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(dev2Resp.Body)
			t.Fatalf("/device-events #2 status=%d body=%s", dev2Resp.StatusCode, string(b))
		}
		dev2Events = readSSEEvents(dev2Resp.Body)

		// Drain #1 to EOF and prove ZERO non-whitelisted frames (superseded/done/error).
		closeDeadline := time.After(5 * time.Second)
	drain1:
		for {
			select {
			case ev, ok := <-ev1:
				if !ok {
					break drain1
				}
				switch ev.Event {
				case "hello", "catalog.snapshot", "session.created", "session.updated", "session.closed", "catalog.reset", "connection.invalidated", "keepalive":
				default:
					t.Fatalf("forbidden non-whitelisted /device-events frame on eviction: %+v", ev)
				}
			case <-closeDeadline:
				t.Fatal("/device-events #1 was not evicted by #2")
			}
		}
	})

	// Flow 3: /session-events-v2 initial replay + live file append pushed over connectd-bus.sock!
	t.Run("session_events_v2_swift_parity_and_live_bus_push", func(t *testing.T) {
		streamClient := &http.Client{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := authReq(ctx, http.MethodGet, "/session-events-v2?session=claude:"+v2UUID+"&since_seq=0&generation=1&raw=0")
		resp, err := streamClient.Do(req)
		if err != nil {
			t.Fatalf("GET /session-events-v2: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("/session-events-v2 status=%d body=%s", resp.StatusCode, string(b))
		}
		evCh := readSSEEvents(resp.Body)

		sawHello := false
		sawInitial := false
		initDeadline := time.After(6 * time.Second)
		for !sawHello || !sawInitial {
			select {
			case ev, ok := <-evCh:
				if !ok {
					t.Fatalf("/session-events-v2 closed early (hello=%v initial=%v)\ndaemon stderr:\n%s", sawHello, sawInitial, daemonStderr.String())
				}
				if ev.Event == "entry" {
					t.Fatalf("Swift incompatibility: received forbidden 'entry' event: %+v", ev)
				}
				if ev.Event == "hello" {
					sawHello = true
				} else if ev.Event == "session_event" && strings.Contains(ev.Data, "initial assistant reply") {
					sawInitial = true
				}
			case <-initDeadline:
				t.Fatalf("timed out waiting for v2 hello+initial (hello=%v initial=%v)", sawHello, sawInitial)
			}
		}

		// Append a new live JSONL turn on disk and prove it pushes live through connectd-bus.sock!
		f, err := os.OpenFile(transcriptPath, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(`{"type":"assistant","uuid":"a-2","timestamp":"2026-12-12T10:00:05Z","message":{"role":"assistant","content":[{"type":"text","text":"LIVE_V2_BUS_PUSH_OK"}]}}` + "\n")
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}

		liveDeadline := time.After(6 * time.Second)
		sawLive := false
		for !sawLive {
			select {
			case ev, ok := <-evCh:
				if !ok {
					t.Fatal("/session-events-v2 closed while waiting for live push")
				}
				if ev.Event == "entry" {
					t.Fatalf("Swift incompatibility on live push: received 'entry' event: %+v", ev)
				}
				if ev.Event == "session_event" && strings.Contains(ev.Data, "LIVE_V2_BUS_PUSH_OK") {
					sawLive = true
				}
			case <-liveDeadline:
				t.Fatalf("timed out waiting for live v2 bus push\ndaemon stderr:\n%s", daemonStderr.String())
			}
		}
	})

	// Flow 4: Phase 3 direct pty_broker -> Go /terminal-stream splice!
	t.Run("phase3_direct_terminal_stream_splice", func(t *testing.T) {
		streamClient := &http.Client{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := authReq(ctx, http.MethodGet, "/terminal-stream?session="+termBrokerID+"&since=0")
		resp, err := streamClient.Do(req)
		if err != nil {
			t.Fatalf("GET /terminal-stream: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("/terminal-stream status=%d body=%s", resp.StatusCode, string(b))
		}
		evCh := readSSEEvents(resp.Body)

		// Write command straight into real pty_broker.py session using atomic screen proof.
		writeCmd := exec.Command(pythonBin, "-c", `
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import pty_broker_client
c = pty_broker_client.PTYBrokerClient(Path(sys.argv[2]), sys.argv[3])
pair = c.snapshot_pair(sys.argv[4])
proof = pair["control_proof"]
res = c.control(sys.argv[4], {
    "type": "text",
    "mode": "submit",
    "text": "printf 'LIVE_BROKER_SPLICE_OK\\n'",
    "require_screen_proof": True,
    "expected_screen_hash": proof["screen_hash"],
    "expected_nonce": proof["nonce"],
    "expected_generation": proof["generation"],
})
assert res.get("ok"), f"control failed: {res}"
`, companionDir, brokerSock, brokerToken, termBrokerID)
		if out, err := writeCmd.CombinedOutput(); err != nil {
			t.Fatalf("broker send_text failed: %v\n%s", err, string(out))
		}

		var combined strings.Builder
		var seenEvents []string
		termDeadline := time.After(6 * time.Second)
		for !strings.Contains(combined.String(), "LIVE_BROKER_SPLICE_OK") {
			select {
			case ev, ok := <-evCh:
				if !ok {
					t.Fatalf("/terminal-stream closed early; saw=%q events=%v", combined.String(), seenEvents)
				}
				seenEvents = append(seenEvents, ev.Event)
				if ev.Event == "chunk" {
					var chunk struct {
						Text string `json:"text"`
					}
					if json.Unmarshal([]byte(ev.Data), &chunk) == nil {
						combined.WriteString(chunk.Text)
					}
				}
			case <-termDeadline:
				t.Fatalf("timed out waiting for LIVE_BROKER_SPLICE_OK; saw=%q events=%v", combined.String(), seenEvents)
			}
		}
	})

	// Flow 5: Phase 3 direct pty_broker -> Go /terminal-surface-stream-v2 splice!
	t.Run("phase3_direct_terminal_surface_v2_splice", func(t *testing.T) {
		streamClient := &http.Client{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		req := authReq(ctx, http.MethodGet, "/terminal-surface-stream-v2?session="+termBrokerID+"&deltas=1")
		resp, err := streamClient.Do(req)
		if err != nil {
			t.Fatalf("GET /terminal-surface-stream-v2: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("/terminal-surface-stream-v2 status=%d body=%s", resp.StatusCode, string(b))
		}
		evCh := readSSEEvents(resp.Body)
		surfDeadline := time.After(6 * time.Second)
		sawSnapshot := false
		for !sawSnapshot {
			select {
			case ev, ok := <-evCh:
				if !ok {
					t.Fatal("/terminal-surface-stream-v2 closed before snapshot")
				}
				if ev.Event == "snapshot" || ev.Event == "surface_begin" {
					sawSnapshot = true
				}
			case <-surfDeadline:
				t.Fatal("timed out waiting for terminal-surface-stream-v2 snapshot")
			}
		}
	})

	// Flow 5b: Large JSON-escaped v2 transcript (~2.5 MiB raw -> >4 MiB if double-escaped)
	// must cleanly fall back to passthrough (HTTP 200), NEVER HTTP 502!
	t.Run("large_escaped_v2_transcript_falls_back_to_passthrough", func(t *testing.T) {
		bigUUID := "22222222-3333-4444-5555-666666666666"
		bigPath := filepath.Join(filepath.Dir(transcriptPath), bigUUID+".jsonl")
		// Build 35 JSON-heavy assistant turns whose raw SSE frames total ~2.5 MiB
		// and would expand past 4.3 MiB when JSON-escaped inside StreamPlan.
		innerJSON := strings.Repeat(`{"k":"value_with_\"quotes\"_and_\n_newlines","n":12345},`, 640)
		var buf strings.Builder
		for i := 0; i < 35; i++ {
			lineBytes, err := json.Marshal(map[string]any{
				"type":      "assistant",
				"uuid":      fmt.Sprintf("big-turn-%d", i),
				"timestamp": "2026-12-12T10:05:00Z",
				"message": map[string]any{
					"role": "assistant",
					"content": []map[string]any{
						{"type": "text", "text": fmt.Sprintf("BIG_ESCAPED_TURN_%d_%s", i, innerJSON)},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			buf.Write(lineBytes)
			buf.WriteByte('\n')
		}
		if err := os.WriteFile(bigPath, []byte(buf.String()), 0o600); err != nil {
			t.Fatalf("write big transcript: %v", err)
		}

		streamClient := &http.Client{}
		// Attempt 1 triggers ingest; attempt 2 opens the already-ingested large log.
		for attempt := 1; attempt <= 2; attempt++ {
			ctx, cancel := context.WithCancel(context.Background())
			req := authReq(ctx, http.MethodGet, "/session-events-v2?session=claude:"+bigUUID+"&since_seq=0&generation=1&raw=1")
			resp, err := streamClient.Do(req)
			if err != nil {
				cancel()
				t.Fatalf("attempt %d GET /session-events-v2 (large): %v", attempt, err)
			}
			if resp.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				cancel()
				t.Fatalf("attempt %d: expected 200 passthrough for large escaped transcript, got status=%d body=%s", attempt, resp.StatusCode, string(b))
			}
			evCh := readSSEEvents(resp.Body)
			sawHello := false
			sawEvent := false
			dl := time.After(8 * time.Second)
			for !sawHello || (attempt == 2 && !sawEvent) {
				select {
				case ev, ok := <-evCh:
					if !ok {
						break
					}
					if ev.Event == "hello" {
						sawHello = true
					} else if ev.Event == "session_event" && strings.Contains(ev.Data, "BIG_ESCAPED_TURN_") {
						sawEvent = true
					}
				case <-dl:
					cancel()
					_ = resp.Body.Close()
					t.Fatalf("attempt %d timed out waiting for large transcript stream (hello=%v event=%v)", attempt, sawHello, sawEvent)
				}
			}
			cancel()
			_ = resp.Body.Close()
		}
	})

	// Flow 6: SIGTERM graceful shutdown -> clean exit 0 AND silent close of /device-events #2!
	t.Run("graceful_sigterm_and_silent_bus_eof", func(t *testing.T) {
		if err := daemonCmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("SIGTERM pairlingd: %v", err)
		}
		select {
		case <-daemonDone:
			if daemonWaitErr != nil {
				t.Fatalf("pairlingd exited with non-zero status on SIGTERM: %v\nstderr:\n%s", daemonWaitErr, daemonStderr.String())
			}
		case <-time.After(8 * time.Second):
			t.Fatalf("pairlingd did not exit cleanly within 8s after SIGTERM\nstderr:\n%s", daemonStderr.String())
		}
		if _, err := os.Stat(httpSock); !os.IsNotExist(err) {
			t.Fatalf("http.sock was not unlinked on clean shutdown")
		}
		if dev2Resp != nil {
			defer dev2Resp.Body.Close()
			eofDeadline := time.After(5 * time.Second)
		drain2:
			for {
				select {
				case ev, ok := <-dev2Events:
					if !ok {
						break drain2
					}
					switch ev.Event {
					case "hello", "catalog.snapshot", "session.created", "session.updated", "session.closed", "catalog.reset", "connection.invalidated", "keepalive":
					default:
						t.Fatalf("forbidden /device-events frame on daemon shutdown: %+v", ev)
					}
				case <-eofDeadline:
					t.Fatal("/device-events #2 did not close after pairlingd SIGTERM")
				}
			}
		}
	})

	// Flow 7: Restart real pairlingd.py while the SAME Go ssehub.Hub + gateway stay up.
	// Even after hub revocation_epoch was previously higher, restarted pairlingd starts at
	// epoch=1, handshake resets hub epoch, and /device-events succeeds with 200 OK (never 401).
	t.Run("daemon_restart_resets_revocation_epoch", func(t *testing.T) {
		daemon2Cmd := exec.Command(pythonBin, filepath.Join(companionDir, "pairlingd.py"))
		daemon2Cmd.Env = baseEnv
		var daemon2Stderr bytes.Buffer
		daemon2Cmd.Stderr = &daemon2Stderr
		if err := daemon2Cmd.Start(); err != nil {
			t.Fatalf("start pairlingd.py #2: %v", err)
		}
		daemon2Done := make(chan struct{})
		go func() {
			_ = daemon2Cmd.Wait()
			close(daemon2Done)
		}()
		t.Cleanup(func() {
			select {
			case <-daemon2Done:
			default:
				if daemon2Cmd.Process != nil {
					_ = daemon2Cmd.Process.Signal(syscall.SIGTERM)
				}
				select {
				case <-daemon2Done:
				case <-time.After(5 * time.Second):
					_ = daemon2Cmd.Process.Kill()
					<-daemon2Done
				}
			}
		})

		readyDeadline := time.Now().Add(15 * time.Second)
		ready2 := false
		for time.Now().Before(readyDeadline) {
			if hub.BusConnected() {
				req, _ := http.NewRequest(http.MethodGet, gwServer.URL+"/readyz", nil)
				if resp, reqErr := httpClient.Do(req); reqErr == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						ready2 = true
						break
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !ready2 {
			t.Fatalf("pairlingd.py #2 did not reconnect bus + readyz\nstderr:\n%s", daemon2Stderr.String())
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		streamClient := &http.Client{}
		req := authReq(ctx, http.MethodGet, "/device-events?catalog=1&since_revision=0")
		req.Header.Set("X-Pairling-Device-Stream-Contract", "pairling-device-stream-v2")
		resp, err := streamClient.Do(req)
		if err != nil {
			t.Fatalf("GET /device-events after restart: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("expected 200 after daemon restart, got status=%d body=%s", resp.StatusCode, string(b))
		}
		evCh := readSSEEvents(resp.Body)
		select {
		case ev, ok := <-evCh:
			if !ok || ev.Event != "hello" {
				t.Fatalf("expected hello after restart, got ok=%v ev=%+v", ok, ev)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for hello after daemon restart")
		}
	})
}
