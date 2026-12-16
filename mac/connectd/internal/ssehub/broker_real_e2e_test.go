package ssehub

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestRealPythonPTYBrokerToGoSpliceE2E runs an actual Python PTYBrokerManager
// process speaking over a real Unix pty-broker.sock (zero mocks on either
// runtime) and verifies both raw_tail and surface_v2 direct Go splicing plus
// live end-to-end delivery latency.
func TestRealPythonPTYBrokerToGoSpliceE2E(t *testing.T) {
	pythonBin := "/usr/bin/python3"
	if _, err := os.Stat(pythonBin); err != nil {
		var lookErr error
		pythonBin, lookErr = exec.LookPath("python3")
		if lookErr != nil {
			t.Skip("python3 not available for real cross-runtime broker e2e")
		}
	}

	companionDir, err := filepath.Abs(filepath.Join("..", "..", "..", "companiond"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(companionDir, "pty_broker.py")); err != nil {
		t.Fatalf("pty_broker.py not found at %s", companionDir)
	}

	dir, err := os.MkdirTemp("/tmp", "re-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	brokerSock := filepath.Join(dir, "pty-broker.sock")
	logDir := filepath.Join(dir, "logs")
	brokerToken := strings.Repeat("a", 64)
	readyFile := filepath.Join(dir, "ready.json")

	pyScript := `
import json, os, signal, sys, time
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import pty_broker

sock_path = Path(sys.argv[2])
log_dir = Path(sys.argv[3])
token = sys.argv[4]
ready_path = Path(sys.argv[5])

mgr = pty_broker.PTYBrokerManager(socket_path=sock_path, log_dir=log_dir, token=token)
mgr.start_attach_server()
sess = mgr.spawn(
    session_id="codex:real-e2e",
    provider="codex",
    native_id="real-e2e",
    project=str(log_dir.parent),
    command="/bin/sh",
    rows=24,
    columns=80,
)
# Wait briefly for shell prompt/startup and snapshot baseline.
time.sleep(0.1)
snap = mgr.snapshot_v2("codex:real-e2e", public_session_id="codex:public-real-e2e")
ready_path.write_text(json.dumps({"snapshot": snap, "raw_offset": mgr.raw_offset("codex:real-e2e")}, separators=(",", ":")), encoding="utf-8")

stop = False
def _stop(_sig, _frm):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
while not stop:
    time.sleep(0.05)
`
	pyCtx, pyCancel := context.WithCancel(context.Background())
	defer pyCancel()
	cmd := exec.CommandContext(pyCtx, pythonBin, "-c", pyScript, companionDir, brokerSock, logDir, brokerToken, readyFile)
	var pyErr strings.Builder
	cmd.Stderr = &pyErr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start real python pty_broker: %v", err)
	}
	t.Cleanup(func() {
		pyCancel()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(os.Interrupt)
		}
		_ = cmd.Wait()
	})

	// Wait for real Python PTYBrokerManager to finish spawning and write ready.json.
	deadline := time.Now().Add(5 * time.Second)
	var readyRaw []byte
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(readyFile); rerr == nil && len(b) > 0 {
			readyRaw = b
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if len(readyRaw) == 0 {
		t.Fatalf("real python pty_broker never became ready; stderr:\n%s", pyErr.String())
	}
	var ready struct {
		Snapshot  json.RawMessage `json:"snapshot"`
		RawOffset int64           `json:"raw_offset"`
	}
	if err := json.Unmarshal(readyRaw, &ready); err != nil {
		t.Fatalf("decode ready.json: %v", err)
	}
	var snapHdr surfaceHeaderPeek
	_ = json.Unmarshal(ready.Snapshot, &snapHdr)

	// Start real Go ssehub.Hub + AttachBroker pointed at the real Python pty-broker.sock.
	const busSecret = "real-e2e-bus-secret"
	hub, err := NewHub(filepath.Join(dir, "bus.sock"), func() string { return busSecret })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })
	_ = dialAndHelloBus(t, hub, busSecret)
	hub.AttachBroker(brokerSock, func() string { return brokerToken })

	// 1. Open BOTH a live raw_tail stream AND a live surface_v2 stream simultaneously!
	rawRec := newSyncBufferRecorder()
	rawCtx, rawCancel := context.WithCancel(context.Background())
	defer rawCancel()
	rawDone := make(chan int, 1)
	go func() {
		rawDone <- hub.ServeStream(
			rawRec,
			httptest.NewRequest(http.MethodGet, "/terminal-stream?session=codex:public-real-e2e", nil).WithContext(rawCtx),
			&StreamPlan{
				Mode:        "stream",
				AuthBinding: AuthBinding{DeviceID: "dev-real", RevocationEpoch: 1},
				Lifecycle:   LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 5},
				BrokerSplice: &BrokerSpliceSpec{
					Mode:            "raw_tail",
					BrokerID:        "codex:real-e2e",
					PublicSessionID: "codex:public-real-e2e",
					SinceOffset:     ready.RawOffset,
				},
			},
		)
	}()

	surfRec := newSyncBufferRecorder()
	surfCtx, surfCancel := context.WithCancel(context.Background())
	defer surfCancel()
	surfDone := make(chan int, 1)
	go func() {
		surfDone <- hub.ServeStream(
			surfRec,
			httptest.NewRequest(http.MethodGet, "/terminal-surface-stream-v2?session=codex:public-real-e2e", nil).WithContext(surfCtx),
			&StreamPlan{
				Mode:        "stream",
				AuthBinding: AuthBinding{DeviceID: "dev-real", RevocationEpoch: 1},
				Lifecycle:   LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 5},
				BrokerSplice: &BrokerSpliceSpec{
					Mode:            "surface_v2",
					BrokerID:        "codex:real-e2e",
					PublicSessionID: "codex:public-real-e2e",
					SinceGeneration: 0, // Production path: Go fetches initial snapshot_v2 directly!
					Deltas:          true,
				},
			},
		)
	}()

	// Wait for Go to fetch initial snapshot_v2 directly from real Python pty_broker.
	surfRec.waitForSubstring(t, "event: snapshot\n", 2*time.Second)
	surfRec.waitForSubstring(t, `"session_id":"codex:public-real-e2e"`, 2*time.Second)
	time.Sleep(50 * time.Millisecond)
	_ = snapHdr

	reconstructDeltaCells := func(sse string) string {
		var sb strings.Builder
		for _, blk := range strings.Split(sse, "\n\n") {
			if !strings.HasPrefix(blk, "event: delta\n") {
				continue
			}
			idx := strings.Index(blk, "data: ")
			if idx < 0 {
				continue
			}
			var delta struct {
				DirtyRows []struct {
					Cells []struct {
						Text string `json:"text"`
					} `json:"cells"`
				} `json:"dirty_rows"`
			}
			if json.Unmarshal([]byte(blk[idx+6:]), &delta) != nil {
				continue
			}
			for _, row := range delta.DirtyRows {
				for _, cell := range row.Cells {
					sb.WriteString(cell.Text)
				}
				sb.WriteByte('\n')
			}
		}
		return sb.String()
	}

	// 2. Drive real PTY writes through pty-broker.sock and measure real end-to-end latency!
	var rawLatencies []time.Duration
	var surfaceLatencies []time.Duration
	for i := 1; i <= 5; i++ {
		marker := fmt.Sprintf("PAIRLING_PHASE3_PROBE_%d", i)
		pairRaw, err := hub.broker.callRPC(context.Background(), map[string]any{
			"op":         "snapshot_pair",
			"session_id": "codex:real-e2e",
		})
		if err != nil {
			t.Fatalf("snapshot_pair %d failed: %v", i, err)
		}
		var pairResp struct {
			OK   bool `json:"ok"`
			Pair struct {
				ControlProof struct {
					ScreenHash string `json:"screen_hash"`
					Nonce      string `json:"nonce"`
					Generation int    `json:"generation"`
				} `json:"control_proof"`
			} `json:"pair"`
		}
		if json.Unmarshal(pairRaw, &pairResp) != nil || !pairResp.OK || pairResp.Pair.ControlProof.ScreenHash == "" {
			t.Fatalf("snapshot_pair %d invalid: %s", i, string(pairRaw))
		}
		t0 := time.Now()
		respRaw, err := hub.broker.callRPC(context.Background(), map[string]any{
			"op":         "control",
			"session_id": "codex:real-e2e",
			"action": map[string]any{
				"type":                 "text",
				"mode":                 "submit",
				"text":                 "printf '" + marker + "\\n'",
				"require_screen_proof": true,
				"expected_screen_hash": pairResp.Pair.ControlProof.ScreenHash,
				"expected_nonce":       pairResp.Pair.ControlProof.Nonce,
				"expected_generation":  pairResp.Pair.ControlProof.Generation,
			},
		})
		if err != nil {
			t.Fatalf("broker control write %d failed: %v", i, err)
		}
		var ctrlResp struct {
			OK     bool `json:"ok"`
			Result struct {
				OK     bool   `json:"ok"`
				Reason string `json:"reason"`
			} `json:"result"`
		}
		if json.Unmarshal(respRaw, &ctrlResp) != nil || !ctrlResp.OK || !ctrlResp.Result.OK {
			t.Fatalf("broker control write %d rejected: %s", i, string(respRaw))
		}
		rawRec.waitForSubstring(t, marker, 2*time.Second)
		rawLatencies = append(rawLatencies, time.Since(t0))

		// Wait for the real VT100 dirty_rows delta to carry the probe marker.
		sDeadline := time.Now().Add(2 * time.Second)
		for {
			if strings.Contains(reconstructDeltaCells(surfRec.String()), marker) {
				surfaceLatencies = append(surfaceLatencies, time.Since(t0))
				break
			}
			if time.Now().After(sDeadline) {
				t.Fatalf("real delta_v2 dirty_rows missing %q; reconstructed:\n%s", marker, reconstructDeltaCells(surfRec.String()))
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	sort.Slice(rawLatencies, func(i, j int) bool { return rawLatencies[i] < rawLatencies[j] })
	sort.Slice(surfaceLatencies, func(i, j int) bool { return surfaceLatencies[i] < surfaceLatencies[j] })
	t.Logf(
		"REAL Python pty_broker -> Go direct splice latency (5 probes): raw_tail p50=%v max=%v | surface_v2 (incl 16ms coalesce) p50=%v max=%v",
		rawLatencies[len(rawLatencies)/2],
		rawLatencies[len(rawLatencies)-1],
		surfaceLatencies[len(surfaceLatencies)/2],
		surfaceLatencies[len(surfaceLatencies)-1],
	)

	// Verify surface_v2 delivered real dirty-row delta events with public_session_id!
	surfBody := surfRec.String()
	if !strings.Contains(surfBody, "event: delta\ndata: ") || !strings.Contains(surfBody, `"session_id":"codex:public-real-e2e"`) {
		t.Fatalf("expected live event: delta with public_session_id from real python pty_broker, got:\n%s", surfBody)
	}

	rawCancel()
	surfCancel()
	<-rawDone
	<-surfDone
	_ = bufio.ErrBufferFull
}
