package ssehub

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBinaryFrameRoundTripExact32ByteHeader(t *testing.T) {
	var buf bytes.Buffer
	want := &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 7,
		Seq:        42,
		Topic:      "log:claude:s-123:slim",
		Payload:    []byte("event: entry\ndata: {\"seq\":42}\n\n"),
	}
	if err := WriteFrame(&buf, want); err != nil {
		t.Fatal(err)
	}
	if gotLen, wantLen := buf.Len(), HeaderSize+len(want.Topic)+len(want.Payload); gotLen != wantLen {
		t.Fatalf("wire bytes = %d, want %d", gotLen, wantLen)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Opcode != want.Opcode || got.Flags != want.Flags || got.Generation != want.Generation || got.Seq != want.Seq || got.Topic != want.Topic || !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("frame mismatch: got %+v, want %+v", got, want)
	}
}

func startTestHubAndBusClient(t *testing.T, token string) (*Hub, *net.UnixConn, *bufio.Reader) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "psh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "bus.sock")
	hub, err := NewHub(sock, func() string { return token })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Close() })

	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	helloBytes, _ := json.Marshal(HelloPayload{
		Token:           token,
		InstanceID:      "inst-1",
		ProtocolVersion: 1,
		RevocationEpoch: 1,
	})
	if err := WriteFrame(conn, &Frame{Opcode: OpHello, Payload: helloBytes}); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	ack, err := ReadFrame(reader)
	if err != nil {
		t.Fatalf("read hello ack: %v", err)
	}
	if ack.Opcode != OpHelloAck {
		t.Fatalf("expected OpHelloAck, got 0x%02x", ack.Opcode)
	}
	return hub, conn, reader
}

func TestHubRingReplayLiveFanoutRevokeAndBusEOF(t *testing.T) {
	hub, conn, reader := startTestHubAndBusClient(t, "secret-bus-token")

	// Publish seq 1 and seq 2 into ring before subscriber attaches.
	for seq := uint64(1); seq <= 2; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 3,
			Seq:        seq,
			Topic:      "log:claude:s-1:slim",
			Payload:    []byte("event: entry\ndata: {\"seq\":" + string(rune('0'+seq)) + "}\n\n"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Wait until hub indexes seq 2.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b := hub.RingBounds([]string{"log:claude:s-1:slim"})
		if rb, ok := b["log:claude:s-1:slim"]; ok && rb.LatestSeq == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	plan := &StreamPlan{
		Mode: "stream",
		AuthBinding: AuthBinding{
			DeviceID:        "dev-1",
			TokenHash:       "tok-1",
			RevocationEpoch: 1,
		},
		Lease: &LeaseSpec{Bucket: "log:dev-1", MaxPerBucket: 1},
		Lifecycle: LifecycleSpec{
			MaxDurationSeconds: 30,
			KeepaliveSeconds:   10,
			CountsForKeepAwake: true,
		},
		InitialFrames: []string{"event: hello\ndata: {\"ok\":true}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              "log:claude:s-1:slim",
			Kind:               "ordered_ring",
			ExpectedGeneration: 3,
			AfterSeq:           1,
		}},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequest(http.MethodGet, "/session-events-v2", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, req, plan)
	}()

	// Expect OP_DEMAND 0 -> 1 on bus!
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	demandFrame, err := ReadFrame(reader)
	if err != nil {
		t.Fatalf("read demand: %v", err)
	}
	if demandFrame.Opcode != OpDemand || demandFrame.Topic != "log:claude:s-1:slim" {
		t.Fatalf("unexpected demand frame: %+v", demandFrame)
	}
	var demand DemandPayload
	if err := json.Unmarshal(demandFrame.Payload, &demand); err != nil {
		t.Fatal(err)
	}
	if demand.Subscribers != 1 || demand.KeepAwakeStreams != 1 {
		t.Fatalf("unexpected demand payload: %+v", demand)
	}

	// Publish live seq 3, then revoke dev-1 to close stream immediately.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 3,
		Seq:        3,
		Topic:      "log:claude:s-1:slim",
		Payload:    []byte("event: entry\ndata: {\"seq\":3}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)

	revBytes, _ := json.Marshal(RevokePayload{Scope: "device", DeviceID: "dev-1", RevocationEpoch: 2})
	if err := WriteFrame(conn, &Frame{Opcode: OpRevoke, Payload: revBytes}); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("ServeStream status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStream did not close on OpRevoke")
	}

	body := rec.Body.String()
	if !strings.Contains(body, "event: hello") {
		t.Fatalf("missing hello frame: %q", body)
	}
	if strings.Contains(body, `"seq":1`) {
		t.Fatalf("must not replay seq <= AfterSeq(1): %q", body)
	}
	if !strings.Contains(body, `"seq":2`) || !strings.Contains(body, `"seq":3`) {
		t.Fatalf("missing caught-up seq 2 or live seq 3: %q", body)
	}
}

func TestHubLeaseEvictionAndBusEOFRestartFrame(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-bus-token-2")

	plan := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-2", RevocationEpoch: 1},
		Lease:         &LeaseSpec{Bucket: "catalog:dev-2", MaxPerBucket: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 30, KeepaliveSeconds: 10},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{Topic: "catalog:all", Kind: "ordered_ring"}},
	}

	rec1 := httptest.NewRecorder()
	done1 := make(chan int, 1)
	go func() {
		done1 <- hub.ServeStream(rec1, httptest.NewRequest(http.MethodGet, "/device-events", nil), plan)
	}()
	time.Sleep(30 * time.Millisecond)

	// Second stream in same lease bucket evicts first!
	rec2 := httptest.NewRecorder()
	done2 := make(chan int, 1)
	go func() {
		done2 <- hub.ServeStream(rec2, httptest.NewRequest(http.MethodGet, "/device-events", nil), plan)
	}()

	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("first stream was not evicted by lease bucket")
	}
	if !strings.Contains(rec1.Body.String(), "lease_evicted") {
		t.Fatalf("expected lease_evicted frame, got %q", rec1.Body.String())
	}

	// Closing bus socket must close stream 2 with daemon_restarting!
	_ = conn.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("second stream did not close on bus EOF")
	}
	if !strings.Contains(rec2.Body.String(), "daemon_restarting") {
		t.Fatalf("expected daemon_restarting on bus EOF, got %q", rec2.Body.String())
	}
}

func TestHubSilentControlFramesSuppressesNonWhitelistedEvents(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-bus-token-silent")

	plan := &StreamPlan{
		Mode:        "stream",
		AuthBinding: AuthBinding{DeviceID: "dev-silent", RevocationEpoch: 1},
		Lease:       &LeaseSpec{Bucket: "device_catalog:dev-silent", MaxPerBucket: 1},
		Lifecycle: LifecycleSpec{
			MaxDurationSeconds:  30,
			KeepaliveSeconds:    10,
			SilentControlFrames: true,
		},
		InitialFrames: []string{"event: hello\ndata: {\"catalog_revision\":1}\n\n"},
		Subscriptions: []SubscriptionSpec{{Topic: "catalog:all", Kind: "ordered_ring", ExpectedGeneration: 1, AfterSeq: 1}},
	}

	rec1 := httptest.NewRecorder()
	done1 := make(chan int, 1)
	go func() {
		done1 <- hub.ServeStream(rec1, httptest.NewRequest(http.MethodGet, "/device-events", nil), plan)
	}()
	time.Sleep(30 * time.Millisecond)

	// Lease eviction must close stream 1 silently (no superseded/done/error frame).
	rec2 := httptest.NewRecorder()
	done2 := make(chan int, 1)
	go func() {
		done2 <- hub.ServeStream(rec2, httptest.NewRequest(http.MethodGet, "/device-events", nil), plan)
	}()

	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("first silent stream was not evicted")
	}
	body1 := rec1.Body.String()
	for _, forbidden := range []string{"event: superseded", "event: error", "event: done", "lease_evicted"} {
		if strings.Contains(body1, forbidden) {
			t.Fatalf("silent stream 1 leaked forbidden frame %q in %q", forbidden, body1)
		}
	}

	// Bus EOF must close stream 2 silently (no daemon_restarting/error/done frame).
	_ = conn.Close()
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("second silent stream did not close on bus EOF")
	}
	body2 := rec2.Body.String()
	for _, forbidden := range []string{"event: superseded", "event: error", "event: done", "daemon_restarting"} {
		if strings.Contains(body2, forbidden) {
			t.Fatalf("silent stream 2 leaked forbidden frame %q in %q", forbidden, body2)
		}
	}
}

func TestHubDaemonRestartResetsRevocationEpochAndTerminatesOldSubscribers(t *testing.T) {
	hub, conn1, _ := startTestHubAndBusClient(t, "secret-restart-epoch")

	// Bump revocation_epoch to 3 on daemon instance 1.
	revBytes, _ := json.Marshal(RevokePayload{Scope: "all_devices", RevocationEpoch: 3})
	if err := WriteFrame(conn1, &Frame{Opcode: OpRevoke, Payload: revBytes}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)

	// Open a live stream on daemon instance 1 at epoch 3.
	plan1 := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-1", RevocationEpoch: 3},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 30, KeepaliveSeconds: 10},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{Topic: "catalog:all", Kind: "ordered_ring"}},
	}
	rec1 := httptest.NewRecorder()
	done1 := make(chan int, 1)
	go func() {
		done1 <- hub.ServeStream(rec1, httptest.NewRequest(http.MethodGet, "/device-events", nil), plan1)
	}()
	time.Sleep(30 * time.Millisecond)

	// Simulate pairlingd restart while connectd stays up: new InstanceID + RevocationEpoch=1.
	conn2, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatalf("dial conn2: %v", err)
	}
	t.Cleanup(func() { _ = conn2.Close() })
	hello2, _ := json.Marshal(HelloPayload{
		Token:           "secret-restart-epoch",
		InstanceID:      "py-restarted-instance",
		ProtocolVersion: int(ProtocolVersion),
		RevocationEpoch: 1,
	})
	if err := WriteFrame(conn2, &Frame{Opcode: OpHello, Payload: hello2}); err != nil {
		t.Fatal(err)
	}
	ackFrame, err := ReadFrame(bufio.NewReader(conn2))
	if err != nil || ackFrame.Opcode != OpHelloAck {
		t.Fatalf("conn2 ack failed: %v / %+v", err, ackFrame)
	}
	var ack HelloAckPayload
	if err := json.Unmarshal(ackFrame.Payload, &ack); err != nil {
		t.Fatalf("unmarshal ack: %v", err)
	}
	if ack.RevocationEpoch != 1 {
		t.Fatalf("expected reset revocation_epoch=1 after new instance, got %d", ack.RevocationEpoch)
	}

	// Old subscriber from instance 1 must be terminated cleanly (not orphaned!).
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("old subscriber from previous instance was orphaned after new instance connected")
	}

	// New stream on restarted daemon with RevocationEpoch=1 must return 200 OK (NOT 401 stream_revoked!).
	ctx2, cancel2 := context.WithCancel(context.Background())
	rec2 := httptest.NewRecorder()
	done2 := make(chan int, 1)
	plan2 := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-1", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 30, KeepaliveSeconds: 10},
		InitialFrames: []string{"event: hello\ndata: {\"fresh\":true}\n\n"},
		Subscriptions: []SubscriptionSpec{{Topic: "catalog:all", Kind: "ordered_ring"}},
	}
	go func() {
		done2 <- hub.ServeStream(rec2, httptest.NewRequest(http.MethodGet, "/device-events", nil).WithContext(ctx2), plan2)
	}()
	time.Sleep(30 * time.Millisecond)
	cancel2()
	select {
	case code := <-done2:
		if code == http.StatusUnauthorized {
			t.Fatalf("restarted daemon got HTTP 401 stream_revoked lockout!")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("new stream did not exit on cancel")
	}
	if !strings.Contains(rec2.Body.String(), `"fresh":true`) {
		t.Fatalf("expected fresh hello on restarted daemon, got %q", rec2.Body.String())
	}
}

func TestHubGenerationMismatchFailsClosedAndLiveSeqDeduplicates(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-gen-dedup")

	// Publish generation 2 seq 1..2 on topic.
	for seq := uint64(1); seq <= 2; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 2,
			Seq:        seq,
			Topic:      "log:claude:s-gen:slim",
			Payload:    []byte("event: session_event\ndata: {\"seq\":" + string(rune('0'+seq)) + "}\n\n"),
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(30 * time.Millisecond)

	// 1. Stream expecting generation 1 must fail closed (gap frame) rather than mixing generations.
	recMismatch := httptest.NewRecorder()
	mismatchPlan := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-g", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {\"generation\":1}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              "log:claude:s-gen:slim",
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           0,
		}},
	}
	code := hub.ServeStream(recMismatch, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), mismatchPlan)
	if code != http.StatusOK || !strings.Contains(recMismatch.Body.String(), "queue_gap") {
		t.Fatalf("expected fail-closed queue_gap on generation mismatch, got code=%d body=%q", code, recMismatch.Body.String())
	}
	if strings.Contains(recMismatch.Body.String(), "session_event") {
		t.Fatalf("must not emit gen-2 session_event to gen-1 stream: %q", recMismatch.Body.String())
	}

	// 2. Live subscriber at AfterSeq=2 must deduplicate stale re-published seq=2 and deliver seq=3.
	ctx, cancel := context.WithCancel(context.Background())
	recDedup := httptest.NewRecorder()
	done := make(chan int, 1)
	dedupPlan := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-g", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {\"generation\":2}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              "log:claude:s-gen:slim",
			Kind:               "ordered_ring",
			ExpectedGeneration: 2,
			AfterSeq:           2,
		}},
	}
	go func() {
		done <- hub.ServeStream(recDedup, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil).WithContext(ctx), dedupPlan)
	}()
	time.Sleep(30 * time.Millisecond)

	// Re-publish stale seq 2, then fresh seq 3.
	_ = WriteFrame(conn, &Frame{
		Opcode: OpPublish, Flags: FlagReplayable | FlagPreformattedSSE,
		Generation: 2, Seq: 2, Topic: "log:claude:s-gen:slim",
		Payload: []byte("event: session_event\ndata: {\"seq\":2,\"dup\":true}\n\n"),
	})
	_ = WriteFrame(conn, &Frame{
		Opcode: OpPublish, Flags: FlagReplayable | FlagPreformattedSSE,
		Generation: 2, Seq: 3, Topic: "log:claude:s-gen:slim",
		Payload: []byte("event: session_event\ndata: {\"seq\":3}\n\n"),
	})
	time.Sleep(40 * time.Millisecond)
	cancel()
	<-done
	body := recDedup.Body.String()
	if strings.Contains(body, `"dup":true`) {
		t.Fatalf("stale duplicate seq 2 leaked to subscriber: %q", body)
	}
	if !strings.Contains(body, `"seq":3`) {
		t.Fatalf("missing fresh seq 3: %q", body)
	}
}

func TestHubOrderedDemandCoalescingNeverStrandsKeepAwake(t *testing.T) {
	hub, conn, reader := startTestHubAndBusClient(t, "secret-demand-order")
	_ = conn

	// Burst 20 concurrent keep-awake streams that open and close immediately.
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			plan := &StreamPlan{
				Mode:          "stream",
				AuthBinding:   AuthBinding{DeviceID: "dev-k", RevocationEpoch: 1},
				Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5, CountsForKeepAwake: true},
				InitialFrames: []string{"event: hello\ndata: {}\n\n"},
				Subscriptions: []SubscriptionSpec{{Topic: "log:claude:burst:slim", Kind: "ordered_ring"}},
			}
			go func() {
				time.Sleep(5 * time.Millisecond)
				cancel()
			}()
			hub.ServeStream(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/session-events-v2", nil).WithContext(ctx), plan)
		}()
	}
	wg.Wait()

	// Drain OpDemand frames and verify the final settled state has keep_awake_streams==0 and subscribers==0.
	lastKeepAwake := -1
	lastSubs := -1
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		f, err := ReadFrame(reader)
		if err != nil {
			if lastKeepAwake == 0 && lastSubs == 0 {
				break
			}
			continue
		}
		if f.Opcode == OpDemand {
			var d DemandPayload
			if json.Unmarshal(f.Payload, &d) == nil {
				lastKeepAwake = d.KeepAwakeStreams
				if f.Topic == "log:claude:burst:slim" {
					lastSubs = d.Subscribers
				}
			}
		}
	}
	if lastKeepAwake != 0 || lastSubs != 0 {
		t.Fatalf("expected final settled demand keep_awake=0 subs=0, got keep_awake=%d subs=%d", lastKeepAwake, lastSubs)
	}
}

func TestHubRestartNeverSendsDemandBeforeHelloAck(t *testing.T) {
	hub, conn1, _ := startTestHubAndBusClient(t, "secret-handshake-order")
	_ = conn1

	for iter := 0; iter < 40; iter++ {
		// Attach 16 live keep-awake subscribers to the current instance so
		// terminating them on restart immediately fires unregisterSubscriber -> signalDemandLocked("").
		var subWG sync.WaitGroup
		readyCh := make(chan struct{}, 16)
		for i := 0; i < 16; i++ {
			subWG.Add(1)
			go func(idx int) {
				defer subWG.Done()
				rec := httptest.NewRecorder()
				plan := &StreamPlan{
					Mode:        "stream",
					AuthBinding: AuthBinding{DeviceID: "dev-ka", RevocationEpoch: 1},
					Lifecycle: LifecycleSpec{
						MaxDurationSeconds: 10,
						KeepaliveSeconds:   5,
						CountsForKeepAwake: true,
					},
					InitialFrames: []string{"event: hello\ndata: {}\n\n"},
				}
				readyCh <- struct{}{}
				hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), plan)
			}(i)
		}
		for i := 0; i < 16; i++ {
			<-readyCh
		}
		// Give subscribers a brief moment to register under h.mu.
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) {
			hub.mu.Lock()
			n := len(hub.subscribers)
			hub.mu.Unlock()
			if n == 16 {
				break
			}
			time.Sleep(1 * time.Millisecond)
		}

		// Connect a brand-new pairlingd instance while all 16 keep-awake subs are active.
		nextConn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
		if err != nil {
			t.Fatalf("iter %d dial: %v", iter, err)
		}
		hello, _ := json.Marshal(HelloPayload{
			Token:           "secret-handshake-order",
			InstanceID:      "py-inst-" + string(rune('a'+(iter%26))) + "-" + time.Now().Format("150405.000000000"),
			ProtocolVersion: int(ProtocolVersion),
			RevocationEpoch: 1,
		})
		if err := WriteFrame(nextConn, &Frame{Opcode: OpHello, Payload: hello}); err != nil {
			_ = nextConn.Close()
			t.Fatalf("iter %d write hello: %v", iter, err)
		}
		_ = nextConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		firstFrame, err := ReadFrame(bufio.NewReader(nextConn))
		if err != nil {
			_ = nextConn.Close()
			t.Fatalf("iter %d read first frame: %v", iter, err)
		}
		if firstFrame.Opcode != OpHelloAck {
			_ = nextConn.Close()
			t.Fatalf("iter %d: first frame must be OpHelloAck (%d), got opcode=%d topic=%q payload=%s",
				iter, OpHelloAck, firstFrame.Opcode, firstFrame.Topic, string(firstFrame.Payload))
		}
		subWG.Wait()
		t.Cleanup(func() { _ = nextConn.Close() })
	}
}

type blockingResponseWriter struct {
	header      http.Header
	statusCode  int
	mu          sync.Mutex
	buf         bytes.Buffer
	blockOnNth  int
	writeCount  int
	blockedOnce sync.Once
	blockedCh   chan struct{}
	releaseCh   chan struct{}
}

func newBlockingResponseWriter(blockOnNth int) *blockingResponseWriter {
	return &blockingResponseWriter{
		header:     make(http.Header),
		blockOnNth: blockOnNth,
		blockedCh:  make(chan struct{}),
		releaseCh:  make(chan struct{}),
	}
}

func (b *blockingResponseWriter) Header() http.Header { return b.header }

func (b *blockingResponseWriter) WriteHeader(code int) {
	b.mu.Lock()
	b.statusCode = code
	b.mu.Unlock()
}

func (b *blockingResponseWriter) Write(p []byte) (int, error) {
	b.mu.Lock()
	b.writeCount++
	n := b.writeCount
	b.mu.Unlock()
	if n == b.blockOnNth {
		b.blockedOnce.Do(func() { close(b.blockedCh) })
		<-b.releaseCh
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *blockingResponseWriter) Flush() {}

func (b *blockingResponseWriter) BodyString() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHubResetTopicClearsRingAndResetsSubscriberSeq(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-reset-topic")
	topic := "log:claude:s-reset:slim"

	for seq := uint64(1); seq <= 3; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagLatestOnly | FlagPreformattedSSE,
			Generation: 1,
			Seq:        seq,
			Topic:      topic,
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"gen\":1,\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, ok := hub.RingBounds([]string{topic})[topic]; ok && b.LatestSeq == 3 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	plan := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-reset", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 30, KeepaliveSeconds: 10},
		InitialFrames: []string{"event: hello\ndata: {\"gen\":1}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              topic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           3,
		}},
	}
	rec := httptest.NewRecorder()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), plan)
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Send OpResetTopic bumping generation to 2 with a reset frame.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpResetTopic,
		Flags:      FlagPreformattedSSE,
		Generation: 2,
		Topic:      topic,
		Payload:    []byte("event: reset\ndata: {\"generation\":2}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, exists := hub.RingBounds([]string{topic})[topic]; !exists {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, exists := hub.RingBounds([]string{topic})[topic]; exists {
		t.Fatal("OpResetTopic did not clear topic ring buffer")
	}

	// Now publish gen 2 seq 1 (lower than prior lastSentSeq=3) with FlagTerminal.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE | FlagTerminal,
		Generation: 2,
		Seq:        1,
		Topic:      topic,
		Payload:    []byte("event: session_event\ndata: {\"gen\":2,\"seq\":1}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("ServeStream status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("subscriber did not receive post-reset gen 2 terminal frame")
	}

	body := rec.Body.String()
	if !strings.Contains(body, "event: reset") || !strings.Contains(body, `"gen":2,"seq":1`) {
		t.Fatalf("expected reset frame + gen-2 seq-1 after OpResetTopic, got %q", body)
	}

	// Empty-payload OpResetTopic on a brand-new topic must be a clean no-op reset.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpResetTopic,
		Generation: 5,
		Topic:      "log:claude:brand-new:slim",
	}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveTopics >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestHubRingWraparoundGenerationResetAndLappedCatchup(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-ring-wrap")
	logTopic := "log:claude:wrap:slim"
	catTopic := "catalog:all"

	totalLog := DefaultRingSlots + 15
	for seq := 1; seq <= totalLog; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        uint64(seq),
			Topic:      logTopic,
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	totalCat := CatalogRingSlots + 10
	for seq := 1; seq <= totalCat; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        uint64(seq),
			Topic:      catTopic,
			Payload:    []byte(fmt.Sprintf("event: session.updated\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		bounds := hub.RingBounds([]string{logTopic, catTopic})
		if bounds[logTopic].LatestSeq == uint64(totalLog) && bounds[catTopic].LatestSeq == uint64(totalCat) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	bounds := hub.RingBounds([]string{logTopic, catTopic})
	if b := bounds[logTopic]; b.OldestSeq != 16 || b.LatestSeq != uint64(totalLog) {
		t.Fatalf("log ring wraparound bounds = %+v, want OldestSeq=16 LatestSeq=%d", b, totalLog)
	}
	if b := bounds[catTopic]; b.OldestSeq != 11 || b.LatestSeq != uint64(totalCat) {
		t.Fatalf("catalog ring wraparound bounds = %+v, want OldestSeq=11 LatestSeq=%d", b, totalCat)
	}

	// Subscriber requesting AfterSeq=5 (already evicted past OldestSeq=16) must get queue_gap.
	rec := httptest.NewRecorder()
	code := hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-lap", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              logTopic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           5,
		}},
	})
	if code != http.StatusOK || !strings.Contains(rec.Body.String(), "queue_gap") {
		t.Fatalf("lapped catchup should emit queue_gap, got code=%d body=%q", code, rec.Body.String())
	}

	// Generation bump in appendRing must reset ring contents cleanly.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 2,
		Seq:        1,
		Topic:      logTopic,
		Payload:    []byte("event: session_event\ndata: {\"gen\":2,\"seq\":1}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b := hub.RingBounds([]string{logTopic})[logTopic]; b.Generation == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if b := hub.RingBounds([]string{logTopic})[logTopic]; b.Generation != 2 || b.OldestSeq != 1 || b.LatestSeq != 1 {
		t.Fatalf("generation bump did not reset ring: %+v", b)
	}
}

func TestHubSlowSubscriberGapEvictionFlagLatestOnlyAndStats(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-stats-test")

	// 1. Verify bad token & malformed hello increment BusAuthFailures without breaking live bus.
	badConn1, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	badHello, _ := json.Marshal(HelloPayload{Token: "wrong-token", InstanceID: "evil", ProtocolVersion: 1})
	_ = WriteFrame(badConn1, &Frame{Opcode: OpHello, Payload: badHello})
	_ = badConn1.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = ReadFrame(bufio.NewReader(badConn1))
	_ = badConn1.Close()

	badConn2, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: hub.SocketPath(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	_ = WriteFrame(badConn2, &Frame{Opcode: OpHello, Payload: []byte("{bad-json")})
	_ = badConn2.SetReadDeadline(time.Now().Add(time.Second))
	_, _ = ReadFrame(bufio.NewReader(badConn2))
	_ = badConn2.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().BusAuthFailures >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := hub.Stats()
	if !st.BusConnected || st.BusConnects < 1 || st.BusAuthFailures < 2 {
		t.Fatalf("unexpected bus stats after auth failures: %+v", st)
	}

	// 2. Slow ordered subscriber (> SubscriberBufSize queued) triggers queue_gap eviction + counter.
	slowWriter := newBlockingResponseWriter(2) // block on first live frame write after hello
	slowDone := make(chan int, 1)
	go func() {
		slowDone <- hub.ServeStream(slowWriter, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-slow", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 10, CountsForKeepAwake: true},
			InitialFrames: []string{"event: hello\ndata: {\"slow\":true}\n\n"},
			Subscriptions: []SubscriptionSpec{{Topic: "log:claude:slow:slim", Kind: "ordered_ring"}},
		})
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 && hub.Stats().KeepAwakeStreams == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	for seq := 1; seq <= SubscriberBufSize+12; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagPreformattedSSE,
			Generation: 1,
			Seq:        uint64(seq),
			Topic:      "log:claude:slow:slim",
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-slowWriter.blockedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("slow writer never blocked")
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().QueueGapEvictions >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(slowWriter.releaseCh)
	select {
	case <-slowDone:
	case <-time.After(2 * time.Second):
		t.Fatal("slow subscriber did not exit after queue_gap eviction")
	}
	if !strings.Contains(slowWriter.BodyString(), "queue_gap") {
		t.Fatalf("slow subscriber missing queue_gap frame: %q", slowWriter.BodyString())
	}
	if got := hub.Stats().QueueGapEvictions; got < 1 {
		t.Fatalf("expected QueueGapEvictions >= 1, got %d", got)
	}

	// 3. FlagLatestOnly: catch-up serves t.latest AND slow subscriber drops stale frames without eviction.
	for seq := 1; seq <= 3; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagLatestOnly | FlagPreformattedSSE,
			Generation: 1,
			Seq:        uint64(seq),
			Topic:      "agent-activity",
			Payload:    []byte(fmt.Sprintf("event: activity\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(30 * time.Millisecond)

	latestWriter := newBlockingResponseWriter(2) // block on catchup write (hello=1, catchup seq 3=2)
	latestDone := make(chan int, 1)
	go func() {
		latestDone <- hub.ServeStream(latestWriter, httptest.NewRequest(http.MethodGet, "/agent-activity-stream", nil), &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-latest", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 10},
			InitialFrames: []string{"event: hello\ndata: {}\n\n"},
			Subscriptions: []SubscriptionSpec{{Topic: "agent-activity", Kind: "latest_only", AfterSeq: 0}},
		})
	}()
	select {
	case <-latestWriter.blockedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("latest_only writer did not reach catchup write")
	}
	totalLatest := SubscriberBufSize + 15
	for seq := 4; seq <= totalLatest; seq++ {
		flags := uint8(FlagLatestOnly | FlagPreformattedSSE)
		if seq == totalLatest {
			flags |= FlagTerminal
		}
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      flags,
			Generation: 1,
			Seq:        uint64(seq),
			Topic:      "agent-activity",
			Payload:    []byte(fmt.Sprintf("event: activity\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().LatestDropped > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(latestWriter.releaseCh)
	select {
	case code := <-latestDone:
		if code != http.StatusOK {
			t.Fatalf("latest_only stream status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("latest_only stream did not finish on terminal frame")
	}
	latestBody := latestWriter.BodyString()
	if strings.Contains(latestBody, "queue_gap") {
		t.Fatalf("FlagLatestOnly must drop stale frames instead of queue_gap eviction: %q", latestBody)
	}
	if !strings.Contains(latestBody, fmt.Sprintf(`"seq":%d`, totalLatest)) {
		t.Fatalf("latest_only stream missed final frame seq=%d: %q", totalLatest, latestBody)
	}
	if hub.Stats().LatestDropped == 0 {
		t.Fatalf("expected LatestDropped > 0, got %+v", hub.Stats())
	}

	// 4. Verify lease_evictions, broker_watcher_overflows, and bus_disconnects counters.
	leasePlan := &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-lease", RevocationEpoch: 1},
		Lease:         &LeaseSpec{Bucket: "lease-stats", MaxPerBucket: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 10},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
	}
	doneL1 := make(chan int, 1)
	go func() {
		doneL1 <- hub.ServeStream(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/device-events", nil), leasePlan)
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctxL2, cancelL2 := context.WithCancel(context.Background())
	doneL2 := make(chan int, 1)
	go func() {
		doneL2 <- hub.ServeStream(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/device-events", nil).WithContext(ctxL2), leasePlan)
	}()
	<-doneL1
	cancelL2()
	<-doneL2
	if hub.Stats().LeaseEvictions < 1 {
		t.Fatalf("expected LeaseEvictions >= 1, got %+v", hub.Stats())
	}

	// Broker watcher overflow & dial reconnect stats.
	missingBroker := filepath.Join(filepath.Dir(hub.SocketPath()), "missing-broker.sock")
	hub.AttachBroker(missingBroker, func() string { return "broker-secret-tok" })
	w, unwatch := hub.broker.watch("claude:overflow-test")
	for i := 0; i < watcherChannelCap+5; i++ {
		w.push(brokerNotice{rawOffset: int64(i + 1)})
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().BrokerReconnects >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	unwatch()
	finalStats := hub.Stats()
	if finalStats.BrokerWatcherOverflows < 5 || finalStats.BrokerReconnects < 1 {
		t.Fatalf("expected broker overflow & reconnect counters > 0, got %+v", finalStats)
	}

	// Bus disconnect increments BusDisconnects and sets BusConnected=false.
	_ = conn.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !hub.Stats().BusConnected && hub.Stats().BusDisconnects >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if hub.Stats().BusConnected || hub.Stats().BusDisconnects < 1 {
		t.Fatalf("expected BusConnected=false and BusDisconnects>=1 after close, got %+v", hub.Stats())
	}
}

func TestHubRingContiguityRejectsDuplicatesResetsOnHoleAndEvictsLiveSubscribers(t *testing.T) {
	// 1. Direct bound() contiguity invariant check on synthetic non-contiguous ring.
	corrupt := newTopicState("log:claude:corrupt:slim")
	corrupt.generation = 1
	corrupt.ring = []*Frame{
		{Seq: 1},
		{Seq: 2},
		{Seq: 4},
	}
	if b, ok := corrupt.bound(); ok {
		t.Fatalf("bound() MUST reject non-contiguous ring [1,2,4], got %+v", b)
	}

	// 2. End-to-end Hub test: seq=1, seq=2, duplicate seq=2, then hole seq=4.
	hub, conn, _ := startTestHubAndBusClient(t, "secret-contiguity")
	topic := "log:claude:s1:slim"

	for _, seq := range []uint64{1, 2} {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        seq,
			Topic:      topic,
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b, ok := hub.RingBounds([]string{topic})[topic]; ok && b.LatestSeq == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Attach a live ordered subscriber caught up through seq=2.
	liveRec := httptest.NewRecorder()
	liveDone := make(chan int, 1)
	go func() {
		liveDone <- hub.ServeStream(liveRec, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-live", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
			InitialFrames: []string{"event: hello\ndata: {}\n\n"},
			Subscriptions: []SubscriptionSpec{{
				Topic:              topic,
				Kind:               "ordered_ring",
				ExpectedGeneration: 1,
				AfterSeq:           2,
			}},
		})
	}()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Re-publish duplicate seq=2 and older seq=1: must be rejected without touching ring or live sub.
	for _, dupSeq := range []uint64{2, 1} {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        dupSeq,
			Topic:      topic,
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d,\"dup\":true}\n\n", dupSeq)),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Publish seq=4 (missing seq=3): ring must reset to [4], live sub must close with queue_gap!
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 1,
		Seq:        4,
		Topic:      topic,
		Payload:    []byte("event: session_event\ndata: {\"seq\":4}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-liveDone:
		if code != http.StatusOK {
			t.Fatalf("live ordered subscriber exit code = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("live ordered subscriber did not close on seq hole")
	}
	liveBody := liveRec.Body.String()
	if !strings.Contains(liveBody, "queue_gap") {
		t.Fatalf("live ordered subscriber missing queue_gap on hole: %q", liveBody)
	}
	if strings.Contains(liveBody, `"seq":4`) || strings.Contains(liveBody, `"dup":true`) {
		t.Fatalf("live ordered subscriber received hole or duplicate frame: %q", liveBody)
	}

	// RingBounds must report strictly contiguous [4..4], NOT [1..4]!
	b, ok := hub.RingBounds([]string{topic})[topic]
	if !ok || b.OldestSeq != 4 || b.LatestSeq != 4 {
		t.Fatalf("RingBounds after seq hole = %+v (ok=%v), want {OldestSeq:4 LatestSeq:4}", b, ok)
	}

	// Reconnecting subscriber requesting AfterSeq=1 MUST get queue_gap, never [2, 4]!
	reconnRec := httptest.NewRecorder()
	code := hub.ServeStream(reconnRec, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-reconn", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              topic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           1,
		}},
	})
	if code != http.StatusOK || !strings.Contains(reconnRec.Body.String(), "queue_gap") {
		t.Fatalf("reconnecting subscriber across hole must receive queue_gap, got code=%d body=%q", code, reconnRec.Body.String())
	}
	if strings.Contains(reconnRec.Body.String(), `"seq":4`) {
		t.Fatalf("reconnecting subscriber across hole leaked seq 4: %q", reconnRec.Body.String())
	}
}

func TestHubPostCloseSelectNeverLeaksFramesUnderBurst(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-post-close-burst")

	// 1. enqueue() after terminate() must never push into sub.queue.
	sub := &subscriber{
		hub:     hub,
		queue:   make(chan *Frame, 4),
		closeCh: make(chan struct{}),
	}
	sub.terminate([]byte(defaultGapFrame))
	sub.enqueue(&Frame{Opcode: OpPublish, Topic: "t", Payload: []byte("event: leaked\ndata: {}\n\n")})
	if len(sub.queue) != 0 {
		t.Fatalf("enqueue after terminate pushed %d frames", len(sub.queue))
	}

	// 2. Repeatedly queue a full burst while ServeStream is blocked on frame 1,
	//    then revoke via OpRevoke before releasing writer -> ZERO frames after
	//    frame 1 may leak to the HTTP response writer!
	for iter := 0; iter < 20; iter++ {
		topic := fmt.Sprintf("log:claude:postclose-%d:slim", iter)
		devID := fmt.Sprintf("dev-postclose-%d", iter)
		bw := newBlockingResponseWriter(2) // blocks on first live frame (seq=1) after hello
		done := make(chan int, 1)
		go func() {
			done <- hub.ServeStream(bw, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil), &StreamPlan{
				Mode:          "stream",
				AuthBinding:   AuthBinding{DeviceID: devID, RevocationEpoch: uint64(iter + 1)},
				Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
				InitialFrames: []string{"event: hello\ndata: {}\n\n"},
				Subscriptions: []SubscriptionSpec{{Topic: topic, Kind: "ordered_ring", ExpectedGeneration: 1}},
			})
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if hub.Stats().ActiveSubscribers == 1 {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		// Send seq=1 (blocks in writer), then 30 more queued frames (seq=2..31).
		for seq := 1; seq <= 31; seq++ {
			if err := WriteFrame(conn, &Frame{
				Opcode:     OpPublish,
				Flags:      FlagReplayable | FlagPreformattedSSE,
				Generation: 1,
				Seq:        uint64(seq),
				Topic:      topic,
				Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d}\n\n", seq)),
			}); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case <-bw.blockedCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: writer did not block on seq=1", iter)
		}
		// Wait briefly for frames 2..31 to enter sub.queue, then revoke device!
		time.Sleep(15 * time.Millisecond)
		revBytes, _ := json.Marshal(RevokePayload{
			Scope:           "device",
			DeviceID:        devID,
			RevocationEpoch: uint64(iter + 2),
		})
		if err := WriteFrame(conn, &Frame{Opcode: OpRevoke, Payload: revBytes}); err != nil {
			t.Fatal(err)
		}
		// Wait until revoke has closed sub.closeCh before releasing writer.
		deadline = time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			hub.mu.Lock()
			closed := true
			for s := range hub.subscribers {
				if s.deviceID == devID && !s.closedFlag.Load() {
					closed = false
				}
			}
			hub.mu.Unlock()
			if closed {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		close(bw.releaseCh)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("iter %d: ServeStream did not exit after revoke", iter)
		}
		body := bw.BodyString()
		if strings.Contains(body, `"seq":2`) || strings.Contains(body, `"seq":3`) {
			t.Fatalf("iter %d: post-revocation queued frame leaked into response body: %q", iter, body)
		}
	}
}

func TestHubRegisterRevokeHookFiresOnOpRevokeAndStaleEpoch(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "secret-revoke-hooks")

	devHit := make(chan struct{}, 1)
	tokHit := make(chan struct{}, 1)
	otherHit := make(chan struct{}, 1)

	unregDev := hub.RegisterRevokeHook("dev-a", "hash-a", 1, func() { devHit <- struct{}{} })
	defer unregDev()
	unregTok := hub.RegisterRevokeHook("dev-b", "hash-b", 1, func() { tokHit <- struct{}{} })
	defer unregTok()
	unregOther := hub.RegisterRevokeHook("dev-c", "hash-c", 1, func() { otherHit <- struct{}{} })
	defer unregOther()

	// 1. Device-scoped revoke fires only dev-a.
	revDev, _ := json.Marshal(RevokePayload{Scope: "device", DeviceID: "dev-a", RevocationEpoch: 2})
	if err := WriteFrame(conn, &Frame{Opcode: OpRevoke, Payload: revDev}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-devHit:
	case <-time.After(2 * time.Second):
		t.Fatal("device revoke hook did not fire")
	}

	// 2. Token-scoped revoke fires only hash-b.
	revTok, _ := json.Marshal(RevokePayload{Scope: "token", TokenHash: "hash-b", RevocationEpoch: 3})
	if err := WriteFrame(conn, &Frame{Opcode: OpRevoke, Payload: revTok}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-tokHit:
	case <-time.After(2 * time.Second):
		t.Fatal("token revoke hook did not fire")
	}
	select {
	case <-otherHit:
		t.Fatal("unrelated device revoke hook fired prematurely")
	case <-time.After(30 * time.Millisecond):
	}

	// 3. Stale revocationEpoch triggers immediate synchronous cancellation.
	staleCalled := false
	hub.RegisterRevokeHook("dev-stale", "hash-stale", 2, func() { staleCalled = true })
	if !staleCalled {
		t.Fatal("RegisterRevokeHook with stale epoch (< 3) must invoke cancel immediately")
	}

	// 4. all_devices revoke fires remaining dev-c hook.
	revAll, _ := json.Marshal(RevokePayload{Scope: "all_devices", RevocationEpoch: 4})
	if err := WriteFrame(conn, &Frame{Opcode: OpRevoke, Payload: revAll}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-otherHit:
	case <-time.After(2 * time.Second):
		t.Fatal("all_devices revoke hook did not fire")
	}
}

func TestHubColdOpenStartupBurstAndDeferredDemandNoQueueGap(t *testing.T) {
	if SubscriberBufSize < 1024 {
		t.Fatalf("SubscriberBufSize = %d, want >= 1024 to absorb log mirror bursts without queue_gap", SubscriberBufSize)
	}

	hub, conn, reader := startTestHubAndBusClient(t, "cold-burst-token")

	const topic = "log:antigravity:cold-burst:slim"

	// Block on the first InitialFrames write so we can verify both:
	// 1. OP_DEMAND does not fire before InitialFrames flushes.
	// 2. Redundant publishes (seq <= AfterSeq) arriving during InitialFrames do
	//    not fill sub.queue or trigger queue_gap, and live frames > AfterSeq arrive cleanly.
	writer := newBlockingResponseWriter(1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(writer, httptest.NewRequest(http.MethodGet, "/session-events-v2", nil).WithContext(ctx), &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-cold", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 10, CountsForKeepAwake: true},
			InitialFrames: []string{"event: hello\ndata: {\"last_seq\":250,\"generation\":1}\n\n"},
			Subscriptions: []SubscriptionSpec{{
				Topic:              topic,
				Kind:               "ordered_ring",
				ExpectedGeneration: 1,
				AfterSeq:           250,
			}},
		})
	}()

	select {
	case <-writer.blockedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("writer never blocked on InitialFrames")
	}

	// OP_DEMAND must wait until InitialFrames finishes flushing.
	_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if f, err := ReadFrame(reader); err == nil {
		t.Fatalf("expected OP_DEMAND to wait until after InitialFrames flush, got opcode=0x%02x topic=%q", f.Opcode, f.Topic)
	}

	// Simulate Python mirroring a large burst covering already-sent seq 1..250 plus
	// 300 brand-new frames seq 251..550 while InitialFrames is still flushing.
	for seq := uint64(1); seq <= 550; seq++ {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        seq,
			Topic:      topic,
			Payload:    []byte(fmt.Sprintf("event: session_event\ndata: {\"seq\":%d}\n\n", seq)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(40 * time.Millisecond)

	// Unblock InitialFrames; OP_DEMAND should now fire and all 300 live frames arrive with 0 evictions.
	close(writer.releaseCh)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	demandFrame, err := ReadFrame(reader)
	if err != nil {
		t.Fatalf("expected OP_DEMAND after InitialFrames flush: %v", err)
	}
	if demandFrame.Opcode != OpDemand || demandFrame.Topic != topic {
		t.Fatalf("unexpected demand frame: opcode=0x%02x topic=%q", demandFrame.Opcode, demandFrame.Topic)
	}

	// Also prove OpResetTopic disables startup AfterSeq dedup so seq 1 of gen 2 is delivered.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpResetTopic,
		Flags:      FlagPreformattedSSE,
		Generation: 2,
		Seq:        0,
		Topic:      topic,
		Payload:    []byte("event: log_reset\ndata: {\"generation\":2}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE | FlagTerminal,
		Generation: 2,
		Seq:        1,
		Topic:      topic,
		Payload:    []byte("event: session_event\ndata: {\"generation\":2,\"seq\":1}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}

	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("ServeStream status = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeStream did not exit on terminal gen-2 frame")
	}

	body := writer.BodyString()
	if strings.Contains(body, "queue_gap") {
		t.Fatalf("unexpected queue_gap eviction on startup burst: stats=%+v", hub.Stats())
	}
	if got := hub.Stats().QueueGapEvictions; got != 0 {
		t.Fatalf("QueueGapEvictions = %d, want 0", got)
	}
	if strings.Contains(body, `"seq":250`) {
		t.Fatalf("redundant startup frame seq=250 should have been deduplicated: %q", body)
	}
	if !strings.Contains(body, `"seq":251`) || !strings.Contains(body, `"seq":550`) {
		t.Fatalf("missing expected live frames 251..550 in stream output")
	}
	if !strings.Contains(body, `"generation":2,"seq":1`) {
		t.Fatalf("missing gen-2 seq=1 after OpResetTopic: %q", body)
	}
}

func TestHubCatalogSparseRevisionsDoNotEvictLiveSubscribersWhileResetStillFailsClosed(t *testing.T) {
	hub, conn, _ := startTestHubAndBusClient(t, "catalog-sparse-token")

	const liveTopic = "catalog:live"

	// 1. Live subscriber receives sparse monotonic revisions (projected from global catalog_revision)
	//    without triggering queue_gap eviction; duplicate/out-of-order seqs are still rejected.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := newBlockingResponseWriter(0)
	done := make(chan int, 1)
	go func() {
		done <- hub.ServeStream(rec, httptest.NewRequest(http.MethodGet, "/device-events?scope=live", nil).WithContext(ctx), &StreamPlan{
			Mode:          "stream",
			AuthBinding:   AuthBinding{DeviceID: "dev-cat-live", RevocationEpoch: 1},
			Lifecycle:     LifecycleSpec{MaxDurationSeconds: 15, KeepaliveSeconds: 10, SilentControlFrames: true},
			InitialFrames: []string{"event: hello\ndata: {\"catalog_revision\":1797189030942100}\n\n"},
			Subscriptions: []SubscriptionSpec{{
				Topic:              liveTopic,
				Kind:               "ordered_ring",
				ExpectedGeneration: 1,
				AfterSeq:           1797189030942100,
			}},
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if hub.Stats().ActiveSubscribers == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if hub.Stats().ActiveSubscribers != 1 {
		t.Fatal("catalog:live subscriber did not register")
	}

	sparseRevs := []uint64{1797189030942103, 1797189030942122, 1797189030942128}
	for _, rev := range sparseRevs {
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        rev,
			Topic:      liveTopic,
			Payload:    []byte(fmt.Sprintf("event: session.updated\ndata: {\"catalog_revision\":%d}\n\n", rev)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Duplicate/older seq must still be rejected without evicting the subscriber.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 1,
		Seq:        1797189030942122,
		Topic:      liveTopic,
		Payload:    []byte("event: session.updated\ndata: {\"catalog_revision\":1797189030942122,\"dup\":true}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.BodyString(), `"catalog_revision":1797189030942128`) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	body := rec.BodyString()
	for _, rev := range sparseRevs {
		needle := fmt.Sprintf(`"catalog_revision":%d`, rev)
		if !strings.Contains(body, needle) {
			t.Fatalf("missing sparse catalog revision %d in live stream: %q", rev, body)
		}
	}
	if strings.Contains(body, `"dup":true`) {
		t.Fatalf("duplicate catalog revision leaked into stream: %q", body)
	}
	if got := hub.Stats().QueueGapEvictions; got != 0 {
		t.Fatalf("QueueGapEvictions = %d after sparse catalog revisions, want 0", got)
	}
	if b, ok := hub.RingBounds([]string{liveTopic})[liveTopic]; !ok || b.OldestSeq != 1797189030942103 || b.LatestSeq != 1797189030942128 {
		t.Fatalf("unexpected catalog:live ring bounds: ok=%v bound=%+v", ok, b)
	}

	// 2. Empty-payload OpResetTopic (real bus drop) must STILL evict the live ordered subscriber.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpResetTopic,
		Generation: 1,
		Topic:      liveTopic,
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Fatalf("ServeStream status after reset = %d, want 200", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("catalog:live subscriber was not evicted on empty-payload OpResetTopic")
	}
	if got := hub.Stats().QueueGapEvictions; got != 1 {
		t.Fatalf("QueueGapEvictions = %d after OpResetTopic, want 1", got)
	}

	// 3. Post-reset sparse publish leaves ringEvicted=true, so a stale AfterSeq behind OldestSeq+1 fails closed.
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE,
		Generation: 1,
		Seq:        1797189030942150,
		Topic:      liveTopic,
		Payload:    []byte("event: session.updated\ndata: {\"catalog_revision\":1797189030942150}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b := hub.RingBounds([]string{liveTopic})[liveTopic]; b.LatestSeq == 1797189030942150 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	postResetRec := httptest.NewRecorder()
	code := hub.ServeStream(postResetRec, httptest.NewRequest(http.MethodGet, "/device-events?scope=live", nil), &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-cat-postreset", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              liveTopic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           1797189030942128,
		}},
	})
	if code != http.StatusOK || !strings.Contains(postResetRec.Body.String(), "queue_gap") {
		t.Fatalf("post-reset stale AfterSeq should fail closed with queue_gap, got code=%d body=%q", code, postResetRec.Body.String())
	}

	// 4. Cold-open 1ms race on a fresh sparse topic (never reset/evicted): sparse rev=115 arrives
	//    while client opened at AfterSeq=100; must deliver rev=115 via catchup instead of lapping.
	const coldCatTopic = "catalog:all"
	if err := WriteFrame(conn, &Frame{
		Opcode:     OpPublish,
		Flags:      FlagReplayable | FlagPreformattedSSE | FlagTerminal,
		Generation: 1,
		Seq:        115,
		Topic:      coldCatTopic,
		Payload:    []byte("event: session.updated\ndata: {\"catalog_revision\":115}\n\n"),
	}); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if b := hub.RingBounds([]string{coldCatTopic})[coldCatTopic]; b.LatestSeq == 115 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	coldRec := httptest.NewRecorder()
	code = hub.ServeStream(coldRec, httptest.NewRequest(http.MethodGet, "/device-events?scope=all", nil), &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-cat-cold", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {\"catalog_revision\":100}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              coldCatTopic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           100,
		}},
	})
	if code != http.StatusOK || !strings.Contains(coldRec.Body.String(), `"catalog_revision":115`) || strings.Contains(coldRec.Body.String(), "queue_gap") {
		t.Fatalf("cold sparse catchup should deliver rev=115 without queue_gap, got code=%d body=%q", code, coldRec.Body.String())
	}

	// 5. Ring wraparound on a sparse catalog topic sets ringEvicted=true so stale AfterSeq fails closed.
	for i := 1; i <= CatalogRingSlots+5; i++ {
		rev := uint64(200 + i*10)
		if err := WriteFrame(conn, &Frame{
			Opcode:     OpPublish,
			Flags:      FlagReplayable | FlagPreformattedSSE,
			Generation: 1,
			Seq:        rev,
			Topic:      coldCatTopic,
			Payload:    []byte(fmt.Sprintf("event: session.updated\ndata: {\"catalog_revision\":%d}\n\n", rev)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	wantLatest := uint64(200 + (CatalogRingSlots+5)*10)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b := hub.RingBounds([]string{coldCatTopic})[coldCatTopic]; b.LatestSeq == wantLatest {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	lappedRec := httptest.NewRecorder()
	code = hub.ServeStream(lappedRec, httptest.NewRequest(http.MethodGet, "/device-events?scope=all", nil), &StreamPlan{
		Mode:          "stream",
		AuthBinding:   AuthBinding{DeviceID: "dev-cat-lapped", RevocationEpoch: 1},
		Lifecycle:     LifecycleSpec{MaxDurationSeconds: 10, KeepaliveSeconds: 5},
		InitialFrames: []string{"event: hello\ndata: {}\n\n"},
		Subscriptions: []SubscriptionSpec{{
			Topic:              coldCatTopic,
			Kind:               "ordered_ring",
			ExpectedGeneration: 1,
			AfterSeq:           210,
		}},
	})
	if code != http.StatusOK || !strings.Contains(lappedRec.Body.String(), "queue_gap") {
		t.Fatalf("evicted sparse catalog ring should fail closed with queue_gap, got code=%d body=%q", code, lappedRec.Body.String())
	}
}
