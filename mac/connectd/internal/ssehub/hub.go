package ssehub

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	helloReadTimeout     = 5 * time.Second
	clientWriteDeadline  = 15 * time.Second
	coldTopicGraceTTL    = 30 * time.Second
	defaultLogRateLimit  = 5 * time.Second
	defaultGapFrame      = "event: error\ndata: {\"reason\":\"queue_gap\",\"retryable\":true}\n\n"
	restartFrame         = "event: error\ndata: {\"reason\":\"daemon_restarting\",\"retryable\":true}\n\n"
	defaultKeepalive     = "event: keepalive\ndata: {}\n\n"
	defaultDoneFrame     = "event: done\ndata: {}\n\n"
)

// HubStats is a bounded, lock-safe telemetry snapshot of the Go SSE hub and
// direct pty-broker splice multiplexer, exposed on connectd /status.
type HubStats struct {
	BusConnected           bool   `json:"bus_connected"`
	ActiveSubscribers      int    `json:"active_subscribers"`
	ActiveTopics           int    `json:"active_topics"`
	KeepAwakeStreams       int    `json:"keep_awake_streams"`
	LatestDropped          uint64 `json:"latest_dropped"`
	QueueGapEvictions      uint64 `json:"queue_gap_evictions"`
	LeaseEvictions         uint64 `json:"lease_evictions"`
	BusConnects            uint64 `json:"bus_connects"`
	BusDisconnects         uint64 `json:"bus_disconnects"`
	BusAuthFailures        uint64 `json:"bus_auth_failures"`
	BrokerWatcherOverflows uint64 `json:"broker_watcher_overflows"`
	BrokerReconnects       uint64 `json:"broker_reconnects"`
}

type rateLimitedLog struct {
	interval   time.Duration
	lastNS     atomic.Int64
	suppressed atomic.Uint64
}

func newRateLimitedLog(interval time.Duration) rateLimitedLog {
	if interval <= 0 {
		interval = defaultLogRateLimit
	}
	return rateLimitedLog{interval: interval}
}

func (r *rateLimitedLog) logf(format string, args ...any) {
	if r == nil {
		return
	}
	interval := r.interval
	if interval <= 0 {
		interval = defaultLogRateLimit
	}
	now := time.Now().UnixNano()
	prev := r.lastNS.Load()
	if prev != 0 && now-prev < int64(interval) {
		r.suppressed.Add(1)
		return
	}
	if !r.lastNS.CompareAndSwap(prev, now) {
		r.suppressed.Add(1)
		return
	}
	sup := r.suppressed.Swap(0)
	if sup > 0 {
		log.Printf(format+" (suppressed=%d)", append(args, sup)...)
		return
	}
	log.Printf(format, args...)
}

func topicAllowsSparseSeq(topic string) bool {
	return strings.HasPrefix(topic, "catalog:")
}

type topicState struct {
	name        string
	generation  uint64
	ringCap     int
	sparseSeq   bool
	ringEvicted bool
	ring        []*Frame
	latest      *Frame
	subs        map[*subscriber]struct{}
	coldSince   time.Time
}

func newTopicState(name string) *topicState {
	capSize := DefaultRingSlots
	sparse := topicAllowsSparseSeq(name)
	if sparse {
		capSize = CatalogRingSlots
	}
	return &topicState{
		name:      name,
		ringCap:   capSize,
		sparseSeq: sparse,
		subs:      make(map[*subscriber]struct{}),
	}
}

type ringAppendOutcome uint8

const (
	ringAppended ringAppendOutcome = iota
	ringRejectedDuplicate
	ringGapReset
)

func (t *topicState) appendRing(f *Frame) ringAppendOutcome {
	if f.Seq == 0 {
		return ringAppended
	}
	if f.Generation != 0 && f.Generation != t.generation {
		t.generation = f.Generation
		t.ring = t.ring[:0]
		t.ringEvicted = false
	}
	if len(t.ring) > 0 {
		prev := t.ring[len(t.ring)-1]
		if f.Seq > 0 && prev.Seq > 0 {
			if f.Seq <= prev.Seq {
				return ringRejectedDuplicate
			}
			if !t.sparseSeq && f.Seq > prev.Seq+1 {
				// Non-contiguous hole detected: reset ring to [f] so no hole
				// is ever silently advertised or served by bound()/ServeStream.
				t.ring = append(t.ring[:0], f)
				return ringGapReset
			}
		}
	}
	if len(t.ring) >= t.ringCap {
		// Drop oldest frame; ringCap <= 300 so copy is < 2.4 KiB of pointers.
		t.ringEvicted = true
		copy(t.ring, t.ring[1:])
		t.ring[len(t.ring)-1] = f
		return ringAppended
	}
	t.ring = append(t.ring, f)
	return ringAppended
}

func (t *topicState) bound() (RingBound, bool) {
	if len(t.ring) == 0 {
		return RingBound{}, false
	}
	first := t.ring[0].Seq
	last := t.ring[len(t.ring)-1].Seq
	if first == 0 || last < first {
		return RingBound{}, false
	}
	if !t.sparseSeq && uint64(len(t.ring)) != last-first+1 {
		return RingBound{}, false
	}
	return RingBound{
		Generation: t.generation,
		OldestSeq:  first,
		LatestSeq:  last,
	}, true
}

type subscriber struct {
	hub                *Hub
	id                 uint64
	deviceID           string
	tokenHash          string
	leaseBucket        string
	countsForKeepAwake bool
	silentControl      bool
	gapFrame           []byte
	topics             []string
	orderedTopics      map[string]bool
	// Immutable after construction in ServeStream; used by enqueue to skip
	// redundant startup publishes already covered by InitialFrames.
	initialAfterSeq    map[string]uint64
	initialExpectedGen map[string]uint64
	sawReset           atomic.Bool

	queue      chan *Frame
	closeMu    sync.Mutex
	closed     bool
	closedFlag atomic.Bool
	closeCh    chan struct{}
	closeMsg   []byte
}

func (s *subscriber) terminate(finalFrame []byte) bool {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return false
	}
	s.closed = true
	s.closedFlag.Store(true)
	if !s.silentControl {
		s.closeMsg = finalFrame
	}
	close(s.closeCh)
	s.closeMu.Unlock()
	return true
}

func (s *subscriber) enqueue(f *Frame) {
	if s.closedFlag.Load() {
		return
	}
	if f.Opcode == OpPublish && f.Seq > 0 && !s.sawReset.Load() {
		if minSeq := s.initialAfterSeq[f.Topic]; minSeq > 0 && f.Seq <= minSeq {
			if expGen := s.initialExpectedGen[f.Topic]; expGen == 0 || f.Generation == 0 || f.Generation == expGen {
				return
			}
		}
	}
	if (f.Flags & FlagLatestOnly) != 0 {
		select {
		case <-s.closeCh:
			return
		case s.queue <- f:
			return
		default:
			// Drop stale frame and enqueue newest.
			droppedStale := false
			select {
			case <-s.closeCh:
				return
			case <-s.queue:
				droppedStale = true
			default:
			}
			select {
			case <-s.closeCh:
				return
			case s.queue <- f:
				if droppedStale && s.hub != nil {
					s.hub.latestDropped.Add(1)
				}
			default:
				if s.hub != nil {
					s.hub.latestDropped.Add(1)
				}
			}
		}
		return
	}
	select {
	case <-s.closeCh:
		return
	case s.queue <- f:
	default:
		if s.terminate(s.gapFrame) && s.hub != nil {
			total := s.hub.queueGapEvictions.Add(1)
			s.hub.slowConsumerLog.logf(
				"ssehub: evicted slow subscriber id=%d topic=%s reason=queue_gap total_evictions=%d",
				s.id, f.Topic, total,
			)
		}
	}
}

type revokeHook struct {
	deviceID  string
	tokenHash string
	cancel    func()
}

// Hub owns connectd-bus.sock, topic ring buffers, lease eviction, push
// revocation, and zero-copy SSE fan-out.
type Hub struct {
	socketPath string
	busToken   func() string

	ln     *net.UnixListener
	stopCh chan struct{}
	wg     sync.WaitGroup

	mu                sync.Mutex
	busConn           *net.UnixConn
	busHandshakeSeq   uint64
	busWriteMu        sync.Mutex
	instanceID      string
	revocationEpoch uint64
	topics            map[string]*topicState
	subscribers       map[*subscriber]struct{}
	subsDrainWake     chan struct{}
	revokeHooks       map[uint64]revokeHook
	nextRevokeHookID  atomic.Uint64
	leases            map[string][]*subscriber
	keepAwakeCount    int
	dirtyDemandTopics map[string]struct{}
	demandGlobalDirty bool
	demandWake        chan struct{}
	nextSubID         atomic.Uint64
	busConnected      atomic.Bool
	broker            *brokerMux

	latestDropped     atomic.Uint64
	queueGapEvictions atomic.Uint64
	leaseEvictions    atomic.Uint64
	busConnects       atomic.Uint64
	busDisconnects    atomic.Uint64
	busAuthFailures   atomic.Uint64

	busAuthLog       rateLimitedLog
	busDisconnectLog rateLimitedLog
	slowConsumerLog  rateLimitedLog
}

// NewHub binds an owner-only (0600) Unix socket for pairlingd bus traffic.
func NewHub(socketPath string, busToken func() string) (*Hub, error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil, errors.New("ssehub: socket path is required")
	}
	parent := filepath.Dir(socketPath)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("ssehub: refusing to overwrite non-socket %s", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, err
	}

	h := &Hub{
		socketPath:        socketPath,
		busToken:          busToken,
		ln:                ln,
		stopCh:            make(chan struct{}),
		topics:            make(map[string]*topicState),
		subscribers:       make(map[*subscriber]struct{}),
		subsDrainWake:     make(chan struct{}, 1),
		revokeHooks:       make(map[uint64]revokeHook),
		leases:            make(map[string][]*subscriber),
		dirtyDemandTopics: make(map[string]struct{}),
		demandWake:        make(chan struct{}, 1),
		busAuthLog:        newRateLimitedLog(defaultLogRateLimit),
		busDisconnectLog:  newRateLimitedLog(defaultLogRateLimit),
		slowConsumerLog:   newRateLimitedLog(defaultLogRateLimit),
	}
	h.wg.Add(3)
	go h.acceptLoop()
	go h.gcLoop()
	go h.demandLoop()
	return h, nil
}

func (h *Hub) SocketPath() string { return h.socketPath }

func (h *Hub) BusConnected() bool { return h.busConnected.Load() }

// Stats returns a bounded telemetry snapshot of live SSE hub state and counters.
func (h *Hub) Stats() HubStats {
	if h == nil {
		return HubStats{}
	}
	h.mu.Lock()
	activeSubs := len(h.subscribers)
	activeTopics := len(h.topics)
	keepAwake := h.keepAwakeCount
	broker := h.broker
	h.mu.Unlock()

	var brokerOverflows, brokerReconnects uint64
	if broker != nil {
		brokerOverflows = broker.watcherOverflows.Load()
		brokerReconnects = broker.reconnects.Load()
	}
	return HubStats{
		BusConnected:           h.busConnected.Load(),
		ActiveSubscribers:      activeSubs,
		ActiveTopics:           activeTopics,
		KeepAwakeStreams:       keepAwake,
		LatestDropped:          h.latestDropped.Load(),
		QueueGapEvictions:      h.queueGapEvictions.Load(),
		LeaseEvictions:         h.leaseEvictions.Load(),
		BusConnects:            h.busConnects.Load(),
		BusDisconnects:         h.busDisconnects.Load(),
		BusAuthFailures:        h.busAuthFailures.Load(),
		BrokerWatcherOverflows: brokerOverflows,
		BrokerReconnects:       brokerReconnects,
	}
}

// AttachBroker enables Phase 3 direct pty-broker.sock terminal splicing on
// this Hub. Safe to call once during startup before serving streams.
func (h *Hub) AttachBroker(socketPath string, tokenFn func() string) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return
	}
	h.mu.Lock()
	h.broker = newBrokerMux(socketPath, tokenFn, h.stopCh)
	h.mu.Unlock()
}

// BrokerConfigured reports whether direct pty-broker.sock splicing is enabled
// and a valid broker secret is currently loaded.
func (h *Hub) BrokerConfigured() bool {
	h.mu.Lock()
	b := h.broker
	h.mu.Unlock()
	return b != nil && b.socketPath != "" && b.token() != ""
}

func (h *Hub) Close() error {
	select {
	case <-h.stopCh:
		return nil
	default:
		close(h.stopCh)
	}
	_ = h.ln.Close()
	h.mu.Lock()
	conn := h.busConn
	h.busConn = nil
	h.busConnected.Store(false)
	subs := make([]*subscriber, 0, len(h.subscribers))
	for s := range h.subscribers {
		subs = append(subs, s)
	}
	hookCancels := make([]func(), 0, len(h.revokeHooks))
	for id, hk := range h.revokeHooks {
		hookCancels = append(hookCancels, hk.cancel)
		delete(h.revokeHooks, id)
	}
	h.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	for _, s := range subs {
		s.terminate([]byte(restartFrame))
	}
	for _, fn := range hookCancels {
		fn()
	}
	h.mu.Lock()
	broker := h.broker
	h.mu.Unlock()
	if broker != nil {
		broker.closeAll()
	}
	h.wg.Wait()
	// Give active SSE handlers a brief bounded window to flush restartFrame
	// before callers tear down HTTP servers or the tsnet listener.
	h.waitSubscribersDrained(250 * time.Millisecond)
	_ = os.Remove(h.socketPath)
	return nil
}

func (h *Hub) waitSubscribersDrained(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	h.mu.Lock()
	remaining := len(h.subscribers)
	h.mu.Unlock()
	if remaining == 0 {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return
		case <-h.subsDrainWake:
			h.mu.Lock()
			remaining = len(h.subscribers)
			h.mu.Unlock()
			if remaining == 0 {
				return
			}
		}
	}
}

// RegisterRevokeHook registers a cancellation callback for a non-SSE stream
// (such as /screen-stream/ws) bound to deviceID/tokenHash. If revocationEpoch
// is already behind the hub's current epoch, cancel is invoked immediately.
func (h *Hub) RegisterRevokeHook(deviceID, tokenHash string, revocationEpoch uint64, cancel func()) func() {
	if h == nil || cancel == nil {
		return func() {}
	}
	deviceID = strings.TrimSpace(deviceID)
	tokenHash = strings.TrimSpace(tokenHash)
	h.mu.Lock()
	select {
	case <-h.stopCh:
		h.mu.Unlock()
		cancel()
		return func() {}
	default:
	}
	if revocationEpoch > 0 && h.revocationEpoch > 0 && revocationEpoch < h.revocationEpoch {
		h.mu.Unlock()
		cancel()
		return func() {}
	}
	id := h.nextRevokeHookID.Add(1)
	if h.revokeHooks == nil {
		h.revokeHooks = make(map[uint64]revokeHook)
	}
	h.revokeHooks[id] = revokeHook{
		deviceID:  deviceID,
		tokenHash: tokenHash,
		cancel:    cancel,
	}
	h.mu.Unlock()
	return func() {
		h.mu.Lock()
		delete(h.revokeHooks, id)
		h.mu.Unlock()
	}
}

func (h *Hub) acceptLoop() {
	defer h.wg.Done()
	for {
		conn, err := h.ln.AcceptUnix()
		if err != nil {
			select {
			case <-h.stopCh:
				return
			default:
				continue
			}
		}
		if !sameUIDPeer(conn) {
			total := h.busAuthFailures.Add(1)
			h.busAuthLog.logf("ssehub: rejected bus peer with mismatched UID (total_auth_failures=%d)", total)
			_ = conn.Close()
			continue
		}
		h.wg.Add(1)
		go func(c *net.UnixConn) {
			defer h.wg.Done()
			h.serveBusConn(c)
		}(conn)
	}
}

func (h *Hub) gcLoop() {
	defer h.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case now := <-ticker.C:
			h.mu.Lock()
			for name, t := range h.topics {
				if len(t.subs) == 0 && !t.coldSince.IsZero() && now.Sub(t.coldSince) >= coldTopicGraceTTL {
					delete(h.topics, name)
				}
			}
			h.mu.Unlock()
		}
	}
}

func (h *Hub) serveBusConn(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(helloReadTimeout))
	reader := bufio.NewReaderSize(conn, 64*1024)
	first, err := ReadFrame(reader)
	if err != nil || first.Opcode != OpHello {
		select {
		case <-h.stopCh:
		default:
			total := h.busAuthFailures.Add(1)
			var op uint8
			if first != nil {
				op = first.Opcode
			}
			h.busAuthLog.logf("ssehub: bus handshake failed before hello err=%v opcode=0x%02x total_auth_failures=%d", err, op, total)
		}
		return
	}
	var hello HelloPayload
	if err := json.Unmarshal(first.Payload, &hello); err != nil {
		total := h.busAuthFailures.Add(1)
		h.busAuthLog.logf("ssehub: bus handshake malformed hello JSON err=%v total_auth_failures=%d", err, total)
		return
	}
	expected := ""
	if h.busToken != nil {
		expected = strings.TrimSpace(h.busToken())
	}
	if expected == "" || subtle.ConstantTimeCompare([]byte(strings.TrimSpace(hello.Token)), []byte(expected)) != 1 {
		total := h.busAuthFailures.Add(1)
		h.busAuthLog.logf("ssehub: bus handshake auth rejected token_present=%t expected_configured=%t total_auth_failures=%d",
			strings.TrimSpace(hello.Token) != "", expected != "", total)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	h.mu.Lock()
	select {
	case <-h.stopCh:
		h.mu.Unlock()
		return
	default:
	}
	h.busHandshakeSeq++
	myHandshakeSeq := h.busHandshakeSeq
	oldConn := h.busConn
	// Clear busConn before terminating oldConn/staleSubs and before writing
	// OpHelloAck so demandLoop cannot race an OpDemand frame ahead of
	// OpHelloAck on the new socket.
	h.busConn = nil
	h.busConnected.Store(false)
	var staleSubs []*subscriber
	var staleHooks []func()
	newInstance := hello.InstanceID != "" && h.instanceID != "" && h.instanceID != hello.InstanceID
	if newInstance {
		h.topics = make(map[string]*topicState)
		h.dirtyDemandTopics = make(map[string]struct{})
		h.demandGlobalDirty = false
		staleSubs = make([]*subscriber, 0, len(h.subscribers))
		for s := range h.subscribers {
			staleSubs = append(staleSubs, s)
		}
		for id, hk := range h.revokeHooks {
			staleHooks = append(staleHooks, hk.cancel)
			delete(h.revokeHooks, id)
		}
		if hello.RevocationEpoch > 0 {
			h.revocationEpoch = hello.RevocationEpoch
		} else {
			h.revocationEpoch = 1
		}
	} else if hello.RevocationEpoch > h.revocationEpoch {
		h.revocationEpoch = hello.RevocationEpoch
	}
	if h.revocationEpoch == 0 {
		h.revocationEpoch = 1
	}
	h.instanceID = hello.InstanceID
	ackEpoch := h.revocationEpoch
	activeStreams := len(h.subscribers) - len(staleSubs)
	if activeStreams < 0 {
		activeStreams = 0
	}
	h.mu.Unlock()

	if oldConn != nil && oldConn != conn {
		_ = oldConn.Close()
	}
	for _, s := range staleSubs {
		s.terminate([]byte(restartFrame))
	}
	for _, fn := range staleHooks {
		fn()
	}

	ackBytes, _ := json.Marshal(HelloAckPayload{
		OK:              true,
		ConnectdPID:     os.Getpid(),
		ActiveStreams:   activeStreams,
		RevocationEpoch: ackEpoch,
	})
	if err := h.writeBusFrame(conn, &Frame{Opcode: OpHelloAck, Payload: ackBytes}); err != nil {
		h.busDisconnectLog.logf("ssehub: bus handshake write ack failed: %v", err)
		return
	}

	h.mu.Lock()
	select {
	case <-h.stopCh:
		h.mu.Unlock()
		return
	default:
	}
	if h.busHandshakeSeq != myHandshakeSeq {
		// A newer bus connection superseded this one during handshake.
		h.mu.Unlock()
		return
	}
	h.busConn = conn
	h.busConnected.Store(true)
	h.busConnects.Add(1)
	// Publish post-handshake demand AFTER OpHelloAck is on the wire so
	// demandLoop can never outrun the handshake.
	for name, t := range h.topics {
		if len(t.subs) > 0 {
			h.dirtyDemandTopics[name] = struct{}{}
		}
	}
	if len(h.subscribers) > 0 || h.keepAwakeCount > 0 || len(h.dirtyDemandTopics) > 0 || h.demandGlobalDirty {
		h.demandGlobalDirty = true
		select {
		case h.demandWake <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()

	var readErr error
	defer func() {
		// EOF on the active bus socket means pairlingd restarted or exited.
		// Close every live stream cleanly so clients reconnect after /readyz.
		h.mu.Lock()
		isCurrent := h.busConn == conn
		var toClose []*subscriber
		if isCurrent {
			h.busConn = nil
			h.busConnected.Store(false)
			toClose = make([]*subscriber, 0, len(h.subscribers))
			for s := range h.subscribers {
				toClose = append(toClose, s)
			}
		}
		h.mu.Unlock()

		if isCurrent {
			disconnects := h.busDisconnects.Add(1)
			select {
			case <-h.stopCh:
			default:
				h.busDisconnectLog.logf("ssehub: bus disconnected err=%v closed_streams=%d total_disconnects=%d",
					readErr, len(toClose), disconnects)
			}
		}

		for _, s := range toClose {
			s.terminate([]byte(restartFrame))
		}
	}()

	for {
		frame, rerr := ReadFrame(reader)
		if rerr != nil {
			readErr = rerr
			break
		}
		h.handleBusFrame(conn, frame)
	}
}

func (h *Hub) writeBusFrame(conn *net.UnixConn, frame *Frame) error {
	h.busWriteMu.Lock()
	defer h.busWriteMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	return WriteFrame(conn, frame)
}

func (h *Hub) handleBusFrame(conn *net.UnixConn, frame *Frame) {
	switch frame.Opcode {
	case OpPing:
		_ = h.writeBusFrame(conn, &Frame{Opcode: OpPong, Payload: frame.Payload})
	case OpPublish:
		h.publishFrame(frame)
	case OpResetTopic:
		h.resetTopic(frame)
	case OpRevoke:
		var req RevokePayload
		if json.Unmarshal(frame.Payload, &req) == nil {
			h.revoke(req)
		}
	}
}

func (h *Hub) publishFrame(frame *Frame) {
	if frame.Topic == "" {
		return
	}
	h.mu.Lock()
	t := h.topics[frame.Topic]
	if t == nil {
		t = newTopicState(frame.Topic)
		t.generation = frame.Generation
		h.topics[frame.Topic] = t
	}
	if len(t.subs) == 0 {
		t.coldSince = time.Now()
	}
	ringOutcome := ringAppended
	if (frame.Flags & FlagReplayable) != 0 {
		ringOutcome = t.appendRing(frame)
		if ringOutcome == ringRejectedDuplicate {
			h.mu.Unlock()
			return
		}
	}
	if (frame.Flags & FlagLatestOnly) != 0 {
		t.latest = frame
	}
	var gapSubs []*subscriber
	subs := make([]*subscriber, 0, len(t.subs))
	for s := range t.subs {
		if ringOutcome == ringGapReset && s.orderedTopics[frame.Topic] {
			gapSubs = append(gapSubs, s)
			continue
		}
		subs = append(subs, s)
	}
	h.mu.Unlock()

	for _, s := range gapSubs {
		if s.terminate(s.gapFrame) {
			total := h.queueGapEvictions.Add(1)
			h.slowConsumerLog.logf(
				"ssehub: evicted ordered subscriber on seq gap id=%d topic=%s seq=%d total_evictions=%d",
				s.id, frame.Topic, frame.Seq, total,
			)
		}
	}
	for _, s := range subs {
		s.enqueue(frame)
	}
}

func (h *Hub) resetTopic(frame *Frame) {
	if frame.Topic == "" {
		return
	}
	h.mu.Lock()
	t := h.topics[frame.Topic]
	if t == nil {
		t = newTopicState(frame.Topic)
		h.topics[frame.Topic] = t
	}
	t.generation = frame.Generation
	t.ring = t.ring[:0]
	t.ringEvicted = len(frame.Payload) == 0
	t.latest = nil
	subs := make([]*subscriber, 0, len(t.subs))
	for s := range t.subs {
		subs = append(subs, s)
	}
	h.mu.Unlock()

	for _, s := range subs {
		s.sawReset.Store(true)
	}
	if len(frame.Payload) > 0 {
		for _, s := range subs {
			s.enqueue(frame)
		}
		return
	}
	// Empty-payload OpResetTopic signals ring invalidation (e.g., bus drop or
	// overflow): close live ordered subscribers with gapFrame so no hole is
	// ever silently bridged across the reset.
	for _, s := range subs {
		if s.orderedTopics[frame.Topic] {
			if s.terminate(s.gapFrame) {
				total := h.queueGapEvictions.Add(1)
				h.slowConsumerLog.logf(
					"ssehub: evicted ordered subscriber on topic reset id=%d topic=%s total_evictions=%d",
					s.id, frame.Topic, total,
				)
			}
		}
	}
}

func (h *Hub) revoke(req RevokePayload) {
	h.mu.Lock()
	if req.RevocationEpoch > h.revocationEpoch {
		h.revocationEpoch = req.RevocationEpoch
	}
	var victims []*subscriber
	for s := range h.subscribers {
		switch req.Scope {
		case "all", "all_devices":
			victims = append(victims, s)
		case "device":
			if req.DeviceID != "" && s.deviceID == req.DeviceID {
				victims = append(victims, s)
			}
		case "token":
			if req.TokenHash != "" && s.tokenHash == req.TokenHash {
				victims = append(victims, s)
			}
		}
	}
	var hookCancels []func()
	for id, hk := range h.revokeHooks {
		matched := false
		switch req.Scope {
		case "all", "all_devices":
			matched = true
		case "device":
			matched = req.DeviceID != "" && hk.deviceID == req.DeviceID
		case "token":
			matched = req.TokenHash != "" && hk.tokenHash == req.TokenHash
		}
		if matched {
			hookCancels = append(hookCancels, hk.cancel)
			delete(h.revokeHooks, id)
		}
	}
	h.mu.Unlock()

	for _, s := range victims {
		s.terminate(nil)
	}
	for _, fn := range hookCancels {
		fn()
	}
}

// RingBounds snapshots the current ring bounds for the given topics (or all
// populated topics when topics is empty).
func (h *Hub) RingBounds(topics []string) map[string]RingBound {
	out := make(map[string]RingBound)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(topics) == 0 {
		for name, t := range h.topics {
			if b, ok := t.bound(); ok {
				out[name] = b
			}
		}
		return out
	}
	for _, name := range topics {
		if t := h.topics[name]; t != nil {
			if b, ok := t.bound(); ok {
				out[name] = b
			}
		}
	}
	return out
}

func (h *Hub) signalDemandLocked(topic string) {
	if topic != "" {
		h.dirtyDemandTopics[topic] = struct{}{}
	} else {
		h.demandGlobalDirty = true
	}
	select {
	case h.demandWake <- struct{}{}:
	default:
	}
}

func (h *Hub) demandLoop() {
	defer h.wg.Done()
	for {
		select {
		case <-h.stopCh:
			return
		case <-h.demandWake:
			h.flushDemandNotices()
		}
	}
}

func (h *Hub) flushDemandNotices() {
	h.mu.Lock()
	conn := h.busConn
	if conn == nil || (len(h.dirtyDemandTopics) == 0 && !h.demandGlobalDirty) {
		h.dirtyDemandTopics = make(map[string]struct{})
		h.demandGlobalDirty = false
		h.mu.Unlock()
		return
	}
	total := len(h.subscribers)
	keepAwake := h.keepAwakeCount
	notices := make([]demandNotice, 0, len(h.dirtyDemandTopics)+1)
	for topic := range h.dirtyDemandTopics {
		subs := 0
		if t := h.topics[topic]; t != nil {
			subs = len(t.subs)
		}
		notices = append(notices, demandNotice{
			topic:     topic,
			subs:      subs,
			total:     total,
			keepAwake: keepAwake,
		})
	}
	if len(notices) == 0 && h.demandGlobalDirty {
		notices = append(notices, demandNotice{
			topic:     "",
			subs:      0,
			total:     total,
			keepAwake: keepAwake,
		})
	}
	h.dirtyDemandTopics = make(map[string]struct{})
	h.demandGlobalDirty = false
	h.mu.Unlock()

	for _, n := range notices {
		payload, _ := json.Marshal(DemandPayload{
			Subscribers:      n.subs,
			TotalLiveStreams: n.total,
			KeepAwakeStreams: n.keepAwake,
		})
		_ = h.writeBusFrame(conn, &Frame{
			Opcode:  OpDemand,
			Topic:   n.topic,
			Payload: payload,
		})
	}
}

type demandNotice struct {
	topic     string
	subs      int
	total     int
	keepAwake int
}

// ServeStream executes one StreamPlan returned by Python's /internal/stream-open:
// applies lease eviction, writes initial_frames, splices buffered ring frames
// race-freely, and streams live frames until disconnect/revocation/max-duration.
func (h *Hub) ServeStream(w http.ResponseWriter, r *http.Request, plan *StreamPlan) int {
	silentControl := plan.Lifecycle.SilentControlFrames
	gapFrame := plan.Lifecycle.GapFrame
	if gapFrame == "" && !silentControl {
		gapFrame = defaultGapFrame
	}
	keepaliveFrame := plan.Lifecycle.KeepaliveFrame
	if keepaliveFrame == "" {
		keepaliveFrame = defaultKeepalive
	}
	doneFrame := plan.Lifecycle.DoneFrame
	if doneFrame == "" && !silentControl {
		doneFrame = defaultDoneFrame
	}
	keepaliveSec := plan.Lifecycle.KeepaliveSeconds
	if keepaliveSec <= 0 {
		keepaliveSec = 20
	}
	maxDurSec := plan.Lifecycle.MaxDurationSeconds
	if maxDurSec <= 0 {
		maxDurSec = 600
	}

	initialAfterSeq := make(map[string]uint64, len(plan.Subscriptions))
	initialExpectedGen := make(map[string]uint64, len(plan.Subscriptions))
	for _, spec := range plan.Subscriptions {
		if spec.Topic == "" || spec.Kind != "ordered_ring" {
			continue
		}
		if spec.AfterSeq > 0 {
			initialAfterSeq[spec.Topic] = spec.AfterSeq
		}
		if spec.ExpectedGeneration > 0 {
			initialExpectedGen[spec.Topic] = spec.ExpectedGeneration
		}
	}

	sub := &subscriber{
		hub:                h,
		id:                 h.nextSubID.Add(1),
		deviceID:           plan.AuthBinding.DeviceID,
		tokenHash:          plan.AuthBinding.TokenHash,
		countsForKeepAwake: plan.Lifecycle.CountsForKeepAwake,
		silentControl:      silentControl,
		gapFrame:           []byte(gapFrame),
		orderedTopics:      make(map[string]bool, len(plan.Subscriptions)),
		initialAfterSeq:    initialAfterSeq,
		initialExpectedGen: initialExpectedGen,
		queue:              make(chan *Frame, SubscriberBufSize),
		closeCh:            make(chan struct{}),
	}
	if plan.Lease != nil {
		sub.leaseBucket = plan.Lease.Bucket
	}

	var catchup []*Frame
	lappedBeforeStart := false
	var evicted []*subscriber
	lastSentSeq := make(map[string]uint64, len(plan.Subscriptions))
	expectedGen := make(map[string]uint64, len(plan.Subscriptions))

	h.mu.Lock()
	if !h.busConnected.Load() || (plan.AuthBinding.RevocationEpoch > 0 && plan.AuthBinding.RevocationEpoch < h.revocationEpoch) {
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"ok":false,"error":{"code":"stream_revoked","message":"Session stream authorization expired"}}`))
		return http.StatusUnauthorized
	}

	h.subscribers[sub] = struct{}{}
	if sub.countsForKeepAwake {
		h.keepAwakeCount++
	}
	if plan.Lease != nil && plan.Lease.Bucket != "" && plan.Lease.MaxPerBucket > 0 {
		list := append(h.leases[plan.Lease.Bucket], sub)
		for len(list) > plan.Lease.MaxPerBucket {
			evicted = append(evicted, list[0])
			list = list[1:]
		}
		h.leases[plan.Lease.Bucket] = list
	}

	var demandTopics []string
	for _, spec := range plan.Subscriptions {
		if spec.Topic == "" {
			continue
		}
		t := h.topics[spec.Topic]
		if t == nil {
			t = newTopicState(spec.Topic)
			t.generation = spec.ExpectedGeneration
			h.topics[spec.Topic] = t
		}
		prevSubs := len(t.subs)
		t.subs[sub] = struct{}{}
		t.coldSince = time.Time{}
		sub.topics = append(sub.topics, spec.Topic)
		lastSentSeq[spec.Topic] = spec.AfterSeq
		expectedGen[spec.Topic] = spec.ExpectedGeneration
		if prevSubs == 0 {
			demandTopics = append(demandTopics, spec.Topic)
		}

		switch spec.Kind {
		case "ordered_ring":
			sub.orderedTopics[spec.Topic] = true
			if spec.ExpectedGeneration > 0 && t.generation > 0 && t.generation != spec.ExpectedGeneration {
				// Generation reset raced /internal/stream-open: fail closed so
				// the client reconnects cleanly instead of mixing generations.
				lappedBeforeStart = true
			} else if len(t.ring) > 0 {
				b, contiguous := t.bound()
				if !contiguous {
					lappedBeforeStart = true
				} else if spec.AfterSeq > 0 && b.OldestSeq > spec.AfterSeq+1 && (!t.sparseSeq || t.ringEvicted) {
					lappedBeforeStart = true
				} else {
					for _, f := range t.ring {
						if f.Seq > spec.AfterSeq {
							catchup = append(catchup, f)
						}
					}
				}
			}
		case "latest_only":
			if t.latest != nil && t.latest.Seq > spec.AfterSeq {
				catchup = append(catchup, t.latest)
			}
		}
	}
	signalKeepAwake := len(demandTopics) == 0 && sub.countsForKeepAwake
	h.mu.Unlock()

	demandSignaled := false
	signalInitialDemand := func() {
		if demandSignaled {
			return
		}
		demandSignaled = true
		if len(demandTopics) == 0 && !signalKeepAwake {
			return
		}
		h.mu.Lock()
		for _, topic := range demandTopics {
			if t := h.topics[topic]; t != nil && len(t.subs) > 0 {
				h.signalDemandLocked(topic)
			}
		}
		if signalKeepAwake && len(h.subscribers) > 0 {
			h.signalDemandLocked("")
		}
		h.mu.Unlock()
	}

	defer func() {
		h.unregisterSubscriber(sub)
		// If this stream exited while flushing InitialFrames before signaling
		// demand, ensure any sibling subscriber that joined the same cold topic
		// still triggers OP_DEMAND.
		if !demandSignaled && len(demandTopics) > 0 {
			h.mu.Lock()
			for _, topic := range demandTopics {
				if t := h.topics[topic]; t != nil && len(t.subs) > 0 {
					h.signalDemandLocked(topic)
				}
			}
			h.mu.Unlock()
		}
	}()
	for _, old := range evicted {
		if old.terminate([]byte("event: superseded\ndata: {\"reason\":\"lease_evicted\"}\n\n")) {
			h.leaseEvictions.Add(1)
		}
	}

	for k, v := range plan.Headers {
		w.Header().Set(k, v)
	}
	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	}
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	rc := http.NewResponseController(w)
	writeFlush := func(payload []byte) error {
		if len(payload) == 0 {
			return nil
		}
		_ = rc.SetWriteDeadline(time.Now().Add(clientWriteDeadline))
		if _, err := w.Write(payload); err != nil {
			return err
		}
		return rc.Flush()
	}

	for _, initial := range plan.InitialFrames {
		if err := writeFlush([]byte(initial)); err != nil {
			return 499
		}
	}
	if plan.BrokerSplice != nil && plan.BrokerSplice.BrokerID != "" {
		signalInitialDemand()
		return h.serveBrokerSplice(r, sub, plan, writeFlush, keepaliveSec, maxDurSec, keepaliveFrame, doneFrame)
	}
	if lappedBeforeStart {
		_ = writeFlush([]byte(gapFrame))
		return http.StatusOK
	}
	ctxDone := r.Context().Done()
	flushCloseMsg := func() int {
		sub.closeMu.Lock()
		msg := sub.closeMsg
		sub.closeMu.Unlock()
		if len(msg) > 0 {
			_ = writeFlush(msg)
		}
		return http.StatusOK
	}

	for _, f := range catchup {
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			return flushCloseMsg()
		default:
		}
		if f.Seq > lastSentSeq[f.Topic] {
			lastSentSeq[f.Topic] = f.Seq
		}
		if err := writeFlush(f.Payload); err != nil {
			return 499
		}
		if (f.Flags & FlagTerminal) != 0 {
			return http.StatusOK
		}
	}
	// Signal cold-topic demand only after InitialFrames and catchup finish
	// flushing so Python's on-demand ingest burst cannot fill sub.queue before
	// this goroutine enters the live drain loop.
	signalInitialDemand()

	keepaliveTicker := time.NewTicker(time.Duration(keepaliveSec) * time.Second)
	defer keepaliveTicker.Stop()
	maxTimer := time.NewTimer(time.Duration(maxDurSec) * time.Second)
	defer maxTimer.Stop()

	for {
		// Priority check before selecting across data/timers so closed or
		// revoked subscribers never leak queued frames under burst load.
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			return flushCloseMsg()
		default:
		}

		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			return flushCloseMsg()
		case <-maxTimer.C:
			_ = writeFlush([]byte(doneFrame))
			return http.StatusOK
		case <-keepaliveTicker.C:
			if err := writeFlush([]byte(keepaliveFrame)); err != nil {
				return 499
			}
		case frame := <-sub.queue:
			// Guard after dequeue as well: if sub.closeCh closed concurrently
			// with this dequeue, flush closeMsg and exit without writing frame.
			select {
			case <-ctxDone:
				return 499
			case <-sub.closeCh:
				return flushCloseMsg()
			default:
			}
			if frame.Opcode == OpResetTopic {
				expectedGen[frame.Topic] = frame.Generation
				lastSentSeq[frame.Topic] = 0
			} else if frame.Opcode == OpPublish && frame.Seq > 0 {
				if exp := expectedGen[frame.Topic]; exp > 0 && frame.Generation > 0 && frame.Generation != exp {
					continue
				}
				if frame.Seq <= lastSentSeq[frame.Topic] {
					continue
				}
				if sub.orderedTopics[frame.Topic] && !topicAllowsSparseSeq(frame.Topic) && lastSentSeq[frame.Topic] > 0 && frame.Seq > lastSentSeq[frame.Topic]+1 {
					_ = writeFlush([]byte(gapFrame))
					return http.StatusOK
				}
				lastSentSeq[frame.Topic] = frame.Seq
			}
			if err := writeFlush(frame.Payload); err != nil {
				return 499
			}
			if (frame.Flags & FlagTerminal) != 0 {
				return http.StatusOK
			}
		}
	}
}

func (h *Hub) unregisterSubscriber(sub *subscriber) {
	h.mu.Lock()
	if _, ok := h.subscribers[sub]; !ok {
		h.mu.Unlock()
		return
	}
	delete(h.subscribers, sub)
	if sub.countsForKeepAwake && h.keepAwakeCount > 0 {
		h.keepAwakeCount--
	}
	if sub.leaseBucket != "" {
		list := h.leases[sub.leaseBucket]
		kept := list[:0]
		for _, item := range list {
			if item != sub {
				kept = append(kept, item)
			}
		}
		if len(kept) == 0 {
			delete(h.leases, sub.leaseBucket)
		} else {
			h.leases[sub.leaseBucket] = kept
		}
	}
	signaledTopic := false
	for _, topicName := range sub.topics {
		t := h.topics[topicName]
		if t == nil {
			continue
		}
		delete(t.subs, sub)
		if len(t.subs) == 0 {
			t.coldSince = time.Now()
			h.signalDemandLocked(topicName)
			signaledTopic = true
		}
	}
	if !signaledTopic && sub.countsForKeepAwake {
		h.signalDemandLocked("")
	}
	if len(h.subscribers) == 0 && h.subsDrainWake != nil {
		select {
		case h.subsDrainWake <- struct{}{}:
		default:
		}
	}
	h.mu.Unlock()
}
