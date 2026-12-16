package ssehub

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxBrokerRPCFrameBytes  = 16 * 1024 * 1024
	brokerDialTimeout       = 3 * time.Second
	brokerRPCTimeout        = 5 * time.Second
	brokerSubReadTimeout    = 35 * time.Second
	brokerIdleGraceTTL      = 15 * time.Second
	brokerRPCMaxIdleAge     = 40 * time.Second
	brokerRPCPoolMaxIdle    = 4
	surfaceCoalesceWindow   = 16 * time.Millisecond
	brokerFallbackInterval  = 500 * time.Millisecond
	brokerReexecGraceWindow = 5 * time.Second
	maxSSEEventBytes        = 64 * 1024
	maxTerminalChunkBytes   = 48 * 1024
	maxSurfaceDirectBytes   = 48 * 1024
	surfaceChunkBytes       = 32 * 1024
	maxSurfaceTransferBytes = 32 * 1024 * 1024
	watcherChannelCap       = 32
)

var (
	errBrokerNotConfigured = errors.New("ssehub: pty broker not configured")
	errBrokerFrameTooLarge = errors.New("ssehub: pty broker RPC frame exceeds limit")
	errBrokerSocketUnsafe  = errors.New("ssehub: pty broker socket failed owner/permission verification")
)

func verifyOwnedUnixSocketPath(socketPath string) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%w: not a unix socket", errBrokerSocketUnsafe)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: mode %o is too permissive", errBrokerSocketUnsafe, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%w: socket owner mismatch", errBrokerSocketUnsafe)
	}
	return nil
}

func dialVerifiedBrokerUnix(ctx context.Context, socketPath string) (*net.UnixConn, error) {
	if err := verifyOwnedUnixSocketPath(socketPath); err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: brokerDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, err
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok || !sameUIDPeer(unixConn) {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: peer uid mismatch", errBrokerSocketUnsafe)
	}
	return unixConn, nil
}

func writeBrokerRPCFrame(w io.Writer, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxBrokerRPCFrameBytes {
		return errBrokerFrameTooLarge
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func readBrokerRPCFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(hdr[:])
	if length == 0 || length > maxBrokerRPCFrameBytes {
		return nil, errBrokerFrameTooLarge
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type brokerNotice struct {
	rawOffset    int64
	startOffset  int64
	hasInline    bool
	inlineBytes  []byte
	gap          bool
	disconnected bool
}

type brokerWatcher struct {
	brokerID        string
	ch              chan brokerNotice
	overflow        atomic.Bool
	overflowCounter *atomic.Uint64
	overflowLog     *rateLimitedLog
}

func newBrokerWatcher(brokerID string, overflowCounter *atomic.Uint64, overflowLog *rateLimitedLog) *brokerWatcher {
	return &brokerWatcher{
		brokerID:        brokerID,
		ch:              make(chan brokerNotice, watcherChannelCap),
		overflowCounter: overflowCounter,
		overflowLog:     overflowLog,
	}
}

func (w *brokerWatcher) push(n brokerNotice) {
	select {
	case w.ch <- n:
		return
	default:
	}
	// Slow consumer: never stall subscribe_output. Mark overflow so the
	// stream performs a lossless raw_tail / delta_v2 catch-up on its next turn.
	w.overflow.Store(true)
	if w.overflowCounter != nil {
		total := w.overflowCounter.Add(1)
		if w.overflowLog != nil {
			w.overflowLog.logf("ssehub: broker watcher buffer overflow broker_id=%s total_overflows=%d", w.brokerID, total)
		}
	}
	select {
	case <-w.ch:
	default:
	}
	select {
	case w.ch <- brokerNotice{rawOffset: n.rawOffset, gap: true, disconnected: n.disconnected}:
	default:
	}
}

type surfaceDeltaKey struct {
	brokerID        string
	publicSessionID string
	sinceGen        uint64
	deltas          bool
}

type surfaceDeltaResult struct {
	found      bool
	rawPayload []byte
	generation uint64
	rawOffset  int64
	screenHash string
	err        error
}

type surfaceDeltaFlight struct {
	done chan struct{}
	res  surfaceDeltaResult
}

type brokerRPCConn struct {
	conn   *net.UnixConn
	reader *bufio.Reader
	idleAt time.Time
}

type brokerMux struct {
	socketPath string
	tokenFn    func() string
	stopCh     chan struct{}
	stopCtx    context.Context
	stopCancel context.CancelFunc
	wakeCh     chan struct{}
	wg         sync.WaitGroup

	mu         sync.Mutex
	watchers   map[string]map[*brokerWatcher]struct{}
	subRunning bool
	subClosed  bool
	subConn    *net.UnixConn
	totalSubs  int

	poolMu     sync.Mutex
	poolClosed bool
	idlePool   []*brokerRPCConn

	flightMu      sync.Mutex
	flightsClosed bool
	flights       map[surfaceDeltaKey]*surfaceDeltaFlight

	reexecUntilUnixNano atomic.Int64
	reexecGraceOverride atomic.Int64

	watcherOverflows atomic.Uint64
	reconnects       atomic.Uint64
	dialErrLog       rateLimitedLog
	disconnectLog    rateLimitedLog
	overflowLog      rateLimitedLog
}

func (m *brokerMux) reexecGraceDuration() time.Duration {
	if m != nil {
		if d := m.reexecGraceOverride.Load(); d > 0 {
			return time.Duration(d)
		}
	}
	return brokerReexecGraceWindow
}

func (m *brokerMux) inReexecGrace() bool {
	if m == nil {
		return false
	}
	until := m.reexecUntilUnixNano.Load()
	return until > 0 && time.Now().UnixNano() < until
}

func (m *brokerMux) maybeBroadcastDisconnect(hadReexec *bool, reexecDeadline time.Time) {
	if !*hadReexec || time.Now().After(reexecDeadline) {
		*hadReexec = false
		m.reexecUntilUnixNano.Store(0)
		m.broadcastNotice(brokerNotice{disconnected: true})
	}
}

func isTransientBrokerReset(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE)
}

func sleepContextOrStop(ctx context.Context, stopCh <-chan struct{}, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-stopCh:
		return false
	case <-timer.C:
		return true
	}
}

func newBrokerMux(socketPath string, tokenFn func() string, stopCh chan struct{}) *brokerMux {
	stopCtx, stopCancel := context.WithCancel(context.Background())
	return &brokerMux{
		socketPath:    strings.TrimSpace(socketPath),
		tokenFn:       tokenFn,
		stopCh:        stopCh,
		stopCtx:       stopCtx,
		stopCancel:    stopCancel,
		wakeCh:        make(chan struct{}, 1),
		watchers:      make(map[string]map[*brokerWatcher]struct{}),
		flights:       make(map[surfaceDeltaKey]*surfaceDeltaFlight),
		dialErrLog:    newRateLimitedLog(defaultLogRateLimit),
		disconnectLog: newRateLimitedLog(defaultLogRateLimit),
		overflowLog:   newRateLimitedLog(defaultLogRateLimit),
	}
}

func (m *brokerMux) token() string {
	if m == nil || m.tokenFn == nil {
		return ""
	}
	return strings.TrimSpace(m.tokenFn())
}

func (m *brokerMux) closeAll() {
	if m == nil {
		return
	}
	m.stopCancel()
	m.mu.Lock()
	m.subClosed = true
	c := m.subConn
	m.subConn = nil
	m.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}

	m.flightMu.Lock()
	m.flightsClosed = true
	m.flightMu.Unlock()

	m.poolMu.Lock()
	m.poolClosed = true
	idle := m.idlePool
	m.idlePool = nil
	m.poolMu.Unlock()
	for _, rc := range idle {
		_ = rc.conn.Close()
	}
	m.wg.Wait()
}

func (m *brokerMux) watch(brokerID string) (*brokerWatcher, func()) {
	w := newBrokerWatcher(brokerID, &m.watcherOverflows, &m.overflowLog)
	m.mu.Lock()
	set := m.watchers[brokerID]
	if set == nil {
		set = make(map[*brokerWatcher]struct{})
		m.watchers[brokerID] = set
	}
	set[w] = struct{}{}
	m.totalSubs++
	if !m.subClosed && !m.subRunning {
		m.subRunning = true
		m.wg.Add(1)
		go m.subscribeLoop()
	}
	m.mu.Unlock()
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}

	cleanup := func() {
		m.mu.Lock()
		if s := m.watchers[brokerID]; s != nil {
			if _, ok := s[w]; ok {
				delete(s, w)
				m.totalSubs--
			}
			if len(s) == 0 {
				delete(m.watchers, brokerID)
			}
		}
		m.mu.Unlock()
	}
	return w, cleanup
}

// tryExitIdle atomically checks totalSubs == 0 and, once idle grace expires,
// clears subRunning and subConn under the same mutex lock to prevent TOCTOU
// stranding of concurrent watch() callers.
func (m *brokerMux) tryExitIdle(idleSince *time.Time) (exitNow bool, hasWatchers bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.totalSubs > 0 {
		*idleSince = time.Time{}
		return false, true
	}
	if idleSince.IsZero() {
		*idleSince = time.Now()
		return false, false
	}
	if time.Since(*idleSince) >= brokerIdleGraceTTL {
		m.subRunning = false
		m.subConn = nil
		return true, false
	}
	return false, false
}

func (m *brokerMux) broadcastNotice(n brokerNotice) {
	m.mu.Lock()
	var targets []*brokerWatcher
	for _, set := range m.watchers {
		for w := range set {
			targets = append(targets, w)
		}
	}
	m.mu.Unlock()
	for _, w := range targets {
		w.push(n)
	}
}

func (m *brokerMux) waitBackoff(backoff *time.Duration) bool {
	d := *backoff
	*backoff = min(d*2, time.Second)
	select {
	case <-m.stopCh:
		return false
	case <-time.After(d):
		return true
	}
}

func (m *brokerMux) clearSubConn(conn *net.UnixConn) {
	m.mu.Lock()
	if m.subConn == conn {
		m.subConn = nil
	}
	m.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

type brokerSubscribeFrame struct {
	Event       string `json:"event"`
	SessionID   string `json:"session_id"`
	RawOffset   int64  `json:"raw_offset"`
	StartOffset *int64 `json:"start_offset"`
	ChunkB64    string `json:"chunk_b64"`
	Dropped     int    `json:"dropped"`
}

func (m *brokerMux) subscribeLoop() {
	exitedIdle := false
	defer m.wg.Done()
	defer func() {
		if exitedIdle {
			return
		}
		m.mu.Lock()
		m.subRunning = false
		if m.subConn != nil {
			_ = m.subConn.Close()
			m.subConn = nil
		}
		m.mu.Unlock()
	}()

	backoff := 100 * time.Millisecond
	var idleSince time.Time
	hadReexec := false
	var reexecDeadline time.Time
	for {
		select {
		case <-m.stopCh:
			return
		default:
		}
		if exitNow, hasW := m.tryExitIdle(&idleSince); exitNow {
			exitedIdle = true
			return
		} else if !hasW {
			select {
			case <-m.stopCh:
				return
			case <-m.wakeCh:
				continue
			case <-time.After(250 * time.Millisecond):
				continue
			}
		}

		tok := m.token()
		if tok == "" || m.socketPath == "" {
			m.dialErrLog.logf("ssehub: pty broker subscribe waiting for token/socket socket_set=%t token_set=%t", m.socketPath != "", tok != "")
			if !m.waitBackoff(&backoff) {
				return
			}
			continue
		}

		conn, err := dialVerifiedBrokerUnix(m.stopCtx, m.socketPath)
		if err != nil {
			total := m.reconnects.Add(1)
			m.dialErrLog.logf("ssehub: pty broker dial failed err=%v total_reconnects=%d", err, total)
			m.maybeBroadcastDisconnect(&hadReexec, reexecDeadline)
			if !m.waitBackoff(&backoff) {
				return
			}
			continue
		}

		m.mu.Lock()
		m.subConn = conn
		m.mu.Unlock()

		_ = conn.SetWriteDeadline(time.Now().Add(brokerRPCTimeout))
		err = writeBrokerRPCFrame(conn, map[string]any{
			"op":    "subscribe_output",
			"token": tok,
		})
		_ = conn.SetWriteDeadline(time.Time{})
		if err != nil {
			total := m.reconnects.Add(1)
			m.dialErrLog.logf("ssehub: pty broker subscribe write failed err=%v total_reconnects=%d", err, total)
			m.clearSubConn(conn)
			m.maybeBroadcastDisconnect(&hadReexec, reexecDeadline)
			if !m.waitBackoff(&backoff) {
				return
			}
			continue
		}

		reader := bufio.NewReaderSize(conn, 64*1024)
		_ = conn.SetReadDeadline(time.Now().Add(brokerRPCTimeout))
		ackRaw, err := readBrokerRPCFrame(reader)
		if err != nil {
			total := m.reconnects.Add(1)
			m.dialErrLog.logf("ssehub: pty broker subscribe ack read failed err=%v total_reconnects=%d", err, total)
			m.clearSubConn(conn)
			m.maybeBroadcastDisconnect(&hadReexec, reexecDeadline)
			if !m.waitBackoff(&backoff) {
				return
			}
			continue
		}
		var ack struct {
			OK         bool `json:"ok"`
			Subscribed bool `json:"subscribed"`
		}
		if json.Unmarshal(ackRaw, &ack) != nil || !ack.OK || !ack.Subscribed {
			total := m.reconnects.Add(1)
			m.dialErrLog.logf("ssehub: pty broker subscribe auth/ack rejected ok=%t subscribed=%t total_reconnects=%d", ack.OK, ack.Subscribed, total)
			m.clearSubConn(conn)
			m.maybeBroadcastDisconnect(&hadReexec, reexecDeadline)
			if !m.waitBackoff(&backoff) {
				return
			}
			continue
		}
		backoff = 100 * time.Millisecond
		m.reexecUntilUnixNano.Store(0)
		if hadReexec {
			hadReexec = false
			m.broadcastNotice(brokerNotice{gap: true})
		}

		reexecExpected := false
		var readErr error
	readLoop:
		for {
			select {
			case <-m.stopCh:
				m.clearSubConn(conn)
				return
			default:
			}
			if exitNow, _ := m.tryExitIdle(&idleSince); exitNow {
				_ = conn.Close()
				exitedIdle = true
				return
			}

			_ = conn.SetReadDeadline(time.Now().Add(brokerSubReadTimeout))
			raw, rerr := readBrokerRPCFrame(reader)
			if rerr != nil {
				readErr = rerr
				break
			}
			var msg brokerSubscribeFrame
			if json.Unmarshal(raw, &msg) != nil {
				continue
			}
			switch msg.Event {
			case "heartbeat":
				continue
			case "broker_reexec":
				reexecExpected = true
				m.reexecUntilUnixNano.Store(time.Now().Add(m.reexecGraceDuration()).UnixNano())
				break readLoop
			case "output_gap":
				m.broadcastNotice(brokerNotice{gap: true})
			case "output":
				if msg.SessionID == "" {
					continue
				}
				m.mu.Lock()
				set := m.watchers[msg.SessionID]
				var targets []*brokerWatcher
				if len(set) > 0 {
					targets = make([]*brokerWatcher, 0, len(set))
					for w := range set {
						targets = append(targets, w)
					}
				}
				m.mu.Unlock()
				if len(targets) == 0 {
					continue
				}
				notice := brokerNotice{rawOffset: msg.RawOffset}
				if msg.StartOffset != nil && msg.ChunkB64 != "" {
					if decoded, derr := base64.StdEncoding.DecodeString(msg.ChunkB64); derr == nil && len(decoded) > 0 {
						notice.hasInline = true
						notice.startOffset = *msg.StartOffset
						notice.inlineBytes = decoded
					}
				}
				for _, w := range targets {
					w.push(notice)
				}
			}
		}

		m.clearSubConn(conn)
		totalReconnects := m.reconnects.Add(1)
		if reexecExpected {
			// pty_broker is performing an in-place os.execve hot-handover.
			// Drain stale pooled RPC sockets, reconnect quietly without
			// disconnecting live terminal SSE clients, and trigger a lossless
			// gap catch-up once the re-execed broker accepts subscribe_output.
			m.drainIdlePool()
			hadReexec = true
			reexecDeadline = time.Now().Add(m.reexecGraceDuration())
			m.reexecUntilUnixNano.Store(reexecDeadline.UnixNano())
			backoff = 50 * time.Millisecond
			select {
			case <-m.stopCh:
				return
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		select {
		case <-m.stopCh:
			return
		default:
			m.disconnectLog.logf("ssehub: pty broker subscribe stream closed err=%v total_reconnects=%d", readErr, totalReconnects)
		}
		m.reexecUntilUnixNano.Store(0)
		m.broadcastNotice(brokerNotice{disconnected: true})
	}
}

func (m *brokerMux) drainIdlePool() {
	m.poolMu.Lock()
	stale := m.idlePool
	m.idlePool = nil
	m.poolMu.Unlock()
	for _, rc := range stale {
		_ = rc.conn.Close()
	}
}

func (m *brokerMux) acquireRPCConn(ctx context.Context, forceFresh bool) (*brokerRPCConn, bool, error) {
	if !forceFresh {
		now := time.Now()
		var stale []*brokerRPCConn
		var chosen *brokerRPCConn
		m.poolMu.Lock()
		for len(m.idlePool) > 0 {
			n := len(m.idlePool) - 1
			rc := m.idlePool[n]
			m.idlePool = m.idlePool[:n]
			if now.Sub(rc.idleAt) > brokerRPCMaxIdleAge {
				stale = append(stale, rc)
				continue
			}
			chosen = rc
			break
		}
		m.poolMu.Unlock()
		for _, rc := range stale {
			_ = rc.conn.Close()
		}
		if chosen != nil {
			return chosen, true, nil
		}
	}

	conn, err := dialVerifiedBrokerUnix(ctx, m.socketPath)
	if err != nil {
		return nil, false, err
	}
	return &brokerRPCConn{conn: conn, reader: bufio.NewReaderSize(conn, 64*1024)}, false, nil
}

func (m *brokerMux) releaseRPCConn(rc *brokerRPCConn) {
	if rc == nil {
		return
	}
	rc.idleAt = time.Now()
	m.poolMu.Lock()
	if !m.poolClosed && len(m.idlePool) < brokerRPCPoolMaxIdle {
		m.idlePool = append(m.idlePool, rc)
		m.poolMu.Unlock()
		return
	}
	m.poolMu.Unlock()
	_ = rc.conn.Close()
}

func (m *brokerMux) callRPC(ctx context.Context, req map[string]any) ([]byte, error) {
	if m == nil || m.socketPath == "" {
		return nil, errBrokerNotConfigured
	}
	tok := m.token()
	if tok == "" {
		return nil, errBrokerNotConfigured
	}
	req["token"] = tok

	deadline := time.Now().Add(brokerRPCTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	// Attempt 0 may reuse a fresh (<40s) pooled connection. On failure of a
	// reused socket, drain idle sockets and force a fresh dial. On transient
	// EOF/reset of a fresh socket (e.g. concurrent pty_broker os.execve
	// cloexec), retry once cleanly; while inReexecGrace() is active, retry on
	// a short 50ms backoff until the re-execed broker replies or deadline hits.
	retriedFresh := false
	for {
		forceFresh := retriedFresh || m.inReexecGrace()
		rc, reused, err := m.acquireRPCConn(ctx, forceFresh)
		if err == nil {
			_ = rc.conn.SetDeadline(deadline)
			err = writeBrokerRPCFrame(rc.conn, req)
			var resp []byte
			if err == nil {
				resp, err = readBrokerRPCFrame(rc.reader)
			}
			_ = rc.conn.SetDeadline(time.Time{})
			if err == nil {
				m.releaseRPCConn(rc)
				return resp, nil
			}
			_ = rc.conn.Close()
			if reused {
				m.drainIdlePool()
				retriedFresh = true
				continue
			}
			if !retriedFresh && isTransientBrokerReset(err) && time.Now().Before(deadline) {
				m.drainIdlePool()
				retriedFresh = true
				if !sleepContextOrStop(ctx, m.stopCh, 50*time.Millisecond) {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					return nil, err
				}
				continue
			}
		}
		if !m.inReexecGrace() || !time.Now().Before(deadline) {
			return nil, err
		}
		m.drainIdlePool()
		retriedFresh = true
		if !sleepContextOrStop(ctx, m.stopCh, 50*time.Millisecond) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
	}
}

type rawTailPayload struct {
	B64        string   `json:"b64"`
	NextOffset int64    `json:"next_offset"`
	Total      int64    `json:"total"`
	Reset      bool     `json:"reset"`
	GapBytes   int64    `json:"gap_bytes"`
	FeedAt     *float64 `json:"feed_at"`
}

func (m *brokerMux) callRawTail(ctx context.Context, brokerID string, since int64) (*rawTailPayload, bool, error) {
	raw, err := m.callRPC(ctx, map[string]any{
		"op":         "raw_tail",
		"session_id": brokerID,
		"since":      since,
	})
	if err != nil {
		return nil, false, err
	}
	var resp struct {
		OK   bool            `json:"ok"`
		Tail *rawTailPayload `json:"tail"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, false, err
	}
	if !resp.OK {
		return nil, false, errors.New("broker raw_tail rejected")
	}
	if resp.Tail == nil {
		return nil, false, nil
	}
	return resp.Tail, true, nil
}

type surfaceHeaderPeek struct {
	Generation uint64 `json:"generation"`
	RawOffset  int64  `json:"raw_offset"`
	ScreenHash string `json:"screen_hash"`
}

// callSurfaceUpdate deduplicates concurrent identical surface RPCs without
// tying the shared flight to any single caller's cancellable HTTP context.
func (m *brokerMux) callSurfaceUpdate(
	ctx context.Context,
	brokerID string,
	publicSessionID string,
	sinceGen uint64,
	deltas bool,
) surfaceDeltaResult {
	key := surfaceDeltaKey{
		brokerID:        brokerID,
		publicSessionID: publicSessionID,
		sinceGen:        sinceGen,
		deltas:          deltas,
	}
	m.flightMu.Lock()
	flight := m.flights[key]
	if flight == nil {
		if m.flightsClosed {
			m.flightMu.Unlock()
			return surfaceDeltaResult{err: context.Canceled}
		}
		flight = &surfaceDeltaFlight{done: make(chan struct{})}
		m.flights[key] = flight
		m.wg.Add(1)
		go func(f *surfaceDeltaFlight) {
			defer m.wg.Done()
			fCtx, cancel := context.WithTimeout(m.stopCtx, brokerRPCTimeout)
			defer cancel()
			f.res = m.fetchSurfaceUpdateUncached(fCtx, brokerID, publicSessionID, sinceGen, deltas)
			close(f.done)
			m.flightMu.Lock()
			if m.flights[key] == f {
				delete(m.flights, key)
			}
			m.flightMu.Unlock()
		}(flight)
	}
	m.flightMu.Unlock()

	select {
	case <-flight.done:
		return flight.res
	case <-ctx.Done():
		return surfaceDeltaResult{err: ctx.Err()}
	}
}

func (m *brokerMux) fetchSurfaceUpdateUncached(
	ctx context.Context,
	brokerID string,
	publicSessionID string,
	sinceGen uint64,
	deltas bool,
) surfaceDeltaResult {
	if deltas && sinceGen > 0 {
		req := map[string]any{
			"op":               "delta_v2",
			"session_id":       brokerID,
			"since_generation": sinceGen,
		}
		if publicSessionID != "" {
			req["public_session_id"] = publicSessionID
		}
		raw, err := m.callRPC(ctx, req)
		if err != nil {
			return surfaceDeltaResult{err: err}
		}
		var resp struct {
			OK    bool            `json:"ok"`
			Found *bool           `json:"found"`
			Delta json.RawMessage `json:"delta"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return surfaceDeltaResult{err: err}
		}
		if !resp.OK {
			return surfaceDeltaResult{err: errors.New("broker delta_v2 rejected")}
		}
		trimmed := bytes.TrimSpace(resp.Delta)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			found := true
			if resp.Found != nil {
				found = *resp.Found
			}
			return surfaceDeltaResult{found: found}
		}
		var hdr surfaceHeaderPeek
		_ = json.Unmarshal(trimmed, &hdr)
		return surfaceDeltaResult{
			found:      true,
			rawPayload: trimmed,
			generation: hdr.Generation,
			rawOffset:  hdr.RawOffset,
			screenHash: hdr.ScreenHash,
		}
	}

	req := map[string]any{
		"op":         "snapshot_v2",
		"session_id": brokerID,
	}
	if publicSessionID != "" {
		req["public_session_id"] = publicSessionID
	}
	raw, err := m.callRPC(ctx, req)
	if err != nil {
		return surfaceDeltaResult{err: err}
	}
	var resp struct {
		OK      bool            `json:"ok"`
		Surface json.RawMessage `json:"surface"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return surfaceDeltaResult{err: err}
	}
	if !resp.OK {
		return surfaceDeltaResult{err: errors.New("broker snapshot_v2 rejected")}
	}
	trimmed := bytes.TrimSpace(resp.Surface)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return surfaceDeltaResult{found: false}
	}
	var hdr surfaceHeaderPeek
	_ = json.Unmarshal(trimmed, &hdr)
	return surfaceDeltaResult{
		found:      true,
		rawPayload: trimmed,
		generation: hdr.Generation,
		rawOffset:  hdr.RawOffset,
		screenHash: hdr.ScreenHash,
	}
}

// trailingIncompleteUTF8Len returns the length (0..3) of an incomplete valid
// UTF-8 multi-byte prefix at the end of b, matching Python's incremental UTF-8
// decoder with errors="replace". Invalid lead bytes (e.g. 0xFF, 0xC0) return 0
// so they are replaced immediately rather than held forever.
func trailingIncompleteUTF8Len(b []byte) int {
	n := len(b)
	if n == 0 {
		return 0
	}
	limit := min(n, 3)
	for back := 1; back <= limit; back++ {
		idx := n - back
		lead := b[idx]
		if lead&0x80 == 0 {
			return 0
		}
		if lead&0xC0 == 0x80 {
			continue
		}
		var expected int
		switch {
		case lead >= 0xC2 && lead <= 0xDF:
			expected = 2
		case lead >= 0xE0 && lead <= 0xEF:
			expected = 3
		case lead >= 0xF0 && lead <= 0xF4:
			expected = 4
		default:
			return 0
		}
		if back >= expected {
			return 0
		}
		if back >= 2 {
			c1 := b[idx+1]
			switch lead {
			case 0xE0:
				if c1 < 0xA0 || c1 > 0xBF {
					return 0
				}
			case 0xED:
				if c1 < 0x80 || c1 > 0x9F {
					return 0
				}
			case 0xF0:
				if c1 < 0x90 || c1 > 0xBF {
					return 0
				}
			case 0xF4:
				if c1 < 0x80 || c1 > 0x8F {
					return 0
				}
			default:
				if c1 < 0x80 || c1 > 0xBF {
					return 0
				}
			}
		}
		if back == 3 {
			c2 := b[idx+2]
			if c2 < 0x80 || c2 > 0xBF {
				return 0
			}
		}
		return back
	}
	return 0
}

func decodeUTF8ReplacePerByte(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			if b[i] == '\r' {
				sb.WriteByte('\n')
				if i+1 < len(b) && b[i+1] == '\n' {
					i += 2
				} else {
					i++
				}
				continue
			}
			sb.WriteByte(b[i])
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size == 1 {
			sb.WriteRune('\uFFFD')
			i++
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	return sb.String()
}

type terminalChunkWire struct {
	NextSince  int64  `json:"next_since"`
	TotalBytes int64  `json:"total_bytes"`
	Text       string `json:"text"`
	GapBytes   int64  `json:"gap_bytes,omitempty"`
}

// formatBoundedTerminalChunk mirrors Python's _bounded_terminal_stream_chunk:
// leading continuation bytes become gap_bytes, trailing incomplete UTF-8
// scalars are left unconsumed, and the JSON SSE frame is bounded <= 64 KiB.
func formatBoundedTerminalChunk(data []byte, lastOffset, totalBytes, extraGap int64) (int, []byte) {
	maxLen := min(len(data), maxTerminalChunkBytes)
	for maxLen > 0 {
		candidate := data[:maxLen]
		leadingGap := 0
		for leadingGap < len(candidate) && candidate[leadingGap] >= 0x80 && candidate[leadingGap] <= 0xBF {
			leadingGap++
		}
		decodable := candidate[leadingGap:]
		incomplete := trailingIncompleteUTF8Len(decodable)
		completeLen := len(decodable) - incomplete
		consumedLen := leadingGap + completeLen
		if consumedLen <= 0 {
			maxLen /= 2
			continue
		}
		text := decodeUTF8ReplacePerByte(decodable[:completeLen])
		payload := terminalChunkWire{
			NextSince:  lastOffset + int64(consumedLen),
			TotalBytes: totalBytes,
			Text:       text,
			GapBytes:   extraGap + int64(leadingGap),
		}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return 0, nil
		}
		frameLen := len("event: chunk\ndata: ") + len(encoded) + len("\n\n")
		if frameLen <= maxSSEEventBytes {
			frame := make([]byte, 0, frameLen)
			frame = append(frame, "event: chunk\ndata: "...)
			frame = append(frame, encoded...)
			frame = append(frame, "\n\n"...)
			return consumedLen, frame
		}
		maxLen /= 2
	}
	return 0, nil
}

func formatResetChunkFrame(totalBytes int64) []byte {
	if totalBytes < 0 {
		totalBytes = 0
	}
	encoded, _ := json.Marshal(map[string]any{
		"next_since":  0,
		"total_bytes": totalBytes,
		"text":        "",
		"reset":       true,
	})
	frame := make([]byte, 0, len("event: chunk\ndata: ")+len(encoded)+2)
	frame = append(frame, "event: chunk\ndata: "...)
	frame = append(frame, encoded...)
	frame = append(frame, "\n\n"...)
	return frame
}

func writeSurfaceV2SSE(writeFlush func([]byte) error, eventName string, rawPayload []byte) error {
	rawPayload = bytes.TrimSpace(rawPayload)
	if len(rawPayload) <= maxSurfaceDirectBytes {
		frame := make([]byte, 0, len("event: ")+len(eventName)+len("\ndata: ")+len(rawPayload)+2)
		frame = append(frame, "event: "...)
		frame = append(frame, eventName...)
		frame = append(frame, "\ndata: "...)
		frame = append(frame, rawPayload...)
		frame = append(frame, "\n\n"...)
		return writeFlush(frame)
	}
	if len(rawPayload) > maxSurfaceTransferBytes {
		errPayload, _ := json.Marshal(map[string]any{
			"reason":       "surface_transfer_too_large",
			"message":      "The terminal frame exceeded Pairling's bounded transfer limit.",
			"actual_bytes": len(rawPayload),
			"max_bytes":    maxSurfaceTransferBytes,
			"retryable":    true,
		})
		frame := append(append([]byte("event: error\ndata: "), errPayload...), '\n', '\n')
		_ = writeFlush(frame)
		return errors.New("surface transfer exceeds limit")
	}

	sum := sha256.Sum256(rawPayload)
	digest := hex.EncodeToString(sum[:])
	transferID := "surface-" + digest[:24]
	chunkCount := (len(rawPayload) + surfaceChunkBytes - 1) / surfaceChunkBytes
	if chunkCount == 0 {
		chunkCount = 1
	}
	beginPayload, _ := json.Marshal(map[string]any{
		"transfer_id":   transferID,
		"surface_event": eventName,
		"total_bytes":   len(rawPayload),
		"sha256":        digest,
		"chunk_count":   chunkCount,
	})
	if err := writeFlush(append(append([]byte("event: surface_begin\ndata: "), beginPayload...), '\n', '\n')); err != nil {
		return err
	}
	for idx := 0; idx < chunkCount; idx++ {
		start := idx * surfaceChunkBytes
		end := min(start+surfaceChunkBytes, len(rawPayload))
		var chunk []byte
		if start < len(rawPayload) {
			chunk = rawPayload[start:end]
		}
		chunkPayload, _ := json.Marshal(map[string]any{
			"transfer_id": transferID,
			"index":       idx,
			"b64":         base64.StdEncoding.EncodeToString(chunk),
		})
		if err := writeFlush(append(append([]byte("event: surface_chunk\ndata: "), chunkPayload...), '\n', '\n')); err != nil {
			return err
		}
	}
	endPayload, _ := json.Marshal(map[string]any{"transfer_id": transferID})
	return writeFlush(append(append([]byte("event: surface_end\ndata: "), endPayload...), '\n', '\n'))
}

func formatSurfaceUnavailableFrames(sessionID, message string) []byte {
	errPayload, _ := json.Marshal(map[string]any{
		"schema_version":            2,
		"event":                     "error",
		"session_id":                sessionID,
		"reason":                    "terminal_surface_unavailable",
		"message":                   message,
		"retryable":                 true,
		"degraded_source_available": nil,
	})
	out := make([]byte, 0, len(errPayload)+64)
	out = append(out, "event: error\ndata: "...)
	out = append(out, errPayload...)
	out = append(out, "\n\nevent: done\ndata: {}\n\n"...)
	return out
}

func (h *Hub) serveBrokerSplice(
	r *http.Request,
	sub *subscriber,
	plan *StreamPlan,
	writeFlush func([]byte) error,
	keepaliveSec int,
	maxDurSec int,
	keepaliveFrame string,
	doneFrame string,
) int {
	spec := plan.BrokerSplice
	if spec == nil || spec.BrokerID == "" || h.broker == nil {
		return http.StatusBadGateway
	}
	switch spec.Mode {
	case "raw_tail":
		return h.serveBrokerRawTail(r, sub, spec, writeFlush, keepaliveSec, maxDurSec, keepaliveFrame, doneFrame)
	case "surface_v2":
		return h.serveBrokerSurfaceV2(r, sub, spec, writeFlush, keepaliveSec, maxDurSec, keepaliveFrame, doneFrame)
	default:
		return http.StatusBadGateway
	}
}

func (h *Hub) serveBrokerRawTail(
	r *http.Request,
	sub *subscriber,
	spec *BrokerSpliceSpec,
	writeFlush func([]byte) error,
	keepaliveSec int,
	maxDurSec int,
	keepaliveFrame string,
	doneFrame string,
) int {
	watcher, unwatch := h.broker.watch(spec.BrokerID)
	defer unwatch()

	lastOffset := max(int64(0), spec.SinceOffset)
	var pendingUTF8 []byte

	keepaliveTicker := time.NewTicker(time.Duration(keepaliveSec) * time.Second)
	defer keepaliveTicker.Stop()
	maxTimer := time.NewTimer(time.Duration(maxDurSec) * time.Second)
	defer maxTimer.Stop()
	fallbackTicker := time.NewTicker(brokerFallbackInterval)
	defer fallbackTicker.Stop()

	resetKeepalive := func() {
		keepaliveTicker.Reset(time.Duration(keepaliveSec) * time.Second)
	}

	// drainFromRPC fetches one raw_tail buffer and slices all complete UTF-8
	// chunks in memory (O(N), 1 RPC) without silently losing gap_bytes on an
	// incomplete trailing UTF-8 prefix.
	drainFromRPC := func() (done bool, writeErr bool) {
		tail, found, err := h.broker.callRawTail(r.Context(), spec.BrokerID, lastOffset)
		if err != nil {
			if r.Context().Err() != nil {
				return true, true
			}
			if h.broker.inReexecGrace() {
				return false, false
			}
			_ = writeFlush([]byte(doneFrame))
			return true, false
		}
		if !found {
			_ = writeFlush([]byte(doneFrame))
			return true, false
		}
		if tail.Reset {
			pendingUTF8 = nil
			lastOffset = 0
			if err := writeFlush(formatResetChunkFrame(tail.Total)); err != nil {
				return true, true
			}
			resetKeepalive()
			return false, false
		}
		if tail.B64 == "" {
			return false, false
		}
		decoded, derr := base64.StdEncoding.DecodeString(tail.B64)
		if derr != nil || len(decoded) == 0 {
			return false, false
		}
		pendingUTF8 = nil
		extraGap := tail.GapBytes
		pos := 0
		for pos < len(decoded) {
			effectiveOffset := lastOffset + extraGap
			consumed, frame := formatBoundedTerminalChunk(decoded[pos:], effectiveOffset, tail.Total, extraGap)
			if consumed == 0 || len(frame) == 0 {
				// Leave any incomplete 1..3 byte UTF-8 prefix unconsumed without
				// advancing past extraGap so the next read preserves gap_bytes.
				break
			}
			if err := writeFlush(frame); err != nil {
				return true, true
			}
			lastOffset = effectiveOffset + int64(consumed)
			extraGap = 0
			pos += consumed
			resetKeepalive()
		}
		return false, false
	}

	if done, werr := drainFromRPC(); done {
		if werr {
			return 499
		}
		return http.StatusOK
	}

	ctxDone := r.Context().Done()
	for {
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			sub.closeMu.Lock()
			msg := sub.closeMsg
			sub.closeMu.Unlock()
			if len(msg) > 0 {
				_ = writeFlush(msg)
			}
			return http.StatusOK
		default:
		}
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			sub.closeMu.Lock()
			msg := sub.closeMsg
			sub.closeMu.Unlock()
			if len(msg) > 0 {
				_ = writeFlush(msg)
			}
			return http.StatusOK
		case <-maxTimer.C:
			_ = writeFlush([]byte(doneFrame))
			return http.StatusOK
		case <-keepaliveTicker.C:
			if err := writeFlush([]byte(keepaliveFrame)); err != nil {
				return 499
			}
		case <-fallbackTicker.C:
			if h.broker.inReexecGrace() {
				continue
			}
			if done, werr := drainFromRPC(); done {
				if werr {
					return 499
				}
				return http.StatusOK
			}
		case notice := <-watcher.ch:
			if watcher.overflow.Swap(false) || notice.gap || notice.disconnected {
				if done, werr := drainFromRPC(); done {
					if werr {
						return 499
					}
					return http.StatusOK
				}
				continue
			}
			expectedStart := lastOffset + int64(len(pendingUTF8))
			if notice.hasInline && len(notice.inlineBytes) > 0 && notice.startOffset == expectedStart {
				var combined []byte
				if len(pendingUTF8) > 0 {
					combined = make([]byte, 0, len(pendingUTF8)+len(notice.inlineBytes))
					combined = append(combined, pendingUTF8...)
					combined = append(combined, notice.inlineBytes...)
				} else {
					combined = notice.inlineBytes
				}
				consumed, frame := formatBoundedTerminalChunk(combined, lastOffset, notice.rawOffset, 0)
				if consumed > 0 && len(frame) > 0 {
					if err := writeFlush(frame); err != nil {
						return 499
					}
					lastOffset += int64(consumed)
					resetKeepalive()
					rem := combined[consumed:]
					if len(rem) > 0 && len(rem) <= 3 {
						pendingUTF8 = append(pendingUTF8[:0], rem...)
					} else {
						pendingUTF8 = nil
						if len(rem) > 3 {
							if done, werr := drainFromRPC(); done {
								if werr {
									return 499
								}
								return http.StatusOK
							}
						}
					}
				} else if len(combined) <= 3 {
					pendingUTF8 = append(pendingUTF8[:0], combined...)
				} else {
					pendingUTF8 = nil
					if done, werr := drainFromRPC(); done {
						if werr {
							return 499
						}
						return http.StatusOK
					}
				}
				continue
			}
			if notice.rawOffset > lastOffset {
				if done, werr := drainFromRPC(); done {
					if werr {
						return 499
					}
					return http.StatusOK
				}
			}
		}
	}
}

func (h *Hub) serveBrokerSurfaceV2(
	r *http.Request,
	sub *subscriber,
	spec *BrokerSpliceSpec,
	writeFlush func([]byte) error,
	keepaliveSec int,
	maxDurSec int,
	keepaliveFrame string,
	doneFrame string,
) int {
	watcher, unwatch := h.broker.watch(spec.BrokerID)
	defer unwatch()

	sinceGen := spec.SinceGeneration
	lastHash := spec.LastScreenHash
	publicID := spec.PublicSessionID
	if publicID == "" {
		publicID = spec.BrokerID
	}

	keepaliveTicker := time.NewTicker(time.Duration(keepaliveSec) * time.Second)
	defer keepaliveTicker.Stop()
	maxTimer := time.NewTimer(time.Duration(maxDurSec) * time.Second)
	defer maxTimer.Stop()
	fallbackTicker := time.NewTicker(brokerFallbackInterval)
	defer fallbackTicker.Stop()

	emitSurfaceStep := func() (done bool, writeErr bool) {
		res := h.broker.callSurfaceUpdate(r.Context(), spec.BrokerID, publicID, sinceGen, spec.Deltas)
		if res.err != nil {
			if r.Context().Err() != nil {
				return true, true
			}
			if h.broker.inReexecGrace() {
				return false, false
			}
			_ = writeFlush(formatSurfaceUnavailableFrames(publicID, fmt.Sprintf("broker unavailable: %v", res.err)))
			return true, false
		}
		if !res.found {
			_ = writeFlush(formatSurfaceUnavailableFrames(publicID, "broker terminal session closed"))
			return true, false
		}
		if len(res.rawPayload) == 0 {
			return false, false
		}
		if spec.Deltas && sinceGen > 0 {
			if err := writeSurfaceV2SSE(writeFlush, "delta", res.rawPayload); err != nil {
				return true, true
			}
		} else {
			if res.screenHash != "" && res.screenHash == lastHash {
				return false, false
			}
			if err := writeSurfaceV2SSE(writeFlush, "snapshot", res.rawPayload); err != nil {
				return true, true
			}
		}
		if res.generation > 0 {
			sinceGen = res.generation
		}
		if res.screenHash != "" {
			lastHash = res.screenHash
		}
		keepaliveTicker.Reset(time.Duration(keepaliveSec) * time.Second)
		return false, false
	}

	// Emit initial snapshot directly from pty-broker.sock (when sinceGen == 0)
	// or drain any delta produced during handshake (when sinceGen > 0).
	if done, werr := emitSurfaceStep(); done {
		if werr {
			return 499
		}
		return http.StatusOK
	}

	ctxDone := r.Context().Done()
	for {
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			sub.closeMu.Lock()
			msg := sub.closeMsg
			sub.closeMu.Unlock()
			if len(msg) > 0 {
				_ = writeFlush(msg)
			}
			return http.StatusOK
		default:
		}
		select {
		case <-ctxDone:
			return 499
		case <-sub.closeCh:
			sub.closeMu.Lock()
			msg := sub.closeMsg
			sub.closeMu.Unlock()
			if len(msg) > 0 {
				_ = writeFlush(msg)
			}
			return http.StatusOK
		case <-maxTimer.C:
			_ = writeFlush([]byte(doneFrame))
			return http.StatusOK
		case <-keepaliveTicker.C:
			if err := writeFlush([]byte(keepaliveFrame)); err != nil {
				return 499
			}
		case <-fallbackTicker.C:
			if h.broker.inReexecGrace() {
				continue
			}
			if done, werr := emitSurfaceStep(); done {
				if werr {
					return 499
				}
				return http.StatusOK
			}
		case notice := <-watcher.ch:
			if notice.disconnected {
				_ = writeFlush(formatSurfaceUnavailableFrames(publicID, "pty broker disconnected"))
				return http.StatusOK
			}
			coalesceTimer := time.NewTimer(surfaceCoalesceWindow)
		coalesceLoop:
			for {
				select {
				case <-ctxDone:
					coalesceTimer.Stop()
					return 499
				case <-sub.closeCh:
					coalesceTimer.Stop()
					sub.closeMu.Lock()
					msg := sub.closeMsg
					sub.closeMu.Unlock()
					if len(msg) > 0 {
						_ = writeFlush(msg)
					}
					return http.StatusOK
				case extra := <-watcher.ch:
					if extra.disconnected {
						coalesceTimer.Stop()
						_ = writeFlush(formatSurfaceUnavailableFrames(publicID, "pty broker disconnected"))
						return http.StatusOK
					}
				case <-coalesceTimer.C:
					break coalesceLoop
				}
			}
			watcher.overflow.Store(false)
			if done, werr := emitSurfaceStep(); done {
				if werr {
					return 499
				}
				return http.StatusOK
			}
		}
	}
}
