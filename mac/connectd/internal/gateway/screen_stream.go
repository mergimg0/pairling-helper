package gateway

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/coder/websocket"
)

const (
	screenStreamWSPath         = "/screen-stream/ws"
	screenTicketHeader         = "X-Pairling-Screen-Ticket"
	screenRouteHintHeader      = "X-Pairling-Route-Hint"
	screenChannelHeader        = "X-Pairling-Screen-Channel"
	screenMaxHelperFrameBytes  = 16 * 1024 * 1024
	screenPooledBufBytes       = 256 * 1024
	screenMaxClientFrameBytes  = 512 * 1024
	screenSocketWriteTimeout   = 2500 * time.Millisecond
	screenHandshakeTag         = byte(0x00)
	screenVideoFrameTag        = byte(0x01)
	screenCursorUpdateTag      = byte(0x02)
	screenStreamStatusTag      = byte(0x03)
	screenClientControlTag     = byte(0x10)
)

var screenTicketPattern = regexp.MustCompile(`^scr_[A-Za-z0-9_-]{20,128}$`)

var screenFramePool = sync.Pool{
	New: func() any {
		buf := make([]byte, screenPooledBufBytes)
		return &buf
	},
}

type screenMediaHandshake struct {
	Ticket         string `json:"ticket"`
	PeerNodeID     string `json:"peer_node_id,omitempty"`
	PeerProvenance string `json:"peer_provenance,omitempty"`
	RouteHint      string `json:"route_hint,omitempty"`
	Channel        string `json:"channel,omitempty"`
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r == nil {
		return false
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") {
		return false
	}
	return headerContainsToken(r.Header, "Upgrade", "websocket")
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, raw := range h.Values(key) {
		for _, part := range strings.Split(raw, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func extractScreenTicket(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get(screenTicketHeader)); h != "" {
		return h
	}
	return strings.TrimSpace(r.URL.Query().Get("ticket"))
}

func normalizeRouteHint(raw string) string {
	if strings.EqualFold(strings.TrimSpace(raw), "derp") {
		return "derp"
	}
	return "direct"
}

func extractScreenChannel(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get(screenChannelHeader))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("channel"))
	}
	if strings.EqualFold(raw, "control") {
		return "control"
	}
	return "media"
}

func (h *Handler) authorizeScreenStreamUpgrade(r *http.Request) (nodeID string, provenance string, status int, code string, ok bool) {
	if !hasBearer(r.Header) {
		return "", "", http.StatusUnauthorized, "unauthorized", false
	}
	if h.mode == ExposureModeSSH {
		provenance = "ssh_gateway"
	}
	if h.peerNodeResolver != nil {
		if resolvedNode, resolvedProv, resolvedOK := h.peerNodeResolver.PeerNodeID(r.Context(), r.RemoteAddr); resolvedOK {
			if trimmed := strings.TrimSpace(resolvedNode); trimmed != "" {
				nodeID = trimmed
				provenance = resolvedProv
			}
		}
	}

	probeURL := *h.upstream
	probeURL.Path = joinPath(h.upstream.Path, "/routez")
	probeURL.RawQuery = ""
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL.String(), nil)
	if err != nil {
		return "", "", http.StatusBadGateway, "upstream_error", false
	}
	req.Header.Set("Authorization", r.Header.Get("Authorization"))
	if nodeID != "" {
		req.Header.Set(peerNodeHeader, nodeID)
	}
	if provenance != "" {
		req.Header.Set(peerProvenanceHeader, provenance)
	}
	if h.gatewayToken != nil {
		if token := strings.TrimSpace(h.gatewayToken()); token != "" {
			req.Header.Set("X-Pairling-Connect-Gateway", "pairling-connectd")
			req.Header.Set(internalTokenHeader, token)
		}
	}

	httpClient := h.probeClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", http.StatusBadGateway, "upstream_error", false
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", "", http.StatusBadGateway, "upstream_error", false
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || !routeResponseIsValid(body) {
		rejStatus := resp.StatusCode
		if rejStatus < 400 {
			rejStatus = http.StatusForbidden
		}
		return "", "", rejStatus, "screen_auth_rejected", false
	}
	return nodeID, provenance, http.StatusOK, "", true
}

func validateOwnedMediaSocket(socketPath string) error {
	if strings.TrimSpace(socketPath) == "" {
		return errors.New("screen media socket not configured")
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("screen media path is not a unix socket")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("screen media socket has unsafe permissions")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return errors.New("screen media socket uid mismatch")
	}
	return nil
}

func (h *Handler) serveScreenStreamWS(w http.ResponseWriter, r *http.Request) {
	ticket := extractScreenTicket(r)
	if !screenTicketPattern.MatchString(ticket) {
		h.reject(w, r, http.StatusBadRequest, "invalid_screen_ticket")
		return
	}
	if err := validateOwnedMediaSocket(h.screenStreamSocketPath); err != nil {
		h.reject(w, r, http.StatusServiceUnavailable, "screen_helper_unavailable")
		return
	}

	nodeID, provenance, rejStatus, rejCode, authorized := h.authorizeScreenStreamUpgrade(r)
	if !authorized {
		h.reject(w, r, rejStatus, rejCode)
		return
	}

	routeHint := normalizeRouteHint(r.Header.Get(screenRouteHintHeader))
	channel := extractScreenChannel(r)
	dialer := net.Dialer{Timeout: 3 * time.Second}
	unixConn, err := dialer.DialContext(r.Context(), "unix", h.screenStreamSocketPath)
	if err != nil {
		h.reject(w, r, http.StatusServiceUnavailable, "screen_helper_unreachable")
		return
	}
	defer unixConn.Close()

	handshakeJSON, err := json.Marshal(screenMediaHandshake{
		Ticket:         ticket,
		PeerNodeID:     nodeID,
		PeerProvenance: provenance,
		RouteHint:      routeHint,
		Channel:        channel,
	})
	if err != nil {
		h.reject(w, r, http.StatusInternalServerError, "handshake_encode_failed")
		return
	}
	handshakePayload := make([]byte, 1+len(handshakeJSON))
	handshakePayload[0] = screenHandshakeTag
	copy(handshakePayload[1:], handshakeJSON)

	if err := writeLengthPrefixedFrame(unixConn, handshakePayload, screenSocketWriteTimeout); err != nil {
		h.reject(w, r, http.StatusServiceUnavailable, "screen_handshake_failed")
		return
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode:    websocket.CompressionDisabled,
		InsecureSkipVerify: true, // Authenticated by Bearer + Tailscale peer node + single-use ticket.
	})
	if err != nil {
		h.log(r, http.StatusBadRequest, "ws_accept_failed")
		return
	}
	wsConn.SetReadLimit(screenMaxClientFrameBytes)
	defer wsConn.CloseNow()

	h.log(r, http.StatusSwitchingProtocols, "screen_stream_upgraded")

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var unixWriteMu sync.Mutex
	sendToHelper := func(payload []byte) error {
		unixWriteMu.Lock()
		defer unixWriteMu.Unlock()
		return writeLengthPrefixedFrame(unixConn, payload, screenSocketWriteTimeout)
	}

	requestPLI := func() {
		pli := append([]byte{screenClientControlTag}, []byte(`{"type":"pli"}`)...)
		_ = sendToHelper(pli)
	}

	outSlot := newLatestOnlyWSSender(ctx, wsConn, requestPLI)
	defer outSlot.Close()

	errCh := make(chan error, 2)

	// Helper -> WebSocket reader (zero-copy ownership transfer with pooled buffers)
	go func() {
		for {
			frame, pooled, rerr := readLengthPrefixedFramePooled(unixConn, screenMaxHelperFrameBytes)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if len(frame) == 0 {
				releasePooledFrame(pooled)
				continue
			}
			switch frame[0] {
			case screenVideoFrameTag:
				outSlot.EnqueueOwnedVideo(frame, pooled)
			case screenCursorUpdateTag:
				outSlot.EnqueueOwnedCursor(frame, pooled)
			default:
				outSlot.EnqueueOwnedControl(frame, pooled)
			}
		}
	}()

	// WebSocket -> Helper reader
	go func() {
		for {
			msgType, payload, rerr := wsConn.Read(ctx)
			if rerr != nil {
				errCh <- rerr
				return
			}
			if msgType != websocket.MessageBinary || len(payload) == 0 {
				continue
			}
			if werr := sendToHelper(payload); werr != nil {
				errCh <- werr
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
	case <-errCh:
	case <-outSlot.Done():
	}
	cancel()
	_ = unixConn.Close()
	_ = wsConn.Close(websocket.StatusNormalClosure, "")
}

type queuedScreenFrame struct {
	data   []byte
	pooled *[]byte
}

func releasePooledFrame(pooled *[]byte) {
	if pooled == nil || cap(*pooled) < screenPooledBufBytes {
		return
	}
	b := (*pooled)[:screenPooledBufBytes]
	screenFramePool.Put(&b)
}

// latestOnlyWSSender maintains a 1-frame latest-only video send slot before
// WebSocket writes so TCP/DERP head-of-line queue buildup never accumulates
// stale P-frames, while recycling pooled frame buffers without extra heap copies.
type latestOnlyWSSender struct {
	mu           sync.Mutex
	wake         chan struct{}
	done         chan struct{}
	closed       bool
	controlQueue []queuedScreenFrame
	latestCursor *queuedScreenFrame
	latestVideo  *queuedScreenFrame
	onVideoDrop  func()
}

func newLatestOnlyWSSender(ctx context.Context, ws *websocket.Conn, onVideoDrop func()) *latestOnlyWSSender {
	s := &latestOnlyWSSender{
		wake:        make(chan struct{}, 1),
		done:        make(chan struct{}),
		onVideoDrop: onVideoDrop,
	}
	go s.loop(ctx, ws)
	return s
}

func (s *latestOnlyWSSender) Done() <-chan struct{} {
	return s.done
}

func (s *latestOnlyWSSender) Close() {
	s.mu.Lock()
	s.closed = true
	for _, item := range s.controlQueue {
		releasePooledFrame(item.pooled)
	}
	s.controlQueue = nil
	if s.latestCursor != nil {
		releasePooledFrame(s.latestCursor.pooled)
		s.latestCursor = nil
	}
	if s.latestVideo != nil {
		releasePooledFrame(s.latestVideo.pooled)
		s.latestVideo = nil
	}
	s.mu.Unlock()
	s.signal()
}

func (s *latestOnlyWSSender) EnqueueControl(frame []byte) {
	cp := append([]byte(nil), frame...)
	s.EnqueueOwnedControl(cp, nil)
}

func (s *latestOnlyWSSender) EnqueueOwnedControl(frame []byte, pooled *[]byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		releasePooledFrame(pooled)
		return
	}
	if len(s.controlQueue) >= 32 {
		evicted := s.controlQueue[0]
		releasePooledFrame(evicted.pooled)
		s.controlQueue = s.controlQueue[1:]
	}
	s.controlQueue = append(s.controlQueue, queuedScreenFrame{data: frame, pooled: pooled})
	s.mu.Unlock()
	s.signal()
}

func (s *latestOnlyWSSender) EnqueueCursor(frame []byte) {
	cp := append([]byte(nil), frame...)
	s.EnqueueOwnedCursor(cp, nil)
}

func (s *latestOnlyWSSender) EnqueueOwnedCursor(frame []byte, pooled *[]byte) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		releasePooledFrame(pooled)
		return
	}
	if s.latestCursor != nil {
		releasePooledFrame(s.latestCursor.pooled)
	}
	s.latestCursor = &queuedScreenFrame{data: frame, pooled: pooled}
	s.mu.Unlock()
	s.signal()
}

func (s *latestOnlyWSSender) EnqueueVideo(frame []byte) {
	cp := append([]byte(nil), frame...)
	s.EnqueueOwnedVideo(cp, nil)
}

func (s *latestOnlyWSSender) EnqueueOwnedVideo(frame []byte, pooled *[]byte) {
	dropped := false
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		releasePooledFrame(pooled)
		return
	}
	if s.latestVideo != nil {
		dropped = true
		releasePooledFrame(s.latestVideo.pooled)
	}
	s.latestVideo = &queuedScreenFrame{data: frame, pooled: pooled}
	s.mu.Unlock()
	if dropped && s.onVideoDrop != nil {
		go s.onVideoDrop()
	}
	s.signal()
}

func (s *latestOnlyWSSender) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *latestOnlyWSSender) loop(ctx context.Context, ws *websocket.Conn) {
	defer close(s.done)
	for {
		var next *queuedScreenFrame
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if len(s.controlQueue) > 0 {
			item := s.controlQueue[0]
			s.controlQueue = s.controlQueue[1:]
			next = &item
		} else if s.latestCursor != nil {
			next = s.latestCursor
			s.latestCursor = nil
		} else if s.latestVideo != nil {
			next = s.latestVideo
			s.latestVideo = nil
		}
		s.mu.Unlock()

		if next == nil {
			select {
			case <-ctx.Done():
				return
			case <-s.wake:
				continue
			}
		}

		writeCtx, cancel := context.WithTimeout(ctx, screenSocketWriteTimeout)
		err := ws.Write(writeCtx, websocket.MessageBinary, next.data)
		cancel()
		releasePooledFrame(next.pooled)
		if err != nil {
			return
		}
	}
}

func writeLengthPrefixedFrame(conn net.Conn, payload []byte, timeout time.Duration) error {
	if len(payload) == 0 || len(payload) > screenMaxHelperFrameBytes {
		return errors.New("invalid screen frame size")
	}
	if timeout > 0 {
		_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	buffers := net.Buffers{hdr[:], payload}
	_, err := buffers.WriteTo(conn)
	return err
}

func readLengthPrefixedFramePooled(conn net.Conn, maxBytes int) ([]byte, *[]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[:]))
	if length <= 0 || length > maxBytes {
		return nil, nil, errors.New("screen frame length out of bounds")
	}
	if length <= screenPooledBufBytes {
		if pooled, ok := screenFramePool.Get().(*[]byte); ok && pooled != nil && cap(*pooled) >= length {
			slice := (*pooled)[:length]
			if _, err := io.ReadFull(conn, slice); err != nil {
				releasePooledFrame(pooled)
				return nil, nil, err
			}
			return slice, pooled, nil
		}
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, nil, err
	}
	return buf, nil, nil
}

func readLengthPrefixedFrame(conn net.Conn, maxBytes int) ([]byte, error) {
	frame, _, err := readLengthPrefixedFramePooled(conn, maxBytes)
	return frame, err
}

func writeFull(w io.Writer, data []byte) error {
	offset := 0
	for offset < len(data) {
		n, err := w.Write(data[offset:])
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		offset += n
	}
	return nil
}
