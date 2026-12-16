package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"dev.pairling/connectd/internal/ssehub"
)

const defaultMaxBodyBytes int64 = 1_000_000
const prePairMaxBodyBytes int64 = 16 * 1024
const funnelBodyAdmissionSlots = 8
const composeSyncMaxBodyBytes int64 = 2 * 1024 * 1024
const pairDropSmallFileMaxBodyBytes int64 = 10 * 1024 * 1024
const pairDropUploadChunkMaxBodyBytes int64 = 8 * 1024 * 1024
const peerNodeHeader = "X-Pairling-Peer-Node"
const internalTokenHeader = "X-Pairling-Internal-Token"
const requestIDHeader = "X-Pairling-Request-ID"
const legacyRequestIDHeader = "Pairling-Request-ID"

// peerProvenanceHeader tells pairlingd how connectd identified the peer node:
// "tagged" (the old minted tag:pairling-phone path) or "interactive" (an
// untagged, user-owned Pairling iOS node admitted via the D2 sign-in path).
// connectd deletes any inbound copy before re-injecting the resolver's value, so
// a client can never forge it.
const peerProvenanceHeader = "X-Pairling-Peer-Provenance"

const (
	provenanceTagged      = "tagged"
	provenanceInteractive = "interactive"
)

// funnelOriginHeader marks a request that arrived over the public Funnel
// listener. connectd sets it only on the funnel handler and deletes any inbound
// copy first; every other handler deletes it, so a client can never forge it.
const funnelOriginHeader = "X-Pairling-Funnel-Origin"

const pairingActivationContract = "pairling.psk.activate.v1"

// Chat attachment uploads (POST /upload) carry whole photos/short videos in
// one shot. Keep this in parity with companiond's documented legacy cap.
const chatUploadMaxBodyBytes int64 = 100 * 1024 * 1024

type ExposureMode string

const (
	ExposureModePostPair        ExposureMode = "post_pair"
	ExposureModePrePair         ExposureMode = "pre_pair"
	ExposureModePairlingConnect ExposureMode = "pairling_connect"
	// ExposureModeSSH is the loopback listener a user-supplied SSH tunnel
	// targets (SPEC-p5 §2.1). Post-pair surface only, bearer required, and
	// the /pair/* lifecycle does not exist here: SSH is an additional pipe
	// to a paired Mac, never a pairing channel.
	ExposureModeSSH ExposureMode = "ssh"
	// ExposureModeFunnelBootstrap is the public Funnel surface. It is the most
	// restrictive mode: only the minimal bootstrap claim plus health probes, with
	// no bearer post-pair fallthrough. Used only by the separate ListenFunnel
	// handler, never by the tailnet listener.
	ExposureModeFunnelBootstrap ExposureMode = "funnel_bootstrap"
)

// Logger receives metadata-only gateway events. Event intentionally excludes
// request bodies, query values, authorization values, and proof material.
type Logger interface {
	Log(Event)
}

type PeerNodeResolver interface {
	PeerNodeID(ctx context.Context, remoteAddr string) (nodeID string, provenance string, ok bool)
}

type Event struct {
	Method     string
	Path       string
	Outcome    string
	Status     int
	RequestID  string
	StreamID   string
	DurationMs int64
	Err        string
}

type requestLogCtxKey struct{}

type requestLogContext struct {
	requestID string
	startedAt time.Time
	mu        sync.Mutex
	streamID  string
	logged    atomic.Bool
}

func (rc *requestLogContext) setStreamID(id string) {
	if rc == nil {
		return
	}
	rc.mu.Lock()
	rc.streamID = id
	rc.mu.Unlock()
}

func (rc *requestLogContext) getStreamID() string {
	if rc == nil {
		return ""
	}
	rc.mu.Lock()
	id := rc.streamID
	rc.mu.Unlock()
	return id
}

func getRequestLogContext(r *http.Request) *requestLogContext {
	if r == nil {
		return nil
	}
	rc, _ := r.Context().Value(requestLogCtxKey{}).(*requestLogContext)
	return rc
}

func sanitizeRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 128 {
		return ""
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == ':'
		if !valid {
			return ""
		}
	}
	return raw
}

func resolveRequestID(r *http.Request) string {
	if r != nil {
		for _, hdr := range []string{requestIDHeader, legacyRequestIDHeader, "X-Request-ID"} {
			if id := sanitizeRequestID(r.Header.Get(hdr)); id != "" {
				return id
			}
		}
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "req_" + hex.EncodeToString(b[:])
}

var (
	gwErrBearerPattern   = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/=-]+`)
	gwErrAuthURLPattern  = regexp.MustCompile(`https://login\.tailscale\.com/a/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]+`)
	gwErrTSKeyPattern    = regexp.MustCompile(`(?i)tskey-[A-Za-z0-9._-]+`)
	gwErrSecretKVPattern = regexp.MustCompile(`(?i)(sk-[A-Za-z0-9._-]+|(?:token|secret|authorization|password)=[^\s&;]+)`)
)

func sanitizeGatewayErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(err.Error())
	if s == "" {
		return ""
	}
	s = strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s)
	s = gwErrAuthURLPattern.ReplaceAllString(s, "https://login.tailscale.com/a/[redacted]")
	s = gwErrBearerPattern.ReplaceAllString(s, "Bearer [redacted]")
	s = gwErrTSKeyPattern.ReplaceAllString(s, "[redacted]")
	s = gwErrSecretKVPattern.ReplaceAllString(s, "[redacted]")
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

type Options struct {
	Upstream         *url.URL
	MaxBodyBytes     int64
	Mode             ExposureMode
	Logger           Logger
	RateLimiter      RateLimiter
	PeerNodeResolver PeerNodeResolver
	// FunnelMacIDHash, when set, is returned in the synthesized funnel-mode
	// /health and /manifest responses so a phone can confirm it reached the Mac
	// named in its QR, without the upstream's identity fields ever being exposed.
	FunnelMacIDHash string
	// FunnelLimiter, when set, owns identity-independent rate limiting on the
	// funnel pairing paths. Used instead of RateLimiter for the funnel handler.
	FunnelLimiter *FunnelLimiter
	// GatewayToken resolves the secret that authenticates the private loopback
	// hop to pairlingd. The handler strips client copies before each injection.
	GatewayToken func() string
	// ScreenStreamSocketPath is the owner-only Unix domain socket exposed by
	// PairlingAutomation for binary WebSocket screen media & input bridging.
	ScreenStreamSocketPath string
	// UpstreamSocketPath, when set, routes HTTP traffic to pairlingd over a
	// same-UID Unix domain socket with DisableKeepAlives enabled so Python
	// worker threads never park in idle keep-alive waits.
	UpstreamSocketPath string
	// UpstreamSocketFallbackTCP allows falling back to Upstream TCP only when
	// UpstreamSocketPath does not exist on disk yet (e.g. during startup).
	// Ownership or permission failures always fail closed.
	UpstreamSocketFallbackTCP bool
	// SSEHub, when set and connected to pairlingd over connectd-bus.sock,
	// serves eligible SSE streams directly from Go via /internal/stream-open.
	// Never wired on ExposureModeFunnelBootstrap.
	SSEHub *ssehub.Hub
	// BusToken resolves the dedicated 0600 secret authenticating connectd-bus.sock
	// and /internal/stream-open (separate from INTERNAL_HOOK_TOKEN).
	BusToken func() string
}

// processFunnelBodyAdmission is shared by every Funnel handler so a second
// handler cannot multiply the number of unauthenticated request bodies being
// read concurrently. Admission is nonblocking; the public listener sheds excess
// work instead of tying up another server goroutine on a semaphore wait.
var processFunnelBodyAdmission = make(chan struct{}, funnelBodyAdmissionSlots)

type Handler struct {
	upstream         *url.URL
	maxBodyBytes     int64
	mode             ExposureMode
	logger           Logger
	rateLimiter      RateLimiter
	peerNodeResolver PeerNodeResolver
	funnelMacIDHash  string
	gatewayToken           func() string
	busToken               func() string
	screenStreamSocketPath string
	upstreamSocketPath     string
	sseHub                 *ssehub.Hub
	funnelLimiter          *FunnelLimiter
	funnelAdmission  chan struct{}
	probeClient      *http.Client
	streamOpenClient *http.Client
	proxy            *httputil.ReverseProxy
}

type RateLimiter interface {
	Allow(remoteAddr, method, path string) bool
}

const proxyBufferSize = 256 * 1024

type proxyBufferPool struct {
	pool sync.Pool
}

func (p *proxyBufferPool) Get() []byte {
	if buf, ok := p.pool.Get().(*[]byte); ok && buf != nil && len(*buf) >= proxyBufferSize {
		return *buf
	}
	return make([]byte, proxyBufferSize)
}

func (p *proxyBufferPool) Put(b []byte) {
	if cap(b) < proxyBufferSize {
		return
	}
	b = b[:proxyBufferSize]
	p.pool.Put(&b)
}

var sharedProxyBufferPool = &proxyBufferPool{}

func NewHandler(opts Options) (*Handler, error) {
	if opts.Upstream == nil {
		return nil, errors.New("upstream is required")
	}
	if opts.Upstream.Scheme != "http" && opts.Upstream.Scheme != "https" {
		return nil, errors.New("upstream scheme must be http or https")
	}
	if opts.Upstream.Host == "" {
		return nil, errors.New("upstream host is required")
	}
	if !localUpstream(opts.Upstream) {
		return nil, errors.New("upstream host must be loopback")
	}
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	mode := opts.Mode
	if mode == "" {
		mode = ExposureModePostPair
	}
	if mode != ExposureModePostPair && mode != ExposureModePrePair && mode != ExposureModePairlingConnect && mode != ExposureModeFunnelBootstrap && mode != ExposureModeSSH {
		return nil, errors.New("unknown exposure mode")
	}
	upstream := *opts.Upstream
	h := &Handler{
		upstream:               &upstream,
		maxBodyBytes:           maxBody,
		gatewayToken:           opts.GatewayToken,
		busToken:               opts.BusToken,
		screenStreamSocketPath: strings.TrimSpace(opts.ScreenStreamSocketPath),
		upstreamSocketPath:     strings.TrimSpace(opts.UpstreamSocketPath),
		sseHub:                 opts.SSEHub,
		mode:                   mode,
		logger:           opts.Logger,
		rateLimiter:      opts.RateLimiter,
		peerNodeResolver: opts.PeerNodeResolver,
		funnelMacIDHash:  opts.FunnelMacIDHash,
		funnelLimiter:    opts.FunnelLimiter,
		funnelAdmission:  processFunnelBodyAdmission,
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     250 * time.Millisecond,
		ReadBufferSize:      128 * 1024,
		WriteBufferSize:     128 * 1024,
		DisableCompression:  true,
	}
	if h.upstreamSocketPath != "" {
		sockPath := h.upstreamSocketPath
		allowTCPFallback := opts.UpstreamSocketFallbackTCP
		transport.DisableKeepAlives = true
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if err := validateOwnedMediaSocket(sockPath); err != nil {
				if allowTCPFallback && errors.Is(err, os.ErrNotExist) {
					return dialer.DialContext(ctx, network, addr)
				}
				return nil, err
			}
			return dialer.DialContext(ctx, "unix", sockPath)
		}
	}
	// FlushInterval: 0 lets httputil.ReverseProxy flush text/event-stream and
	// ContentLength == -1 streaming responses immediately (-1) while avoiding
	// per-chunk Flush() syscalls on bounded JSON and binary responses.
	h.probeClient = &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}
	h.streamOpenClient = &http.Client{
		Transport: transport,
		Timeout:   streamOpenTimeout,
	}
	h.proxy = &httputil.ReverseProxy{
		Rewrite: h.rewrite,
		ModifyResponse: func(resp *http.Response) error {
			if resp != nil && resp.Request != nil {
				if rc := getRequestLogContext(resp.Request); rc != nil && rc.requestID != "" {
					resp.Header.Set(requestIDHeader, rc.requestID)
				}
			}
			return nil
		},
		ErrorHandler:  h.proxyError,
		Transport:     transport,
		BufferPool:    sharedProxyBufferPool,
		FlushInterval: 0,
	}
	return h, nil
}

// isFunnelSynthesizedPath reports the funnel-mode GET paths connectd answers
// itself with a minimal body, so the upstream's identity, version, install
// path, and route topology never reach the public surface. /healthz shares the
// sensitive /health payload upstream, so it is synthesized too. /readyz is left
// to proxy because it is the warmup readiness probe and carries no identity.
func isFunnelSynthesizedPath(path string) bool {
	return path == "/health" || path == "/healthz" || path == "/manifest"
}

func (h *Handler) writeFunnelHealth(w http.ResponseWriter, r *http.Request, path string) {
	body := map[string]any{
		"ok":                           true,
		"pairing_activation_contracts": []string{pairingActivationContract},
	}
	if (path == "/health" || path == "/manifest") && h.funnelMacIDHash != "" {
		body["mac_id_hash"] = h.funnelMacIDHash
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(body)
	h.log(r, http.StatusOK, "funnel_synthesized")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := &requestLogContext{
		requestID: resolveRequestID(r),
		startedAt: time.Now(),
	}
	r = r.WithContext(context.WithValue(r.Context(), requestLogCtxKey{}, rc))
	w.Header().Set(requestIDHeader, rc.requestID)

	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !supportedMethod(r.Method) {
		h.reject(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if !h.allowed(r.Method, path, r.Header) {
		if h.allowedForAnyMethod(path, r.Header) {
			h.reject(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		h.reject(w, r, http.StatusNotFound, "path_not_allowed")
		return
	}
	if h.mode == ExposureModeFunnelBootstrap && r.Method == http.MethodGet && r.ContentLength != 0 {
		h.reject(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
		return
	}
	if h.mode == ExposureModeFunnelBootstrap && r.Method == http.MethodGet && isFunnelSynthesizedPath(path) {
		h.writeFunnelHealth(w, r, path)
		return
	}
	if h.mode == ExposureModeFunnelBootstrap && r.Method == http.MethodPost {
		// net/http has already validated and normalized a single
		// Content-Length value before the handler runs. A zero length means the
		// public caller omitted framing (or supplied no JSON body); transfer
		// encodings are likewise rejected so admission never buffers an
		// attacker-controlled stream without a declared finite size.
		if r.ContentLength <= 0 || len(r.TransferEncoding) != 0 {
			h.reject(w, r, http.StatusLengthRequired, "content_length_required")
			return
		}
		if r.ContentLength > prePairMaxBodyBytes {
			h.reject(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		select {
		case h.funnelAdmission <- struct{}{}:
			defer func() { <-h.funnelAdmission }()
		default:
			h.reject(w, r, http.StatusTooManyRequests, "rate_limited")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, prePairMaxBodyBytes+1))
		if err != nil || int64(len(body)) > prePairMaxBodyBytes {
			h.reject(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		if h.funnelLimiter != nil && isFunnelRateLimitedPath(path) {
			pairID := extractPairID(body)
			var release func()
			var ok bool
			if isFunnelECDHClaimPath(path) {
				release, ok = h.funnelLimiter.Acquire(pairID)
			} else {
				ok = h.funnelLimiter.Allow(pairID)
			}
			if !ok {
				h.reject(w, r, http.StatusTooManyRequests, "rate_limited")
				return
			}
			if release != nil {
				defer release()
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
	}
	if h.rateLimiter != nil && h.rateLimitPath(r.Method, path) && !h.rateLimiter.Allow(r.RemoteAddr, r.Method, path) {
		h.reject(w, r, http.StatusTooManyRequests, "rate_limited")
		return
	}
	if r.Method == http.MethodGet && path == screenStreamWSPath && isWebSocketUpgrade(r) {
		h.serveScreenStreamWS(w, r)
		return
	}
	if h.tryServeEdgeSSE(w, r, path) {
		return
	}

	bodyLimit := h.requestBodyLimit(r.Method, path)
	if bodyLimit > 0 {
		if r.ContentLength > bodyLimit {
			h.reject(w, r, http.StatusRequestEntityTooLarge, "request_too_large")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	}

	out := w
	if gz := newEdgeGzipWriter(w, r, path); gz != nil {
		defer gz.Close()
		out = gz
	}
	rec := &statusRecorder{
		ResponseWriter: out,
		status:         http.StatusOK,
		captureBody:    path == "/routez",
	}
	h.proxy.ServeHTTP(rec, r)
	if rc.logged.Load() {
		return
	}
	outcome := "forwarded"
	if path == "/routez" && rec.status >= 200 && rec.status < 400 {
		if routeResponseIsValid(rec.body.Bytes()) {
			outcome = "route_verified"
		} else {
			outcome = "validation_failed"
		}
	}
	h.log(r, rec.status, outcome)
}

func (h *Handler) rewrite(r *httputil.ProxyRequest) {
	in := r.In
	r.SetURL(h.upstream)
	r.Out.URL.Path = joinPath(h.upstream.Path, in.URL.Path)
	r.Out.URL.RawPath = ""
	if h.upstream.RawQuery == "" || in.URL.RawQuery == "" {
		r.Out.URL.RawQuery = h.upstream.RawQuery + in.URL.RawQuery
	} else {
		r.Out.URL.RawQuery = h.upstream.RawQuery + "&" + in.URL.RawQuery
	}
	r.Out.Host = h.upstream.Host
	r.Out.Header.Del("Accept-Encoding")
	r.Out.Header.Del("X-Forwarded-For")
	r.Out.Header.Del(internalTokenHeader)
	r.Out.Header.Del(busTokenHeader)
	r.Out.Header.Del(peerNodeHeader)
	r.Out.Header.Del(peerProvenanceHeader)
	r.Out.Header.Del(funnelOriginHeader)
	r.Out.Header.Del("X-Pairling-Connect-Gateway")
	if h.mode == ExposureModeFunnelBootstrap {
		r.Out.Header.Set(funnelOriginHeader, "1")
	}
	if h.mode == ExposureModeSSH {
		// SPEC-p5 §2.1: the daemon sees an honest non-loopback-tier client.
		// There is no tailnet peer identity over SSH; provenance is the
		// gateway's own attestation of the pipe.
		r.Out.Header.Set(peerProvenanceHeader, "ssh_gateway")
	}
	if h.peerNodeResolver != nil {
		if nodeID, provenance, ok := h.peerNodeResolver.PeerNodeID(in.Context(), in.RemoteAddr); ok {
			if nodeID = strings.TrimSpace(nodeID); nodeID != "" {
				r.Out.Header.Set(peerNodeHeader, nodeID)
				r.Out.Header.Set(peerProvenanceHeader, provenance)
			}
		}
	}
	if h.gatewayToken != nil {
		if token := strings.TrimSpace(h.gatewayToken()); token != "" {
			r.Out.Header.Set("X-Pairling-Connect-Gateway", "pairling-connectd")
			r.Out.Header.Set(internalTokenHeader, token)
		}
	}
	if rc := getRequestLogContext(in); rc != nil && rc.requestID != "" {
		r.Out.Header.Set(requestIDHeader, rc.requestID)
	}
	r.SetXForwarded()
}

// FunnelLimiter owns identity-independent rate limiting for the public Funnel
// claim path. The real client IP is unrecoverable over tsnet.ListenFunnel, so
// none of these limits depend on it: a global per-minute ceiling (a circuit
// breaker), a per-pair_id cap (matching the 5-attempt lockout, so a victim whose
// pair_id is unknown to an attacker is unaffected), and an in-flight ECDH
// concurrency cap (so a pair_id spray cannot force unbounded P-256/HKDF work).
type FunnelLimiter struct {
	mu           sync.Mutex
	now          func() time.Time
	window       time.Duration
	globalLimit  int
	perPairLimit int
	globalHits   []time.Time
	perPair      map[string][]time.Time
	ecdhSem      chan struct{}
}

func NewFunnelLimiter(globalPerMinute, perPairMax, ecdhConcurrency int) *FunnelLimiter {
	if globalPerMinute <= 0 {
		globalPerMinute = 120
	}
	if perPairMax <= 0 {
		perPairMax = 5
	}
	if ecdhConcurrency <= 0 {
		ecdhConcurrency = 6
	}
	return &FunnelLimiter{
		now:          time.Now,
		window:       time.Minute,
		globalLimit:  globalPerMinute,
		perPairLimit: perPairMax,
		perPair:      map[string][]time.Time{},
		ecdhSem:      make(chan struct{}, ecdhConcurrency),
	}
}

// Acquire enforces the three caps and acquires an ECDH slot. It returns a
// release func that frees the slot when the claim finishes. ok is false when any
// budget is exhausted, in which case nothing is held.
func (l *FunnelLimiter) Acquire(pairID string) (release func(), ok bool) {
	if l == nil {
		return func() {}, true
	}
	select {
	case l.ecdhSem <- struct{}{}:
	default:
		return nil, false
	}
	if !l.Allow(pairID) {
		<-l.ecdhSem
		return nil, false
	}
	return func() { <-l.ecdhSem }, true
}

// Allow consumes the Funnel request budget without taking an ECDH slot. The
// activation path uses this because it verifies an HMAC and updates SQLite,
// but it must still share the public global and per-pair spray limits.
func (l *FunnelLimiter) Allow(pairID string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)
	l.globalHits = pruneTimes(l.globalHits, cutoff)
	prior, existed := l.perPair[pairID]
	ph := pruneTimes(prior, cutoff)
	if len(l.globalHits) >= l.globalLimit || len(ph) >= l.perPairLimit {
		if len(ph) == 0 {
			if existed {
				delete(l.perPair, pairID)
			}
		} else {
			l.perPair[pairID] = ph
		}
		return false
	}
	l.globalHits = append(l.globalHits, now)
	l.perPair[pairID] = append(ph, now)
	if len(l.perPair) > 4096 {
		for k, v := range l.perPair {
			stale := true
			for _, t := range v {
				if t.After(cutoff) {
					stale = false
					break
				}
			}
			if stale {
				delete(l.perPair, k)
			}
		}
	}
	return true
}

func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

func extractPairID(body []byte) string {
	var obj struct {
		PairID string `json:"pair_id"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	return obj.PairID
}

func (h *Handler) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.Canceled) || errors.Is(r.Context().Err(), context.Canceled) {
		h.rejectErr(w, r, 499, "client_cancelled", err)
		return
	}
	h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
}

func (h *Handler) reject(w http.ResponseWriter, r *http.Request, status int, code string) {
	h.rejectErr(w, r, status, code, nil)
}

func (h *Handler) rejectErr(w http.ResponseWriter, r *http.Request, status int, code string, err error) {
	h.logWithErr(r, status, code, err)
	if rc := getRequestLogContext(r); rc != nil && rc.requestID != "" {
		w.Header().Set(requestIDHeader, rc.requestID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok": false,
		"error": map[string]string{
			"code": code,
		},
	})
}

func (h *Handler) log(r *http.Request, status int, outcome string) {
	h.logWithErr(r, status, outcome, nil)
}

func (h *Handler) logWithErr(r *http.Request, status int, outcome string, err error) {
	rc := getRequestLogContext(r)
	if rc != nil {
		rc.logged.Store(true)
	}
	if h.logger == nil {
		return
	}
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	ev := Event{
		Method:  r.Method,
		Path:    path,
		Outcome: outcome,
		Status:  status,
		Err:     sanitizeGatewayErr(err),
	}
	if rc != nil {
		ev.RequestID = rc.requestID
		ev.StreamID = rc.getStreamID()
		ev.DurationMs = time.Since(rc.startedAt).Milliseconds()
	}
	h.logger.Log(ev)
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	captureBody bool
	body        bytes.Buffer
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(payload []byte) (int, error) {
	if r.captureBody && r.body.Len() < 64<<10 {
		remaining := (64 << 10) - r.body.Len()
		captured := payload
		if len(captured) > remaining {
			captured = captured[:remaining]
		}
		_, _ = r.body.Write(captured)
	}
	return r.ResponseWriter.Write(payload)
}

func routeResponseIsValid(payload []byte) bool {
	var response struct {
		OK              bool   `json:"ok"`
		SchemaVersion   int    `json:"schema_version"`
		ContractVersion string `json:"contract_version"`
		Runtime         struct {
			Verified        bool   `json:"verified"`
			ContractVersion string `json:"contract_version"`
		} `json:"runtime"`
	}
	if json.Unmarshal(payload, &response) != nil {
		return false
	}
	return response.OK &&
		response.SchemaVersion == 1 &&
		response.ContractVersion == "pairling-runtime-v1" &&
		response.Runtime.Verified &&
		response.Runtime.ContractVersion == "pairling-runtime-v1"
}

// RouteResponseIsValid validates the bounded semantic route proof returned by
// pairlingd's same-UID control socket.
func RouteResponseIsValid(payload []byte) bool {
	return routeResponseIsValid(payload)
}

func supportedMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodPost || method == http.MethodPut || method == http.MethodDelete
}

func (h *Handler) allowed(method, path string, header http.Header) bool {
	switch h.mode {
	case ExposureModePrePair:
		return prePairAllowed(method, path)
	case ExposureModeFunnelBootstrap:
		return funnelBootstrapAllowed(method, path)
	case ExposureModePairlingConnect:
		if path == "/pair/start" {
			return false
		}
		if method == http.MethodPost && isReauthPath(path) {
			return true
		}
		if prePairAllowed(method, path) {
			return true
		}
		return hasBearer(header) && Allowed(method, path)
	case ExposureModeSSH:
		if pairLifecyclePath(path) {
			return false
		}
		return hasBearer(header) && Allowed(method, path)
	default:
		return Allowed(method, path)
	}
}

// pairLifecyclePath matches every /pair/* endpoint. Pairing over SSH does
// not exist (SPEC-p5 §2.3): the route can only be added to an already
// paired Mac, which keeps /pair/start and the App Attest gate intact.
func pairLifecyclePath(path string) bool {
	return strings.HasPrefix(path, "/pair/")
}

func (h *Handler) allowedForAnyMethod(path string, header http.Header) bool {
	switch h.mode {
	case ExposureModePrePair:
		return prePairAllowed(http.MethodGet, path) || prePairAllowed(http.MethodPost, path)
	case ExposureModeFunnelBootstrap:
		return funnelBootstrapAllowed(http.MethodGet, path) || funnelBootstrapAllowed(http.MethodPost, path)
	case ExposureModePairlingConnect:
		if path == "/pair/start" {
			return true
		}
		if isReauthPath(path) {
			return true
		}
		if prePairAllowed(http.MethodGet, path) || prePairAllowed(http.MethodPost, path) {
			return true
		}
		return hasBearer(header) && allowedForAnyMethod(path)
	case ExposureModeSSH:
		if pairLifecyclePath(path) {
			return false
		}
		return hasBearer(header) && allowedForAnyMethod(path)
	default:
		return allowedForAnyMethod(path)
	}
}

func (h *Handler) requestBodyLimit(method, path string) int64 {
	if method == http.MethodPost && isPrePairClaimPath(path) && (h.mode == ExposureModePrePair || h.mode == ExposureModePairlingConnect || h.mode == ExposureModeFunnelBootstrap) {
		if h.maxBodyBytes <= 0 || prePairMaxBodyBytes < h.maxBodyBytes {
			return prePairMaxBodyBytes
		}
	}
	if method == http.MethodPost && isReauthPath(path) && h.mode == ExposureModePairlingConnect {
		if h.maxBodyBytes <= 0 || prePairMaxBodyBytes < h.maxBodyBytes {
			return prePairMaxBodyBytes
		}
	}
	if method == http.MethodPost && path == "/pairdrop/files" {
		if h.maxBodyBytes <= 0 || h.maxBodyBytes < pairDropSmallFileMaxBodyBytes {
			return pairDropSmallFileMaxBodyBytes
		}
	}
	if method == http.MethodPost && (path == "/compose/recordings/sync" || path == "/outbox/drafts/sync" || path == "/outbox/transcripts/clean" || path == "/outbox/think/turn" || path == "/outbox/think/compare" || path == "/outbox/think/merge" || path == "/outbox/think/distill") {
		if h.maxBodyBytes <= 0 || h.maxBodyBytes < composeSyncMaxBodyBytes {
			return composeSyncMaxBodyBytes
		}
	}
	if method == http.MethodPost && path == "/upload" {
		if h.maxBodyBytes <= 0 || h.maxBodyBytes < chatUploadMaxBodyBytes {
			return chatUploadMaxBodyBytes
		}
	}
	if method == http.MethodPut && pairDropUploadBytesPath(path) {
		if h.maxBodyBytes <= 0 || h.maxBodyBytes < pairDropUploadChunkMaxBodyBytes {
			return pairDropUploadChunkMaxBodyBytes
		}
	}
	return h.maxBodyBytes
}

func (h *Handler) rateLimitPath(method, path string) bool {
	if h.mode == ExposureModeSSH {
		return true
	}
	return method == http.MethodPost &&
		(isPrePairClaimPath(path) || isReauthPath(path)) &&
		(h.mode == ExposureModePrePair || h.mode == ExposureModePairlingConnect || h.mode == ExposureModeFunnelBootstrap)
}

func prePairAllowed(method, path string) bool {
	switch method {
	case http.MethodGet:
		return prePairGetPaths[path]
	case http.MethodPost:
		return prePairPostPaths[path]
	default:
		return false
	}
}

// funnelBootstrapAllowed is the public Funnel surface: the most restrictive mode.
// It is a strict subset of the pre-pair set, declared explicitly so it can never
// inherit a widening of prePairGetPaths/prePairPostPaths. It excludes /routez,
// /pair/start, and the reauth paths. There is no bearer post-pair fallthrough.
func funnelBootstrapAllowed(method, path string) bool {
	switch method {
	case http.MethodGet:
		return funnelBootstrapGetPaths[path]
	case http.MethodPost:
		return funnelBootstrapPostPaths[path]
	default:
		return false
	}
}

var funnelBootstrapGetPaths = map[string]bool{
	"/health":   true,
	"/healthz":  true,
	"/readyz":   true,
	"/manifest": true,
}

var funnelBootstrapPostPaths = map[string]bool{
	"/pair/psk-activate": true,
	"/pair/psk-claim-v2": true,
}

func isPrePairClaimPath(path string) bool {
	return path == "/pair/psk-activate" || path == "/pair/psk-claim-v2" || path == "/pair/knock"
}

func isFunnelECDHClaimPath(path string) bool {
	return path == "/pair/psk-claim-v2"
}

func isFunnelRateLimitedPath(path string) bool {
	return isFunnelECDHClaimPath(path) || path == "/pair/psk-activate"
}

func isReauthPath(path string) bool {
	return path == "/pair/reauth-challenge" || path == "/pair/reauth-claim"
}

func hasBearer(header http.Header) bool {
	return strings.HasPrefix(header.Get("Authorization"), "Bearer ")
}

func Allowed(method, path string) bool {
	if !supportedMethod(method) {
		return false
	}
	if containsEscapedPathSeparator(path) {
		return false
	}
	switch method {
	case http.MethodGet:
		return getPaths[path] || dynamicGETPath(path)
	case http.MethodPost:
		return postPaths[path] || dynamicPOSTPath(path)
	case http.MethodPut:
		return dynamicPUTPath(path)
	case http.MethodDelete:
		return dynamicDELETEPath(path)
	default:
		return false
	}
}

func allowedForAnyMethod(path string) bool {
	if containsEscapedPathSeparator(path) {
		return false
	}
	return getPaths[path] || postPaths[path] || dynamicGETPath(path) || dynamicPOSTPath(path) || dynamicPUTPath(path) || dynamicDELETEPath(path)
}

func containsEscapedPathSeparator(path string) bool {
	lower := strings.ToLower(path)
	return strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c")
}

func localUpstream(upstream *url.URL) bool {
	host := upstream.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func dynamicGETPath(path string) bool {
	return sessionExportPath(path) || pairDropFileContentPath(path) || pairDropFileThumbnailPath(path) || pairDropFileItemPath(path) || pairDropUploadItemPath(path) || pickerMemoryItemPath(path) || promptPresetItemPath(path) || raceItemPath(path)
}

func dynamicPOSTPath(path string) bool {
	return pairDropAttachPath(path) || pairDropFileUpdatePath(path) || pairDropUploadCompletePath(path) || pickerMemoryItemPath(path) || pickerMcpRestartPath(path) || raceFinishPath(path)
}

func dynamicPUTPath(path string) bool {
	return pairDropUploadBytesPath(path)
}

func dynamicDELETEPath(path string) bool {
	return pairDropFileItemPath(path) || pairDropUploadItemPath(path) || pickerMemoryItemPath(path) || promptPresetItemPath(path)
}

// raceItemPath matches /sessions/race/{id}: one segment, no nesting.
func raceItemPath(path string) bool {
	if !strings.HasPrefix(path, "/sessions/race/") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/sessions/race/")
	return suffix != "" && !strings.Contains(suffix, "/")
}

// raceFinishPath matches /sessions/race/{id}/finish.
func raceFinishPath(path string) bool {
	if !strings.HasPrefix(path, "/sessions/race/") || !strings.HasSuffix(path, "/finish") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/sessions/race/"), "/finish")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

// promptPresetItemPath matches /prompt-presets/{slug}: one segment, no nesting.
func promptPresetItemPath(path string) bool {
	if !strings.HasPrefix(path, "/prompt-presets/") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/prompt-presets/")
	return suffix != "" && !strings.Contains(suffix, "/")
}

func sessionExportPath(path string) bool {
	return strings.HasPrefix(path, "/sessions/") && strings.HasSuffix(path, "/export")
}

func pickerMemoryItemPath(path string) bool {
	if !strings.HasPrefix(path, "/pickers/memory/") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/pickers/memory/")
	return suffix != "" && !strings.Contains(suffix, "/")
}

func pickerMcpRestartPath(path string) bool {
	if !strings.HasPrefix(path, "/pickers/mcp/") || !strings.HasSuffix(path, "/restart") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pickers/mcp/"), "/restart")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropFileItemPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/files/") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/pairdrop/files/")
	return suffix != "" && suffix != "batch-delete" && suffix != "folders" && !strings.Contains(suffix, "/")
}

func pairDropFileUpdatePath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/files/") || !strings.HasSuffix(path, "/update") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/files/"), "/update")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropFileContentPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/files/") || !strings.HasSuffix(path, "/content") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/files/"), "/content")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropFileThumbnailPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/files/") || !strings.HasSuffix(path, "/thumbnail") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/files/"), "/thumbnail")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropAttachPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/files/") || !strings.HasSuffix(path, "/attach") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/files/"), "/attach")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropUploadItemPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/uploads/") {
		return false
	}
	suffix := strings.TrimPrefix(path, "/pairdrop/uploads/")
	return suffix != "" && !strings.Contains(suffix, "/")
}

func pairDropUploadBytesPath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/uploads/") || !strings.HasSuffix(path, "/bytes") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/uploads/"), "/bytes")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

func pairDropUploadCompletePath(path string) bool {
	if !strings.HasPrefix(path, "/pairdrop/uploads/") || !strings.HasSuffix(path, "/complete") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(path, "/pairdrop/uploads/"), "/complete")
	inner = strings.Trim(inner, "/")
	return inner != "" && !strings.Contains(inner, "/")
}

// getPaths moved to routes_generated.go (source: mac/companiond/route_registry.py).

// postPaths moved to routes_generated.go (source: mac/companiond/route_registry.py).

var prePairGetPaths = map[string]bool{
	"/health":            true,
	"/healthz":           true,
	"/readyz":            true,
	"/routez":            true,
	"/manifest":          true,
	"/pair/knock-status": true,
}

var prePairPostPaths = map[string]bool{
	"/pair/psk-activate": true,
	"/pair/psk-claim-v2": true,
	"/pair/knock":        true,
}

const (
	memoryRateLimiterMaxKeys          = 512
	memoryRateLimiterGlobalMultiplier = 16
	defaultRateLimiterSweepInterval   = 60 * time.Second
)

type MemoryRateLimiter struct {
	mu            sync.Mutex
	limit         int
	globalLimit   int
	maxKeys       int
	window        time.Duration
	sweepInterval time.Duration
	lastSweep     time.Time
	hits          map[string][]time.Time
	now           func() time.Time
}

func NewMemoryRateLimiter(limit int, window time.Duration) *MemoryRateLimiter {
	if limit <= 0 {
		limit = 20
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	globalLimit := limit * memoryRateLimiterGlobalMultiplier
	if globalLimit < limit {
		globalLimit = limit
	}
	return &MemoryRateLimiter{
		limit:         limit,
		globalLimit:   globalLimit,
		maxKeys:       memoryRateLimiterMaxKeys,
		window:        window,
		sweepInterval: defaultRateLimiterSweepInterval,
		hits:          map[string][]time.Time{},
		now:           time.Now,
	}
}

func (l *MemoryRateLimiter) Allow(remoteAddr, method, path string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-l.window)

	sweepInterval := l.sweepInterval
	if sweepInterval <= 0 {
		sweepInterval = defaultRateLimiterSweepInterval
	}
	if l.lastSweep.IsZero() {
		l.lastSweep = now
	} else if now.Sub(l.lastSweep) >= sweepInterval {
		l.sweepExpiredLocked(cutoff)
		l.lastSweep = now
	}

	source := rateLimitSource(remoteAddr)
	globalKey := source + "|*"
	routeKey := source + "|" + method + "|" + rateLimitRouteClass(path)

	gHits := l.pruneKeyLocked(globalKey, cutoff)
	rHits := l.pruneKeyLocked(routeKey, cutoff)
	if len(gHits) >= l.globalLimit || len(rHits) >= l.limit {
		return false
	}

	newKeys := l.missingKeyCountLocked(globalKey, routeKey)
	if len(l.hits)+newKeys > l.maxKeys {
		// Reclaim any expired idle keys before rejecting on capacity.
		l.sweepExpiredLocked(cutoff)
		l.lastSweep = now
		gHits = l.hits[globalKey]
		rHits = l.hits[routeKey]
		newKeys = l.missingKeyCountLocked(globalKey, routeKey)
		if len(l.hits)+newKeys > l.maxKeys {
			return false
		}
	}

	l.hits[globalKey] = append(gHits, now)
	l.hits[routeKey] = append(rHits, now)
	return true
}

func (l *MemoryRateLimiter) missingKeyCountLocked(globalKey, routeKey string) int {
	newKeys := 0
	if _, exists := l.hits[globalKey]; !exists {
		newKeys++
	}
	if routeKey != globalKey {
		if _, exists := l.hits[routeKey]; !exists {
			newKeys++
		}
	}
	return newKeys
}

func (l *MemoryRateLimiter) pruneKeyLocked(key string, cutoff time.Time) []time.Time {
	timestamps, exists := l.hits[key]
	if !exists {
		return nil
	}
	kept := pruneChronologicalTimes(timestamps, cutoff)
	if len(kept) == 0 {
		delete(l.hits, key)
		return nil
	}
	l.hits[key] = kept
	return kept
}

func (l *MemoryRateLimiter) sweepExpiredLocked(cutoff time.Time) {
	for key, timestamps := range l.hits {
		kept := pruneChronologicalTimes(timestamps, cutoff)
		if len(kept) == 0 {
			delete(l.hits, key)
		} else {
			l.hits[key] = kept
		}
	}
}

// pruneChronologicalTimes drops timestamps <= cutoff in amortized O(1) per
// request by advancing the slice head over monotonic entries, compacting only
// when slack capacity grows large.
func pruneChronologicalTimes(timestamps []time.Time, cutoff time.Time) []time.Time {
	n := len(timestamps)
	if n == 0 {
		return nil
	}
	if !timestamps[n-1].After(cutoff) {
		return nil
	}
	idx := 0
	for idx < n && !timestamps[idx].After(cutoff) {
		idx++
	}
	kept := timestamps[idx:]
	if cap(kept) > 64 && len(kept)*2 < cap(kept) {
		compacted := make([]time.Time, len(kept))
		copy(compacted, kept)
		return compacted
	}
	return kept
}

func rateLimitSource(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || host == "" {
		return remoteAddr
	}
	return host
}

func rateLimitRouteClass(path string) string {
	switch {
	case raceFinishPath(path):
		return "/sessions/race/*/finish"
	case raceItemPath(path):
		return "/sessions/race/*"
	case sessionExportPath(path):
		return "/sessions/*/export"
	case pairDropFileContentPath(path):
		return "/pairdrop/files/*/content"
	case pairDropFileThumbnailPath(path):
		return "/pairdrop/files/*/thumbnail"
	case pairDropFileUpdatePath(path):
		return "/pairdrop/files/*/update"
	case pairDropAttachPath(path):
		return "/pairdrop/files/*/attach"
	case pairDropFileItemPath(path):
		return "/pairdrop/files/*"
	case pairDropUploadBytesPath(path):
		return "/pairdrop/uploads/*/bytes"
	case pairDropUploadCompletePath(path):
		return "/pairdrop/uploads/*/complete"
	case pairDropUploadItemPath(path):
		return "/pairdrop/uploads/*"
	case promptPresetItemPath(path):
		return "/prompt-presets/*"
	case strings.HasPrefix(path, "/pickers/memory/"):
		return "/pickers/memory/*"
	case strings.HasPrefix(path, "/pickers/mcp/") && strings.HasSuffix(path, "/restart"):
		return "/pickers/mcp/*/restart"
	default:
		return path
	}
}

func joinPath(base, path string) string {
	if base == "" || base == "/" {
		if path == "" {
			return "/"
		}
		return path
	}
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}
