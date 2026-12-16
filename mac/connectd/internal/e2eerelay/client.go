package e2eerelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MaxEnvelopeBytes = 256 * 1024
	// Cap raw upstream response bytes so InnerResponse (base64 -> JSON -> AEAD -> base64)
	// always fits safely below MaxEnvelopeBytes (256 KiB).
	maxUpstreamRawBodyBytes  = 140 * 1024
	hkdfSalt                 = "pairling.e2ee.salt.v1"
	maxConcurrentEnvelopes   = 8
	defaultStreamIdleTimeout = 90 * time.Second

	headerMacStreamToken       = "X-Pairling-Mac-Stream-Token"
	headerMacTimestamp         = "X-Pairling-Mac-Timestamp"
	headerMacRegistrationProof = "X-Pairling-Mac-Registration-Proof"
)

var defaultStreamHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

// SealedEnvelope matches the Go E2EE router and Swift CryptoKit client wire shape.
type SealedEnvelope struct {
	ReqID           string `json:"req_id"`
	MacID           string `json:"mac_id"`
	EphemeralPubB64 string `json:"ephemeral_pub_b64"`
	NonceB64        string `json:"nonce_b64"`
	CiphertextB64   string `json:"ciphertext_b64"`
}

// InnerRequest is serialized as JSON and sealed inside SealedEnvelope.CiphertextB64.
type InnerRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// InnerResponse is serialized as JSON and sealed back to the phone/extension.
type InnerResponse struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

// ClientStats exposes bounded atomic telemetry for connectd E2EE relay operations.
type ClientStats struct {
	EnvelopesHandled   uint64 `json:"envelopes_handled"`
	EnvelopesSucceeded uint64 `json:"envelopes_succeeded"`
	EnvelopeErrors     uint64 `json:"envelope_errors"`
	MalformedFrames    uint64 `json:"malformed_frames"`
	DisallowedPaths    uint64 `json:"disallowed_paths"`
	UpstreamErrors     uint64 `json:"upstream_errors"`
	UpstreamTooLarge   uint64 `json:"upstream_too_large"`
	ReplyErrors        uint64 `json:"reply_errors"`
	StreamConnects     uint64 `json:"stream_connects"`
	StreamDisconnects  uint64 `json:"stream_disconnects"`
}

var errReplyEnvelopeTooLarge = errors.New("reply envelope too large")

var allowedShortExtensionRouteMethods = map[string]string{
	"/health":                http.MethodGet,
	"/readyz":                http.MethodGet,
	"/sessions-catalog":      http.MethodGet,
	"/fleet/digest":          http.MethodGet,
	"/notification-context":  http.MethodGet,
	"/push/permission/allow": http.MethodPost,
	"/push/permission/deny":  http.MethodPost,
	"/push/reply":            http.MethodPost,
	"/push/ptt-token":        http.MethodPost,
	"/sigint":                http.MethodPost,
	"/send-text":             http.MethodPost,
	"/answer-question":       http.MethodPost,
}

// allowedUpstreamForwardHeaders explicitly allowlists safe client headers so
// remote E2EE envelopes can never spoof internal loopback/gateway headers.
var allowedUpstreamForwardHeaders = map[string]bool{
	"authorization":                    true,
	"content-type":                     true,
	"x-pairling-device-stream-contract": true,
	"x-pairling-action-id":             true,
	"x-pairling-action-kind":           true,
	"x-pairling-client-sent-at":        true,
	"x-pairling-app-build":             true,
	"x-pairling-app-source-revision":   true,
	"x-pairling-request-id":            true,
	"pairling-install-id":              true,
	"pairling-request-id":              true,
	"pairling-timestamp":               true,
	"pairling-body-sha256":             true,
	"pairling-proof":                   true,
}

func parseAllowedE2EEPath(rawPath string) (string, bool) {
	if !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "//") {
		return "", false
	}
	if strings.ContainsAny(rawPath, "#\\\r\n") {
		return "", false
	}
	u, err := url.Parse(rawPath)
	if err != nil || u.Path == "" || u.RawPath != "" || u.Opaque != "" {
		return "", false
	}
	if u.Scheme != "" || u.Host != "" || u.User != nil || u.Fragment != "" {
		return "", false
	}
	rawPathPart := rawPath
	if qIdx := strings.IndexByte(rawPathPart, '?'); qIdx >= 0 {
		rawPathPart = rawPathPart[:qIdx]
	}
	if rawPathPart != u.Path || path.Clean(u.Path) != u.Path {
		return "", false
	}
	if _, ok := allowedShortExtensionRouteMethods[u.Path]; !ok {
		return "", false
	}
	return u.Path, true
}

func IsAllowedE2EEPath(rawPath string) bool {
	_, ok := parseAllowedE2EEPath(rawPath)
	return ok
}

func IsAllowedE2EERoute(method, rawPath string) bool {
	canonicalPath, ok := parseAllowedE2EEPath(rawPath)
	if !ok {
		return false
	}
	expected, exists := allowedShortExtensionRouteMethods[canonicalPath]
	return exists && strings.ToUpper(strings.TrimSpace(method)) == expected
}

// ComputeRegistrationProof computes the domain-separated HMAC-SHA256 proof
// expected by relay/e2ee-router on GET /v1/e2ee/mac/stream.
func ComputeRegistrationProof(macAuthSecret, macID, timestampUnix, streamToken string) string {
	key := strings.TrimSpace(macAuthSecret)
	if key == "" {
		key = streamToken
	}
	tokenDigest := sha256.Sum256([]byte(streamToken))
	canonical := "pairling.e2ee.register.v1|" + macID + "|" + timestampUnix + "|" + hex.EncodeToString(tokenDigest[:])
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

func DeriveDirectionKeys(sharedSecret []byte, macID, reqID string) (reqKey, respKey []byte, err error) {
	reqKey = make([]byte, chacha20poly1305.KeySize)
	respKey = make([]byte, chacha20poly1305.KeySize)
	reqReader := hkdf.New(sha256.New, sharedSecret, []byte(hkdfSalt), []byte("pairling.e2ee.req.v1|"+macID+"|"+reqID))
	if _, err = io.ReadFull(reqReader, reqKey); err != nil {
		return nil, nil, err
	}
	respReader := hkdf.New(sha256.New, sharedSecret, []byte(hkdfSalt), []byte("pairling.e2ee.resp.v1|"+macID+"|"+reqID))
	if _, err = io.ReadFull(respReader, respKey); err != nil {
		return nil, nil, err
	}
	return reqKey, respKey, nil
}

func envelopeAAD(macID, reqID string) []byte {
	return []byte("pairling.e2ee.v1|" + macID + "|" + reqID)
}

func SealWithKey(key, plaintext, nonce, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, aad), nil
}

func OpenWithKey(key, ciphertext, nonce, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, aad)
}

// SealRequest seals an InnerRequest from a phone/extension to a Mac's X25519 public key.
func SealRequest(macPub *ecdh.PublicKey, macID, reqID string, inner InnerRequest) (SealedEnvelope, []byte, error) {
	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SealedEnvelope{}, nil, err
	}
	shared, err := ephemeralPriv.ECDH(macPub)
	if err != nil {
		return SealedEnvelope{}, nil, err
	}
	reqKey, respKey, err := DeriveDirectionKeys(shared, macID, reqID)
	if err != nil {
		return SealedEnvelope{}, nil, err
	}
	plaintext, err := json.Marshal(inner)
	if err != nil {
		return SealedEnvelope{}, nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return SealedEnvelope{}, nil, err
	}
	ct, err := SealWithKey(reqKey, plaintext, nonce, envelopeAAD(macID, reqID))
	if err != nil {
		return SealedEnvelope{}, nil, err
	}
	env := SealedEnvelope{
		ReqID:           reqID,
		MacID:           macID,
		EphemeralPubB64: base64.StdEncoding.EncodeToString(ephemeralPriv.PublicKey().Bytes()),
		NonceB64:        base64.StdEncoding.EncodeToString(nonce),
		CiphertextB64:   base64.StdEncoding.EncodeToString(ct),
	}
	return env, respKey, nil
}

// OpenResponse decrypts a Mac's SealedEnvelope response using the response key
// derived when sealing the original request.
func OpenResponse(respKey []byte, env SealedEnvelope) (InnerResponse, error) {
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return InnerResponse{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return InnerResponse{}, err
	}
	pt, err := OpenWithKey(respKey, ct, nonce, envelopeAAD(env.MacID, env.ReqID))
	if err != nil {
		return InnerResponse{}, err
	}
	var out InnerResponse
	if err := json.Unmarshal(pt, &out); err != nil {
		return InnerResponse{}, err
	}
	return out, nil
}

// Client holds one persistent outbound HTTP stream to the E2EE reverse-stream
// router, decrypting short-extension requests, forwarding allowlisted calls to
// local companiond, and posting back sealed responses.
type Client struct {
	RelayBaseURL           string
	UpstreamBaseURL        string
	MacID                  string
	StreamToken            string
	MacAuthSecret          string
	PrivateKey             *ecdh.PrivateKey
	HTTPClient             *http.Client
	StreamHTTPClient       *http.Client
	StreamIdleTimeout      time.Duration
	MaxConcurrentEnvelopes int
	OnStateChange          func(state string, err error)
	Logf                   func(format string, args ...any)

	envelopesHandled   atomic.Uint64
	envelopesSucceeded atomic.Uint64
	envelopeErrors     atomic.Uint64
	malformedFrames    atomic.Uint64
	disallowedPaths    atomic.Uint64
	upstreamErrors     atomic.Uint64
	upstreamTooLarge   atomic.Uint64
	replyErrors        atomic.Uint64
	streamConnects     atomic.Uint64
	streamDisconnects  atomic.Uint64
}

// Stats returns a point-in-time snapshot of bounded E2EE worker counters.
func (c *Client) Stats() ClientStats {
	return ClientStats{
		EnvelopesHandled:   c.envelopesHandled.Load(),
		EnvelopesSucceeded: c.envelopesSucceeded.Load(),
		EnvelopeErrors:     c.envelopeErrors.Load(),
		MalformedFrames:    c.malformedFrames.Load(),
		DisallowedPaths:    c.disallowedPaths.Load(),
		UpstreamErrors:     c.upstreamErrors.Load(),
		UpstreamTooLarge:   c.upstreamTooLarge.Load(),
		ReplyErrors:        c.replyErrors.Load(),
		StreamConnects:     c.streamConnects.Load(),
		StreamDisconnects:  c.streamDisconnects.Load(),
	}
}

func (c *Client) logEvent(event, reqID, route, reason string) {
	logf := c.Logf
	if logf == nil {
		logf = log.Printf
	}
	rec := map[string]any{
		"component": "e2eerelay",
		"event":     event,
		"mac_id":    c.MacID,
	}
	if reqID != "" {
		if len(reqID) > 128 {
			rec["req_id"] = reqID[:128]
		} else {
			rec["req_id"] = reqID
		}
	}
	if route != "" {
		rec["route"] = route
	}
	if reason != "" {
		rec["reason"] = reason
	}
	if encoded, err := json.Marshal(rec); err == nil {
		logf("%s", string(encoded))
	}
}

func sanitizeRouteForLog(rawPath string) string {
	u, err := url.Parse(rawPath)
	if err != nil || u.Path == "" {
		return "<invalid>"
	}
	if len(u.Path) > 64 {
		return u.Path[:64]
	}
	return u.Path
}

func redactedErrClass(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, errReplyEnvelopeTooLarge) {
		return "reply_envelope_too_large"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return "context_canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return "network_timeout"
		}
		return "network_error"
	}
	return fmt.Sprintf("%T", err)
}

func (c *Client) resolvedMacAuthSecret() string {
	if trimmed := strings.TrimSpace(c.MacAuthSecret); trimmed != "" {
		return trimmed
	}
	return strings.TrimSpace(os.Getenv("PAIRLING_E2EE_MAC_AUTH_SECRET"))
}

func (c *Client) HandleEnvelope(ctx context.Context, env SealedEnvelope) (SealedEnvelope, error) {
	c.envelopesHandled.Add(1)
	if env.MacID != c.MacID {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "mac_id_mismatch")
		return SealedEnvelope{}, errors.New("mac_id mismatch")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(env.EphemeralPubB64)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "invalid_ephemeral_pub_b64")
		return SealedEnvelope{}, err
	}
	peerPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "invalid_ephemeral_pub_key")
		return SealedEnvelope{}, err
	}
	shared, err := c.PrivateKey.ECDH(peerPub)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "ecdh_failed")
		return SealedEnvelope{}, err
	}
	reqKey, respKey, err := DeriveDirectionKeys(shared, env.MacID, env.ReqID)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "key_derivation_failed")
		return SealedEnvelope{}, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "invalid_nonce_b64")
		return SealedEnvelope{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "invalid_ciphertext_b64")
		return SealedEnvelope{}, err
	}
	aad := envelopeAAD(env.MacID, env.ReqID)
	pt, err := OpenWithKey(reqKey, ct, nonce, aad)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "aead_open_failed")
		return SealedEnvelope{}, fmt.Errorf("aead open failed: %w", err)
	}

	var innerReq InnerRequest
	if err := json.Unmarshal(pt, &innerReq); err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, "", "invalid_inner_request_json")
		return SealedEnvelope{}, err
	}

	innerResp := c.dispatchUpstream(ctx, env.ReqID, innerReq)
	sealedResp, err := c.sealInnerResponse(env, respKey, aad, sanitizeRouteForLog(innerReq.Path), innerResp)
	if err != nil {
		return SealedEnvelope{}, err
	}
	if encoded, encErr := json.Marshal(sealedResp); encErr == nil && len(encoded) > MaxEnvelopeBytes {
		c.upstreamTooLarge.Add(1)
		c.logEvent("envelope_response_too_large", env.ReqID, sanitizeRouteForLog(innerReq.Path), "e2ee_response_too_large")
		sealedResp, err = c.sealInnerResponse(env, respKey, aad, sanitizeRouteForLog(innerReq.Path), e2eeResponseTooLargeInner())
		if err != nil {
			return SealedEnvelope{}, err
		}
	}
	c.envelopesSucceeded.Add(1)
	return sealedResp, nil
}

func (c *Client) sealInnerResponse(env SealedEnvelope, respKey, aad []byte, safeRoute string, innerResp InnerResponse) (SealedEnvelope, error) {
	respPlain, err := json.Marshal(innerResp)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, safeRoute, "marshal_inner_response_failed")
		return SealedEnvelope{}, err
	}
	respNonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(respNonce); err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, safeRoute, "nonce_generation_failed")
		return SealedEnvelope{}, err
	}
	respCT, err := SealWithKey(respKey, respPlain, respNonce, aad)
	if err != nil {
		c.envelopeErrors.Add(1)
		c.logEvent("handle_envelope_failed", env.ReqID, safeRoute, "aead_seal_failed")
		return SealedEnvelope{}, err
	}
	return SealedEnvelope{
		ReqID:           env.ReqID,
		MacID:           env.MacID,
		EphemeralPubB64: env.EphemeralPubB64,
		NonceB64:        base64.StdEncoding.EncodeToString(respNonce),
		CiphertextB64:   base64.StdEncoding.EncodeToString(respCT),
	}, nil
}

func e2eeResponseTooLargeInner() InnerResponse {
	body := `{"ok":false,"error":{"code":"e2ee_response_too_large","message":"Upstream response exceeded the 256 KB E2EE relay envelope limit."}}`
	return InnerResponse{
		Status:  http.StatusBadGateway,
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyB64: base64.StdEncoding.EncodeToString([]byte(body)),
	}
}

func (c *Client) dispatchUpstream(ctx context.Context, reqID string, req InnerRequest) InnerResponse {
	safeRoute := sanitizeRouteForLog(req.Path)
	canonicalPath, ok := parseAllowedE2EEPath(req.Path)
	if !ok {
		c.disallowedPaths.Add(1)
		c.logEvent("dispatch_upstream_disallowed", reqID, safeRoute, "e2ee_endpoint_not_allowed")
		body := `{"ok":false,"error":{"code":"e2ee_endpoint_not_allowed","message":"Endpoint is not permitted over the 256 KB E2EE relay."}}`
		return InnerResponse{
			Status:  http.StatusForbidden,
			Headers: map[string]string{"Content-Type": "application/json"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte(body)),
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	expectedMethod := allowedShortExtensionRouteMethods[canonicalPath]
	if method != expectedMethod {
		c.logEvent("dispatch_upstream_bad_method", reqID, safeRoute, "method_not_allowed")
		body := `{"ok":false,"error":{"code":"method_not_allowed","message":"HTTP method is not permitted for this E2EE relay endpoint."}}`
		return InnerResponse{
			Status: http.StatusMethodNotAllowed,
			Headers: map[string]string{
				"Content-Type": "application/json",
				"Allow":        expectedMethod,
			},
			BodyB64: base64.StdEncoding.EncodeToString([]byte(body)),
		}
	}

	var bodyBytes []byte
	if req.BodyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.BodyB64)
		if err != nil {
			c.logEvent("dispatch_upstream_bad_body", reqID, safeRoute, "invalid_body_b64")
			return InnerResponse{Status: http.StatusBadRequest}
		}
		bodyBytes = decoded
	}

	target := strings.TrimRight(c.UpstreamBaseURL, "/") + req.Path
	httpReq, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		c.upstreamErrors.Add(1)
		c.logEvent("dispatch_upstream_request_build_failed", reqID, safeRoute, redactedErrClass(err))
		return InnerResponse{Status: http.StatusBadRequest}
	}
	for k, v := range req.Headers {
		trimmed := strings.TrimSpace(k)
		lower := strings.ToLower(trimmed)
		if allowedUpstreamForwardHeaders[lower] {
			httpReq.Header.Set(trimmed, v)
		}
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		c.upstreamErrors.Add(1)
		c.logEvent("dispatch_upstream_failed", reqID, safeRoute, redactedErrClass(err))
		return InnerResponse{Status: http.StatusBadGateway}
	}
	defer resp.Body.Close()

	// Cap plaintext response so double-base64 + AEAD + JSON fits strictly below 256 KB.
	limited, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamRawBodyBytes+1))
	if readErr != nil {
		c.upstreamErrors.Add(1)
		c.logEvent("dispatch_upstream_read_failed", reqID, safeRoute, redactedErrClass(readErr))
		return InnerResponse{Status: http.StatusBadGateway}
	}
	if len(limited) > maxUpstreamRawBodyBytes {
		c.upstreamTooLarge.Add(1)
		c.logEvent("dispatch_upstream_too_large", reqID, safeRoute, "e2ee_response_too_large")
		return e2eeResponseTooLargeInner()
	}
	outHeaders := map[string]string{}
	if ct := strings.TrimSpace(resp.Header.Get("Content-Type")); ct != "" && len(ct) <= 256 {
		outHeaders["Content-Type"] = ct
	}
	return InnerResponse{
		Status:  resp.StatusCode,
		Headers: outHeaders,
		BodyB64: base64.StdEncoding.EncodeToString(limited),
	}
}

// RunOnce opens one persistent reverse stream and processes envelopes until ctx
// is canceled or the stream closes.
func (c *Client) RunOnce(ctx context.Context) error {
	streamCtx, streamCancel := context.WithCancel(ctx)
	defer streamCancel()

	streamURL := fmt.Sprintf("%s/v1/e2ee/mac/stream?mac_id=%s", strings.TrimRight(c.RelayBaseURL, "/"), url.QueryEscape(c.MacID))
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, streamURL, nil)
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req.Header.Set(headerMacStreamToken, c.StreamToken)
	req.Header.Set(headerMacTimestamp, ts)
	req.Header.Set(headerMacRegistrationProof, ComputeRegistrationProof(c.resolvedMacAuthSecret(), c.MacID, ts, c.StreamToken))

	sc := c.StreamHTTPClient
	if sc == nil {
		sc = defaultStreamHTTPClient
	}
	resp, err := sc.Do(req)
	if err != nil {
		return err
	}
	var closeBodyOnce sync.Once
	closeBody := func() {
		closeBodyOnce.Do(func() {
			_ = resp.Body.Close()
		})
	}
	defer closeBody()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("e2ee stream status %d", resp.StatusCode)
	}

	idleTimeout := c.StreamIdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultStreamIdleTimeout
	}
	var idleTimedOut atomic.Bool
	idleTimer := time.AfterFunc(idleTimeout, func() {
		idleTimedOut.Store(true)
		streamCancel()
		closeBody()
	})
	defer idleTimer.Stop()

	concurrency := c.MaxConcurrentEnvelopes
	if concurrency <= 0 {
		concurrency = maxConcurrentEnvelopes
	}
	sem := make(chan struct{}, concurrency)

	c.streamConnects.Add(1)
	defer c.streamDisconnects.Add(1)

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxEnvelopeBytes+16*1024)
	for scanner.Scan() {
		idleTimer.Reset(idleTimeout)
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var frame struct {
			Type     string         `json:"type"`
			Envelope SealedEnvelope `json:"envelope"`
		}
		if err := json.Unmarshal(line, &frame); err != nil {
			c.malformedFrames.Add(1)
			c.logEvent("stream_malformed_frame", "", "", "invalid_json")
			continue
		}
		if frame.Type == "ready" {
			c.notifyState("connected", nil)
			continue
		}
		if frame.Type != "request" {
			continue
		}
		env := frame.Envelope
		select {
		case sem <- struct{}{}:
		case <-streamCtx.Done():
			if idleTimedOut.Load() && ctx.Err() == nil {
				return errors.New("e2ee stream idle read timeout")
			}
			return streamCtx.Err()
		}
		go func() {
			defer func() { <-sem }()
			replyEnv, err := c.HandleEnvelope(ctx, env)
			if err != nil {
				return
			}
			if postErr := c.postReply(ctx, replyEnv); postErr != nil {
				c.replyErrors.Add(1)
				c.logEvent("post_reply_failed", env.ReqID, "", redactedErrClass(postErr))
			}
		}()
	}
	idleTimer.Stop()
	if idleTimedOut.Load() && ctx.Err() == nil {
		return errors.New("e2ee stream idle read timeout")
	}
	return scanner.Err()
}

// RunLoop maintains the persistent outbound stream with bounded exponential
// backoff until ctx is canceled.
func (c *Client) RunLoop(ctx context.Context) {
	backoff := 2 * time.Second
	const maxBackoff = 60 * time.Second
	for {
		if ctx.Err() != nil {
			c.notifyState("stopped", nil)
			return
		}
		c.notifyState("connecting", nil)
		startedAt := time.Now()
		err := c.RunOnce(ctx)
		if ctx.Err() != nil {
			c.notifyState("stopped", nil)
			return
		}
		if time.Since(startedAt) > 30*time.Second {
			backoff = 2 * time.Second
		}
		c.notifyState("backoff", err)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			c.notifyState("stopped", nil)
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) notifyState(state string, err error) {
	if c.OnStateChange != nil {
		c.OnStateChange(state, err)
	}
}

func (c *Client) postReply(ctx context.Context, env SealedEnvelope) error {
	payload, err := json.Marshal(env)
	if err != nil || len(payload) > MaxEnvelopeBytes {
		return errReplyEnvelopeTooLarge
	}
	replyURL := fmt.Sprintf(
		"%s/v1/e2ee/mac/reply?mac_id=%s&req_id=%s",
		strings.TrimRight(c.RelayBaseURL, "/"),
		url.QueryEscape(c.MacID),
		url.QueryEscape(env.ReqID),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, replyURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(headerMacStreamToken, c.StreamToken)
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("reply status %d", resp.StatusCode)
	}
	return nil
}
