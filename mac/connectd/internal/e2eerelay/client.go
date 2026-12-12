package e2eerelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	MaxEnvelopeBytes = 256 * 1024
	hkdfSalt         = "pairling.e2ee.salt.v1"
)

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

var allowedShortExtensionPaths = map[string]bool{
	"/health":                true,
	"/readyz":                true,
	"/sessions-catalog":      true,
	"/fleet/digest":          true,
	"/push/permission/allow": true,
	"/push/permission/deny":  true,
	"/push/reply":            true,
	"/sigint":                true,
	"/send-text":             true,
	"/answer-question":       true,
}

func IsAllowedE2EEPath(rawPath string) bool {
	u, err := url.Parse(rawPath)
	if err != nil || u.Path == "" {
		return false
	}
	return allowedShortExtensionPaths[u.Path]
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
	RelayBaseURL     string
	UpstreamBaseURL  string
	MacID            string
	StreamToken      string
	PrivateKey       *ecdh.PrivateKey
	HTTPClient       *http.Client
	StreamHTTPClient *http.Client
	OnStateChange    func(state string, err error)
}

func (c *Client) HandleEnvelope(ctx context.Context, env SealedEnvelope) (SealedEnvelope, error) {
	if env.MacID != c.MacID {
		return SealedEnvelope{}, errors.New("mac_id mismatch")
	}
	pubRaw, err := base64.StdEncoding.DecodeString(env.EphemeralPubB64)
	if err != nil {
		return SealedEnvelope{}, err
	}
	peerPub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return SealedEnvelope{}, err
	}
	shared, err := c.PrivateKey.ECDH(peerPub)
	if err != nil {
		return SealedEnvelope{}, err
	}
	reqKey, respKey, err := DeriveDirectionKeys(shared, env.MacID, env.ReqID)
	if err != nil {
		return SealedEnvelope{}, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.NonceB64)
	if err != nil {
		return SealedEnvelope{}, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.CiphertextB64)
	if err != nil {
		return SealedEnvelope{}, err
	}
	aad := envelopeAAD(env.MacID, env.ReqID)
	pt, err := OpenWithKey(reqKey, ct, nonce, aad)
	if err != nil {
		return SealedEnvelope{}, fmt.Errorf("aead open failed: %w", err)
	}

	var innerReq InnerRequest
	if err := json.Unmarshal(pt, &innerReq); err != nil {
		return SealedEnvelope{}, err
	}

	innerResp := c.dispatchUpstream(ctx, innerReq)
	respPlain, err := json.Marshal(innerResp)
	if err != nil {
		return SealedEnvelope{}, err
	}
	respNonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(respNonce); err != nil {
		return SealedEnvelope{}, err
	}
	respCT, err := SealWithKey(respKey, respPlain, respNonce, aad)
	if err != nil {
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

func (c *Client) dispatchUpstream(ctx context.Context, req InnerRequest) InnerResponse {
	if !IsAllowedE2EEPath(req.Path) {
		body := `{"ok":false,"error":{"code":"e2ee_endpoint_not_allowed","message":"Endpoint is not permitted over the 256 KB E2EE relay."}}`
		return InnerResponse{
			Status:  http.StatusForbidden,
			Headers: map[string]string{"Content-Type": "application/json"},
			BodyB64: base64.StdEncoding.EncodeToString([]byte(body)),
		}
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method != http.MethodGet && method != http.MethodPost {
		return InnerResponse{Status: http.StatusMethodNotAllowed}
	}

	var bodyBytes []byte
	if req.BodyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.BodyB64)
		if err != nil {
			return InnerResponse{Status: http.StatusBadRequest}
		}
		bodyBytes = decoded
	}

	target := strings.TrimRight(c.UpstreamBaseURL, "/") + req.Path
	httpReq, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(bodyBytes))
	if err != nil {
		return InnerResponse{Status: http.StatusBadRequest}
	}
	for k, v := range req.Headers {
		lower := strings.ToLower(k)
		if lower == "authorization" ||
			lower == "content-type" ||
			strings.HasPrefix(lower, "x-pairling-") ||
			strings.HasPrefix(lower, "pairling-") {
			httpReq.Header.Set(k, v)
		}
	}

	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(httpReq)
	if err != nil {
		return InnerResponse{Status: http.StatusBadGateway}
	}
	defer resp.Body.Close()

	// Cap plaintext response so the sealed base64 JSON fits safely inside 256 KB.
	limited, _ := io.ReadAll(io.LimitReader(resp.Body, 170*1024))
	outHeaders := map[string]string{}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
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
	streamURL := fmt.Sprintf("%s/v1/e2ee/mac/stream?mac_id=%s", strings.TrimRight(c.RelayBaseURL, "/"), url.QueryEscape(c.MacID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, streamURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Pairling-Mac-Stream-Token", c.StreamToken)

	sc := c.StreamHTTPClient
	if sc == nil {
		sc = &http.Client{}
	}
	resp, err := sc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("e2ee stream status %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), MaxEnvelopeBytes+16*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var frame struct {
			Type     string         `json:"type"`
			Envelope SealedEnvelope `json:"envelope"`
		}
		if err := json.Unmarshal(line, &frame); err != nil {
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
		go func() {
			replyEnv, err := c.HandleEnvelope(ctx, env)
			if err != nil {
				return
			}
			_ = c.postReply(ctx, replyEnv)
		}()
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
		return errors.New("reply envelope too large")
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
	req.Header.Set("X-Pairling-Mac-Stream-Token", c.StreamToken)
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
