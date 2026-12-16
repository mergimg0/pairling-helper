package e2eerelay

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEndToEndSealHandleAndOpenZeroPlaintext(t *testing.T) {
	secretMarker := "super-secret-approval-nonce-9981"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/push/permission/allow" {
			t.Fatalf("unexpected upstream path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"state":"allowed"}`))
	}))
	defer upstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	client := &Client{
		UpstreamBaseURL: upstream.URL,
		MacID:           "mac-studio-1",
		PrivateKey:      macPriv,
	}

	innerReq := InnerRequest{
		Method:  "POST",
		Path:    "/push/permission/allow",
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"nonce":"` + secretMarker + `"}`)),
	}
	sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-studio-1", "req_e2e_1", innerReq)
	if err != nil {
		t.Fatalf("SealRequest failed: %v", err)
	}

	// Verify zero plaintext appears anywhere in the sealed wire envelope.
	if strings.Contains(sealedReq.CiphertextB64, secretMarker) || strings.Contains(sealedReq.CiphertextB64, "permission") {
		t.Fatal("plaintext leaked into sealed request ciphertext")
	}

	sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
	if err != nil {
		t.Fatalf("HandleEnvelope failed: %v", err)
	}
	if strings.Contains(sealedResp.CiphertextB64, "allowed") {
		t.Fatal("plaintext leaked into sealed response ciphertext")
	}

	openedResp, err := OpenResponse(respKey, sealedResp)
	if err != nil {
		t.Fatalf("OpenResponse failed: %v", err)
	}
	if openedResp.Status != http.StatusOK {
		t.Fatalf("expected 200, got %d", openedResp.Status)
	}
	rawBody, _ := base64.StdEncoding.DecodeString(openedResp.BodyB64)
	if !strings.Contains(string(rawBody), `"allowed"`) {
		t.Fatalf("unexpected decrypted response body: %s", string(rawBody))
	}
}

func TestE2EERejectsBulkEndpoints(t *testing.T) {
	macPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	client := &Client{
		UpstreamBaseURL: "http://127.0.0.1:1",
		MacID:           "mac-1",
		PrivateKey:      macPriv,
	}
	for _, blocked := range []string{"/fileprovider/read?root=pairdrop&path=a", "/pairdrop/files", "/upload"} {
		sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-1", "req_blk", InnerRequest{
			Method: "GET",
			Path:   blocked,
		})
		if err != nil {
			t.Fatal(err)
		}
		sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
		if err != nil {
			t.Fatal(err)
		}
		opened, err := OpenResponse(respKey, sealedResp)
		if err != nil {
			t.Fatal(err)
		}
		if opened.Status != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", blocked, opened.Status)
		}
	}
}

// TestCrossLanguageHKDFAndChaChaVector pins the exact deterministic test vector
// asserted identically in PairlingTests/Wave3ConnectivityTests.swift.
func TestCrossLanguageHKDFAndChaChaVector(t *testing.T) {
	shared := make([]byte, 32)
	for i := range shared {
		shared[i] = byte(i + 1)
	}
	reqKey, respKey, err := DeriveDirectionKeys(shared, "mac-vec", "req-vec")
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 12)
	for i := range nonce {
		nonce[i] = byte(0xA0 + i)
	}
	ct, err := SealWithKey(reqKey, []byte("pairling-wave3-vector"), nonce, envelopeAAD("mac-vec", "req-vec"))
	if err != nil {
		t.Fatal(err)
	}
	const (
		wantReqKeyHex  = "d983863412f1955812d2a61b2b0148f100c05365ee293431375386b756b4adb8"
		wantRespKeyHex = "ff7d3862505c3a784e1d5f29935363465ef0ef3bfcdbd7b28c842fa06d96fbd3"
		wantCTHex      = "b8e9b3535285804f56f15ebcd8a8818aa759ff6370644ccb54d2fc07cea8200456165ada53"
	)
	if got := hex.EncodeToString(reqKey); got != wantReqKeyHex {
		t.Fatalf("reqKey drift vs Swift Wave3ConnectivityTests: got %s want %s", got, wantReqKeyHex)
	}
	if got := hex.EncodeToString(respKey); got != wantRespKeyHex {
		t.Fatalf("respKey drift vs Swift Wave3ConnectivityTests: got %s want %s", got, wantRespKeyHex)
	}
	if got := hex.EncodeToString(ct); got != wantCTHex {
		t.Fatalf("ct drift vs Swift Wave3ConnectivityTests: got %s want %s", got, wantCTHex)
	}
	opened, err := OpenWithKey(reqKey, ct, nonce, envelopeAAD("mac-vec", "req-vec"))
	if err != nil || string(opened) != "pairling-wave3-vector" {
		t.Fatalf("failed decrypt: %v %q", err, string(opened))
	}
}

func TestIdentityPersistenceAndPermissions(t *testing.T) {
	dir := t.TempDir()
	first, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity first failed: %v", err)
	}
	if len(first.StreamToken) < 32 || len(first.PublicKeyB64) == 0 {
		t.Fatalf("invalid generated identity: pub=%q token_len=%d", first.PublicKeyB64, len(first.StreamToken))
	}
	info, err := os.Stat(filepath.Join(dir, identityFileName))
	if err != nil {
		t.Fatalf("stat identity failed: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", mode)
	}

	second, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity reload failed: %v", err)
	}
	if second.PublicKeyB64 != first.PublicKeyB64 || second.StreamToken != first.StreamToken {
		t.Fatalf("reloaded identity did not match original")
	}
}

func TestE2EEForwardsPairlingProofHeadersToUpstream(t *testing.T) {
	var seenAuth, seenProof, seenInstall, seenReqID, seenTs, seenBodyHash, droppedHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenProof = r.Header.Get("Pairling-Proof")
		seenInstall = r.Header.Get("Pairling-Install-ID")
		seenReqID = r.Header.Get("Pairling-Request-ID")
		seenTs = r.Header.Get("Pairling-Timestamp")
		seenBodyHash = r.Header.Get("Pairling-Body-SHA256")
		droppedHeader = r.Header.Get("X-Arbitrary-Untrusted")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"state":"allowed"}`))
	}))
	defer upstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		UpstreamBaseURL: upstream.URL,
		MacID:           "mac-proof-test",
		PrivateKey:      macPriv,
	}
	inner := InnerRequest{
		Method: "POST",
		Path:   "/push/permission/allow",
		Headers: map[string]string{
			"Authorization":        "Bearer tok-abc",
			"Content-Type":         "application/json",
			"Pairling-Proof":       "deadbeef",
			"Pairling-Install-ID":  "mac-proof-test",
			"Pairling-Request-ID":  "req-proof-1",
			"Pairling-Timestamp":   "1765570000000",
			"Pairling-Body-SHA256": "00112233",
			"X-Arbitrary-Untrusted": "should-not-forward",
		},
		BodyB64: base64.StdEncoding.EncodeToString([]byte(`{"request_nonce":"nonce-1"}`)),
	}
	sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-proof-test", "req_hdr_1", inner)
	if err != nil {
		t.Fatal(err)
	}
	sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenResponse(respKey, sealedResp)
	if err != nil || opened.Status != http.StatusOK {
		t.Fatalf("unexpected opened response: status=%d err=%v", opened.Status, err)
	}
	if seenAuth != "Bearer tok-abc" || seenProof != "deadbeef" || seenInstall != "mac-proof-test" ||
		seenReqID != "req-proof-1" || seenTs != "1765570000000" || seenBodyHash != "00112233" {
		t.Fatalf("missing forwarded proof headers: auth=%q proof=%q install=%q req=%q ts=%q hash=%q",
			seenAuth, seenProof, seenInstall, seenReqID, seenTs, seenBodyHash)
	}
	if droppedHeader != "" {
		t.Fatalf("untrusted header leaked to upstream: %q", droppedHeader)
	}
}

func TestRunLoopTransitionsToConnectedAndStopsCleanly(t *testing.T) {
	states := make(chan string, 8)
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/e2ee/mac/stream" {
			http.NotFound(w, r)
			return
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"type\":\"ready\"}\n"))
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer router.Close()

	macPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	client := &Client{
		RelayBaseURL:    router.URL,
		UpstreamBaseURL: "http://127.0.0.1:1",
		MacID:           "mac-loop-test",
		StreamToken:     "0123456789abcdef0123456789abcdef",
		PrivateKey:      macPriv,
		OnStateChange: func(state string, _ error) {
			select {
			case states <- state:
			default:
			}
		},
	}
	done := make(chan struct{})
	go func() {
		client.RunLoop(ctx)
		close(done)
	}()

	sawConnected := false
	deadline := time.After(3 * time.Second)
	for !sawConnected {
		select {
		case st := <-states:
			if st == "connected" {
				sawConnected = true
			}
		case <-deadline:
			cancel()
			t.Fatal("timed out waiting for RunLoop connected state")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("RunLoop did not stop cleanly after context cancel")
	}
}

func TestRunOnceDetectsIdleDeadStream(t *testing.T) {
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"type\":\"ready\"}\n"))
		flusher.Flush()
		<-r.Context().Done()
	}))
	defer router.Close()

	macPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	client := &Client{
		RelayBaseURL:      router.URL,
		UpstreamBaseURL:   "http://127.0.0.1:1",
		MacID:             "mac-idle-test",
		StreamToken:       "0123456789abcdef0123456789abcdef",
		PrivateKey:        macPriv,
		StreamIdleTimeout: 80 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := client.RunOnce(ctx)
	if err == nil || !strings.Contains(err.Error(), "idle read timeout") {
		t.Fatalf("expected idle read timeout error, got %v", err)
	}
}

func TestRunOnceBoundsEnvelopeConcurrency(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var completed atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(35 * time.Millisecond)
		inFlight.Add(-1)
		completed.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	const totalEnvelopes = 16
	const limit = 4
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/e2ee/mac/reply" {
			w.WriteHeader(http.StatusOK)
			return
		}
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"type\":\"ready\"}\n"))
		for i := 0; i < totalEnvelopes; i++ {
			env, _, sealErr := SealRequest(macPriv.PublicKey(), "mac-conc", fmt.Sprintf("req-%d", i), InnerRequest{
				Method: "GET",
				Path:   "/health",
			})
			if sealErr != nil {
				t.Errorf("seal %d: %v", i, sealErr)
				return
			}
			line, _ := json.Marshal(map[string]any{"type": "request", "envelope": env})
			_, _ = w.Write(append(line, '\n'))
		}
		flusher.Flush()
	}))
	defer router.Close()

	client := &Client{
		RelayBaseURL:           router.URL,
		UpstreamBaseURL:        upstream.URL,
		MacID:                  "mac-conc",
		StreamToken:            "0123456789abcdef0123456789abcdef",
		PrivateKey:             macPriv,
		MaxConcurrentEnvelopes: limit,
		StreamIdleTimeout:      2 * time.Second,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for completed.Load() < totalEnvelopes && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := completed.Load(); got != totalEnvelopes {
		t.Fatalf("expected %d completed envelopes, got %d", totalEnvelopes, got)
	}
	if peak := maxInFlight.Load(); peak > limit {
		t.Fatalf("envelope concurrency exceeded limit %d: peak=%d", limit, peak)
	}
}

func TestE2EEStripsInternalControlHeadersAndHardensPathValidation(t *testing.T) {
	for _, badPath := range []string{
		"//evil.example/health",
		"http://evil.example/health",
		"/health#frag",
		"/../health",
		"/sessions-catalog/../readyz",
		"health",
	} {
		if IsAllowedE2EEPath(badPath) {
			t.Fatalf("expected IsAllowedE2EEPath(%q) == false", badPath)
		}
	}
	if !IsAllowedE2EEPath("/sessions-catalog?limit=50") {
		t.Fatal("expected /sessions-catalog?limit=50 to be allowed")
	}

	var seenHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		UpstreamBaseURL: upstream.URL,
		MacID:           "mac-hdr-guard",
		PrivateKey:      macPriv,
	}
	inner := InnerRequest{
		Method: "GET",
		Path:   "/sessions-catalog?limit=50",
		Headers: map[string]string{
			"Authorization":                    "Bearer tok-safe",
			"X-Pairling-Device-Stream-Contract": "pairling-device-stream-v2",
			"X-Pairling-Action-Id":             "act-123",
			"X-Pairling-Internal-Token":        "spoofed-internal",
			"X-Pairling-Bus-Token":             "spoofed-bus",
			"X-Pairling-Connect-Gateway":       "1",
			"X-Pairling-Peer-Node":             "node-spoof",
			"X-Pairling-Peer-Provenance":       "tailnet",
			"X-Pairling-Funnel-Origin":         "1",
		},
	}
	sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-hdr-guard", "req_guard_1", inner)
	if err != nil {
		t.Fatal(err)
	}
	sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenResponse(respKey, sealedResp)
	if err != nil || opened.Status != http.StatusOK {
		t.Fatalf("unexpected response: status=%d err=%v", opened.Status, err)
	}
	if seenHeaders.Get("X-Pairling-Device-Stream-Contract") != "pairling-device-stream-v2" {
		t.Fatalf("expected stream contract header forwarded, got %q", seenHeaders.Get("X-Pairling-Device-Stream-Contract"))
	}
	if seenHeaders.Get("X-Pairling-Action-Id") != "act-123" {
		t.Fatalf("expected action id forwarded, got %q", seenHeaders.Get("X-Pairling-Action-Id"))
	}
	for _, forbidden := range []string{
		"X-Pairling-Internal-Token",
		"X-Pairling-Bus-Token",
		"X-Pairling-Connect-Gateway",
		"X-Pairling-Peer-Node",
		"X-Pairling-Peer-Provenance",
		"X-Pairling-Funnel-Origin",
	} {
		if val := seenHeaders.Get(forbidden); val != "" {
			t.Fatalf("untrusted control header %s leaked to upstream: %q", forbidden, val)
		}
	}
}

func TestClientLogsRedactedErrorsStatsAndAuthRegistrationProof(t *testing.T) {
	const (
		streamToken = "super-secret-stream-tok-0123456789abcdef"
		authSecret  = "router-shared-secret-9988776655443322"
	)
	var logMu sync.Mutex
	var logLines []string
	logf := func(format string, args ...any) {
		logMu.Lock()
		logLines = append(logLines, fmt.Sprintf(format, args...))
		logMu.Unlock()
	}

	// Upstream returning >140 KiB body triggers bounded 502 instead of postReply overflow.
	bigUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(strings.Repeat("x", maxUpstreamRawBodyBytes+1024)))
	}))
	defer bigUpstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var proofMu sync.Mutex
	var sawProof, sawTS string
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/e2ee/mac/reply" {
			w.WriteHeader(http.StatusGone)
			return
		}
		proofMu.Lock()
		sawProof = r.Header.Get(headerMacRegistrationProof)
		sawTS = r.Header.Get(headerMacTimestamp)
		proofMu.Unlock()
		flusher := w.(http.Flusher)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"type\":\"ready\"}\n"))
		// 1. Malformed JSON line.
		_, _ = w.Write([]byte("{not-json\n"))
		// 2. Corrupt AEAD envelope.
		badEnv, _ := json.Marshal(map[string]any{
			"type": "request",
			"envelope": SealedEnvelope{
				ReqID:           "req_bad_aead",
				MacID:           "mac-obs",
				EphemeralPubB64: base64.StdEncoding.EncodeToString(macPriv.PublicKey().Bytes()),
				NonceB64:        base64.StdEncoding.EncodeToString(make([]byte, 12)),
				CiphertextB64:   base64.StdEncoding.EncodeToString([]byte("corrupt-ciphertext-bytes-1234567890")),
			},
		})
		_, _ = w.Write(append(badEnv, '\n'))
		// 3. Valid envelope hitting oversized upstream + failing postReply (410).
		bigEnv, _, _ := SealRequest(macPriv.PublicKey(), "mac-obs", "req_big_resp", InnerRequest{
			Method: "GET",
			Path:   "/sessions-catalog?limit=50",
		})
		bigFrame, _ := json.Marshal(map[string]any{"type": "request", "envelope": bigEnv})
		_, _ = w.Write(append(bigFrame, '\n'))
		flusher.Flush()
	}))
	defer router.Close()

	client := &Client{
		RelayBaseURL:      router.URL,
		UpstreamBaseURL:   bigUpstream.URL,
		MacID:             "mac-obs",
		StreamToken:       streamToken,
		MacAuthSecret:     authSecret,
		PrivateKey:        macPriv,
		StreamIdleTimeout: 2 * time.Second,
		Logf:              logf,
	}

	if err := client.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce error: %v", err)
	}
	// Wait until worker goroutines finish updating stats AND emitting log lines.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := client.Stats()
		logMu.Lock()
		joined := strings.Join(logLines, "\n")
		logMu.Unlock()
		if st.MalformedFrames >= 1 && st.EnvelopeErrors >= 1 && st.UpstreamTooLarge >= 1 && st.ReplyErrors >= 1 &&
			strings.Contains(joined, "req_bad_aead") && strings.Contains(joined, "req_big_resp") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := client.Stats()
	if st.MalformedFrames < 1 || st.EnvelopeErrors < 1 || st.UpstreamTooLarge < 1 || st.ReplyErrors < 1 || st.StreamConnects != 1 || st.StreamDisconnects != 1 {
		t.Fatalf("unexpected client stats: %+v", st)
	}

	// Verify HMAC registration proof sent on stream open.
	proofMu.Lock()
	gotTS, gotProof := sawTS, sawProof
	proofMu.Unlock()
	expectedProof := ComputeRegistrationProof(authSecret, "mac-obs", gotTS, streamToken)
	if gotTS == "" || gotProof != expectedProof {
		t.Fatalf("registration proof mismatch: ts=%q got=%q want=%q", gotTS, gotProof, expectedProof)
	}

	// Verify logs contain req_ids and NEVER leak streamToken or authSecret.
	logMu.Lock()
	allLogs := strings.Join(logLines, "\n")
	logMu.Unlock()
	if !strings.Contains(allLogs, "req_bad_aead") || !strings.Contains(allLogs, "req_big_resp") {
		t.Fatalf("expected req_ids in client logs, got:\n%s", allLogs)
	}
	if strings.Contains(allLogs, streamToken) || strings.Contains(allLogs, authSecret) {
		t.Fatalf("secrets leaked into client logs:\n%s", allLogs)
	}
}

func TestE2EEUpstreamBodyCap150KiBReturnsBoundedStructuredError(t *testing.T) {
	cases := []struct {
		name           string
		rawSize        int
		reqID          string
		wantStatus     int
		wantTooLarge   bool
		wantErrorCode  string
	}{
		{
			name:         "exact_140KiB_cap_fits_envelope",
			rawSize:      maxUpstreamRawBodyBytes,
			reqID:        "req_exact_cap",
			wantStatus:   http.StatusOK,
			wantTooLarge: false,
		},
		{
			name:          "150KiB_response_returns_bounded_e2ee_response_too_large",
			rawSize:       150 * 1024,
			reqID:         "req_150kib_overflow",
			wantStatus:    http.StatusBadGateway,
			wantTooLarge:  true,
			wantErrorCode: "e2ee_response_too_large",
		},
		{
			name:          "140KiB_with_huge_req_id_triggers_envelope_cap_fallback",
			rawSize:       maxUpstreamRawBodyBytes,
			reqID:         strings.Repeat("r", 8*1024),
			wantStatus:    http.StatusBadGateway,
			wantTooLarge:  true,
			wantErrorCode: "e2ee_response_too_large",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := strings.Repeat("A", tc.rawSize)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(payload))
			}))
			defer upstream.Close()

			var postedBytes atomic.Int64
			replyRouter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/e2ee/mac/reply" {
					http.NotFound(w, r)
					return
				}
				buf := make([]byte, MaxEnvelopeBytes+1)
				n, _ := r.Body.Read(buf)
				for {
					m, err := r.Body.Read(buf[n:])
					n += m
					if err != nil {
						break
					}
				}
				postedBytes.Store(int64(n))
				if n > MaxEnvelopeBytes {
					w.WriteHeader(http.StatusRequestEntityTooLarge)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer replyRouter.Close()

			macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			client := &Client{
				RelayBaseURL:    replyRouter.URL,
				UpstreamBaseURL: upstream.URL,
				MacID:           "mac-cap-test",
				StreamToken:     "0123456789abcdef0123456789abcdef",
				PrivateKey:      macPriv,
			}

			sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-cap-test", tc.reqID, InnerRequest{
				Method: "GET",
				Path:   "/sessions-catalog?limit=50",
			})
			if err != nil {
				t.Fatalf("SealRequest: %v", err)
			}
			sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
			if err != nil {
				t.Fatalf("HandleEnvelope: %v", err)
			}
			wire, err := json.Marshal(sealedResp)
			if err != nil {
				t.Fatalf("json.Marshal(sealedResp): %v", err)
			}
			if len(wire) > MaxEnvelopeBytes {
				t.Fatalf("sealed reply wire size %d exceeds MaxEnvelopeBytes %d", len(wire), MaxEnvelopeBytes)
			}
			if err := client.postReply(context.Background(), sealedResp); err != nil {
				t.Fatalf("postReply failed for bounded reply (%d bytes): %v", len(wire), err)
			}
			if got := postedBytes.Load(); got <= 0 || got > MaxEnvelopeBytes {
				t.Fatalf("unexpected posted reply byte length: %d", got)
			}

			opened, err := OpenResponse(respKey, sealedResp)
			if err != nil {
				t.Fatalf("OpenResponse: %v", err)
			}
			if opened.Status != tc.wantStatus {
				t.Fatalf("status = %d, want %d", opened.Status, tc.wantStatus)
			}
			rawBody, err := base64.StdEncoding.DecodeString(opened.BodyB64)
			if err != nil {
				t.Fatalf("decode opened body: %v", err)
			}
			if tc.wantTooLarge {
				var errObj struct {
					OK    bool `json:"ok"`
					Error struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
				}
				if err := json.Unmarshal(rawBody, &errObj); err != nil {
					t.Fatalf("unmarshal error body %q: %v", string(rawBody), err)
				}
				if errObj.OK || errObj.Error.Code != tc.wantErrorCode {
					t.Fatalf("unexpected structured error: %+v", errObj)
				}
				if client.Stats().UpstreamTooLarge < 1 {
					t.Fatalf("expected UpstreamTooLarge >= 1, got %+v", client.Stats())
				}
			} else {
				if len(rawBody) != tc.rawSize {
					t.Fatalf("rawBody len = %d, want %d", len(rawBody), tc.rawSize)
				}
			}
		})
	}
}

func TestE2EEEnforcesPerRouteHTTPMethodsAndCanonicalPaths(t *testing.T) {
	for _, badPath := range []string{
		"//evil.example/health",
		"http://evil.example/health",
		"https://evil.example/health",
		"/health#frag",
		"/health#",
		"/../health",
		"/sessions-catalog/../readyz",
		"/%68ealth",
		"/health\\evil",
		"/health\r\nX-Injected: 1",
		"health",
	} {
		if IsAllowedE2EEPath(badPath) {
			t.Fatalf("expected IsAllowedE2EEPath(%q) == false", badPath)
		}
	}
	if !IsAllowedE2EERoute(http.MethodPost, "/send-text?session=claude%3As1") {
		t.Fatal("expected POST /send-text?session=claude%3As1 to be allowed")
	}

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	macPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{
		UpstreamBaseURL: upstream.URL,
		MacID:           "mac-method-guard",
		PrivateKey:      macPriv,
	}

	for route, allowedMethod := range allowedShortExtensionRouteMethods {
		if !IsAllowedE2EERoute(allowedMethod, route) {
			t.Fatalf("expected %s %s to be allowed", allowedMethod, route)
		}
		wrongMethod := http.MethodPost
		if allowedMethod == http.MethodPost {
			wrongMethod = http.MethodGet
		}
		for _, disallowed := range []string{wrongMethod, http.MethodPut, http.MethodDelete} {
			if IsAllowedE2EERoute(disallowed, route) {
				t.Fatalf("expected %s %s to be rejected", disallowed, route)
			}
			sealedReq, respKey, err := SealRequest(macPriv.PublicKey(), "mac-method-guard", "req_m_"+route+"_"+disallowed, InnerRequest{
				Method: disallowed,
				Path:   route,
			})
			if err != nil {
				t.Fatal(err)
			}
			sealedResp, err := client.HandleEnvelope(context.Background(), sealedReq)
			if err != nil {
				t.Fatal(err)
			}
			opened, err := OpenResponse(respKey, sealedResp)
			if err != nil {
				t.Fatal(err)
			}
			if opened.Status != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s: status = %d, want 405", disallowed, route, opened.Status)
			}
			if gotAllow := opened.Headers["Allow"]; gotAllow != allowedMethod {
				t.Fatalf("%s %s: Allow header = %q, want %q", disallowed, route, gotAllow, allowedMethod)
			}
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("wrong-method requests must never hit upstream, got %d hits", hits)
	}
}
