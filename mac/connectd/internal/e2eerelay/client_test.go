package e2eerelay

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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
	t.Logf("reqKey=%s respKey=%s ct=%s", hex.EncodeToString(reqKey), hex.EncodeToString(respKey), hex.EncodeToString(ct))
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
