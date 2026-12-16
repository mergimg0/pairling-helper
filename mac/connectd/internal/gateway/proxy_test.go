package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingLogger struct {
	mu     sync.Mutex
	events []Event
}

type peerNodeResolverFunc func(context.Context, string) (string, string, bool)

func (f peerNodeResolverFunc) PeerNodeID(ctx context.Context, remoteAddr string) (string, string, bool) {
	return f(ctx, remoteAddr)
}

func (l *recordingLogger) Log(event Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

func (l *recordingLogger) joined() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return fmt.Sprintf("%+v", l.events)
}

func (l *recordingLogger) last() Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.events) == 0 {
		return Event{}
	}
	return l.events[len(l.events)-1]
}

func TestStatusRecorderPreservesStreamingFlush(t *testing.T) {
	response := httptest.NewRecorder()
	recorder := &statusRecorder{ResponseWriter: response, status: http.StatusOK}

	if err := http.NewResponseController(recorder).Flush(); err != nil {
		t.Fatalf("flush through status recorder: %v", err)
	}
	if !response.Flushed {
		t.Fatal("wrapped response writer was not flushed")
	}
}

func TestHandlerForwardsAllowedRequestAndPreservesAuthProofHeaders(t *testing.T) {
	var sawRequest bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRequest = true
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		if got := r.URL.RequestURI(); got != "/send-text?session=s-1" {
			t.Fatalf("request URI = %s", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(body) != `{"text":"hello"}` {
			t.Fatalf("body = %q", string(body))
		}
		for _, header := range []string{
			"Authorization",
			"Pairling-Install-ID",
			"Pairling-Request-ID",
			"Pairling-Timestamp",
			"Pairling-Body-SHA256",
			"Pairling-Proof",
			"X-Pairling-Action-Id",
		} {
			if r.Header.Get(header) == "" {
				t.Fatalf("missing forwarded header %s", header)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	handler := newTestHandler(t, upstream.URL, 1024, nil)
	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text?session=s-1", strings.NewReader(`{"text":"hello"}`))
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("Pairling-Install-ID", "inst_test")
	req.Header.Set("Pairling-Request-ID", "req_test")
	req.Header.Set("Pairling-Timestamp", "1779490000000")
	req.Header.Set("Pairling-Body-SHA256", "bodyhash")
	req.Header.Set("Pairling-Proof", "proof")
	req.Header.Set("X-Pairling-Action-Id", "action-1")

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if !sawRequest {
		t.Fatal("upstream did not receive allowed request")
	}
}

func TestHandlerRejectsDisallowedTrafficBeforeUpstream(t *testing.T) {
	var upstreamCalls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
		http.Error(w, "should not be called", http.StatusInternalServerError)
	}))
	defer upstream.Close()
	handler := newTestHandler(t, upstream.URL, 1024, nil)

	cases := []struct {
		name   string
		method string
		target string
		want   int
	}{
		{"unknown path", http.MethodGet, "http://pairling-connect.local/debug/pprof", http.StatusNotFound},
		{"unsupported method on allowed path", http.MethodDelete, "http://pairling-connect.local/healthz", http.StatusMethodNotAllowed},
		{"connect proxy method", http.MethodConnect, "http://pairling-connect.local/healthz", http.StatusMethodNotAllowed},
		{"arbitrary proxy-looking path", http.MethodGet, "http://pairling-connect.local/http://127.0.0.1:7773/healthz", http.StatusNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
	}
}

func TestAllowedApertureCLIRoutesStayPairlingScoped(t *testing.T) {
	allowedGET := []string{
		"/aperture-cli/launch-contexts",
		"/aperture-cli/status",
		"/aperture-cli/providers",
	}
	for _, path := range allowedGET {
		if !Allowed(http.MethodGet, path) {
			t.Fatalf("GET %s should be allowed", path)
		}
		if Allowed(http.MethodPost, path) {
			t.Fatalf("POST %s should not be allowed", path)
		}
	}
	if !Allowed(http.MethodPost, "/aperture-cli/open") {
		t.Fatal("POST /aperture-cli/open should be allowed for proof-bound manual TUI launch")
	}
	if Allowed(http.MethodGet, "/aperture-cli/open") {
		t.Fatal("GET /aperture-cli/open should not be allowed")
	}
	disallowed := []string{
		"/aperture-proxy/api/providers",
		"/aperture-cli/config",
		"/aperture-cli/providers/openai",
		"/v1/responses",
		"/v1/messages",
		"/v1/chat/completions",
	}
	for _, path := range disallowed {
		if Allowed(http.MethodGet, path) || Allowed(http.MethodPost, path) {
			t.Fatalf("%s should not be allowed", path)
		}
	}
}

func TestAllowedSessionSourceDiagnosticsIsGetOnly(t *testing.T) {
	if !Allowed(http.MethodGet, "/session-source-diagnostics") {
		t.Fatal("GET /session-source-diagnostics should be allowed")
	}
	if Allowed(http.MethodPost, "/session-source-diagnostics") {
		t.Fatal("POST /session-source-diagnostics should not be allowed")
	}
}

func TestAllowedMCPDiagnosticsAndRestartRoute(t *testing.T) {
	if !Allowed(http.MethodGet, "/pickers/mcp") {
		t.Fatal("GET /pickers/mcp should remain available for MCP inspection")
	}
	if Allowed(http.MethodPost, "/pickers/mcp") {
		t.Fatal("POST /pickers/mcp must not be allowed")
	}
	for _, path := range []string{
		"/pickers/mcp/server/restart",
		"/pickers/mcp/plugin:semgrep:semgrep/restart",
	} {
		if Allowed(http.MethodGet, path) {
			t.Fatalf("GET MCP restart route must not be allowed: %s", path)
		}
		if !Allowed(http.MethodPost, path) {
			t.Fatalf("POST MCP restart route should be allowed: %s", path)
		}
	}
}

func TestAllowedPairDropContentRouteIsGetOnlyAndPathStrict(t *testing.T) {
	if !Allowed(http.MethodGet, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef/content") {
		t.Fatal("GET PairDrop content route should be allowed")
	}
	rejected := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef/content"},
		{http.MethodGet, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef/content/extra"},
		{http.MethodGet, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef/extra/content"},
		{http.MethodGet, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef%2fextra/content"},
		{http.MethodGet, "/pairdrop/files/pd_0123456789abcdef0123456789abcdef%5cextra/content"},
	}
	for _, tc := range rejected {
		if Allowed(tc.method, tc.path) {
			t.Fatalf("%s %s should not be allowed", tc.method, tc.path)
		}
	}
}

func TestHandlerEnforcesRequestBodyLimitBeforeUpstream(t *testing.T) {
	var upstreamCalls int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls++
	}))
	defer upstream.Close()
	handler := newTestHandler(t, upstream.URL, 8, nil)

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader("0123456789"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if upstreamCalls != 0 {
		t.Fatalf("upstream calls = %d, want 0", upstreamCalls)
	}
}

func TestComposeSyncHasTheSameTwoMiBBodyLimitAsThePhoneAndDaemon(t *testing.T) {
	handler := &Handler{maxBodyBytes: defaultMaxBodyBytes}
	if got := handler.requestBodyLimit(http.MethodPost, "/compose/recordings/sync"); got != composeSyncMaxBodyBytes {
		t.Fatalf("Compose body limit = %d, want %d", got, composeSyncMaxBodyBytes)
	}
	if got := handler.requestBodyLimit(http.MethodGet, "/compose/recordings/sync"); got != defaultMaxBodyBytes {
		t.Fatalf("Compose GET body limit = %d, want default %d", got, defaultMaxBodyBytes)
	}
}

func TestLegacyUploadHasTheSameHundredMiBBodyLimitAsTheDaemon(t *testing.T) {
	handler := &Handler{maxBodyBytes: defaultMaxBodyBytes}
	const want int64 = 100 * 1024 * 1024
	if got := handler.requestBodyLimit(http.MethodPost, "/upload"); got != want {
		t.Fatalf("legacy upload body limit = %d, want %d", got, want)
	}
	if got := handler.requestBodyLimit(http.MethodGet, "/upload"); got != defaultMaxBodyBytes {
		t.Fatalf("legacy upload GET body limit = %d, want default %d", got, defaultMaxBodyBytes)
	}
}

func TestHandlerLogsMetadataWithoutSensitiveBodies(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	logger := &recordingLogger{}
	handler := newTestHandler(t, upstream.URL, 1024, logger)

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{"text":"sk-secret prompt transcript"}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	logged := logger.joined()
	for _, sensitive := range []string{"sk-secret", "prompt", "transcript"} {
		if strings.Contains(logged, sensitive) {
			t.Fatalf("log leaked %q: %s", sensitive, logged)
		}
	}
	if !strings.Contains(logged, "/send-text") {
		t.Fatalf("log missing endpoint metadata: %s", logged)
	}
}

func TestProxyErrorClassifiesClientCancellationWithoutFailingRouteHealth(t *testing.T) {
	logger := &recordingLogger{}
	handler := &Handler{logger: logger}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	handler.proxyError(rec, req, context.Canceled)

	if rec.Code != 499 {
		t.Fatalf("status = %d, want 499", rec.Code)
	}
	if event := logger.last(); event.Outcome != "client_cancelled" {
		t.Fatalf("outcome = %q, want client_cancelled", event.Outcome)
	}
}

func TestNewHandlerRejectsNonLocalUpstream(t *testing.T) {
	cases := []string{
		"http://example.com:7773",
		"http://10.0.0.20:7773",
		"http://192.168.1.20:7773",
	}

	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			upstreamURL, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewHandler(Options{Upstream: upstreamURL}); err == nil {
				t.Fatal("NewHandler accepted non-local upstream")
			}
		})
	}
}

func TestNewHandlerAcceptsLoopbackUpstream(t *testing.T) {
	cases := []string{
		"http://127.0.0.1:7773",
		"http://localhost:7773",
		"http://[::1]:7773",
	}

	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			upstreamURL, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := NewHandler(Options{Upstream: upstreamURL}); err != nil {
				t.Fatalf("NewHandler rejected loopback upstream: %v", err)
			}
		})
	}
}

func TestPrePairModeOnlyAllowsHealthManifestRoutezAndV2Pairing(t *testing.T) {
	var forwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()
	handler := newTestHandlerWithMode(t, upstream.URL, 1024, nil, ExposureModePrePair, nil)

	allowed := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/health"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/routez"},
		{http.MethodGet, "/manifest"},
		{http.MethodPost, "/pair/psk-activate"},
		{http.MethodPost, "/pair/psk-claim-v2"},
	}
	for _, tc := range allowed {
		t.Run("allows "+tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, "http://pairling-connect.local"+tc.path, strings.NewReader(`{}`)))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
			}
		})
	}

	rejected := []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodPost, "/pair/claim", http.StatusNotFound},
		{http.MethodPost, "/pair/psk-claim", http.StatusNotFound},
		{http.MethodPost, "/pair/start", http.StatusNotFound},
		{http.MethodGet, "/sessions-catalog", http.StatusNotFound},
		{http.MethodGet, "/device-events", http.StatusNotFound},
		{http.MethodPost, "/send-text", http.StatusNotFound},
		{http.MethodPost, "/terminal-control", http.StatusNotFound},
		{http.MethodPost, "/worker-kill", http.StatusNotFound},
		{http.MethodPost, "/push/preferences", http.StatusNotFound},
		{http.MethodPost, "/push/permission/allow", http.StatusNotFound},
		{http.MethodPost, "/safety/ack", http.StatusNotFound},
		{http.MethodPost, "/aperture-cli/open", http.StatusNotFound},
		{http.MethodGet, "/health", http.StatusOK},
		{http.MethodPost, "/health", http.StatusMethodNotAllowed},
	}
	for _, tc := range rejected {
		t.Run("policy "+tc.method+" "+tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, "http://pairling-connect.local"+tc.path, strings.NewReader(`{}`)))
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}

	if len(forwarded) != len(allowed)+1 {
		t.Fatalf("forwarded = %+v", forwarded)
	}
}

func TestPairlingConnectModeRequiresBearerForPostPairEndpointsAndRejectsRemotePairStart(t *testing.T) {
	var forwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	handler := newTestHandlerWithMode(t, upstream.URL, 1024, nil, ExposureModePairlingConnect, nil)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`)))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unauthorized send-text status = %d body = %s", rec.Code, rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer device-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorized send-text status = %d body = %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/pair/start", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer device-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("remote pair/start status = %d body = %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/pair/psk-activate", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-pair PSK activation status = %d body = %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/pair/psk-claim-v2", strings.NewReader(`{}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("pre-pair PSK v2 claim status = %d body = %s", rec.Code, rec.Body.String())
	}

	if fmt.Sprintf("%+v", forwarded) != "[POST /send-text POST /pair/psk-activate POST /pair/psk-claim-v2]" {
		t.Fatalf("forwarded = %+v", forwarded)
	}
}

func TestPairlingConnectStripsForgedPeerNodeHeader(t *testing.T) {
	var forwardedHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedHeader = r.Header.Get("X-Pairling-Peer-Node")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	handler := newTestHandlerWithMode(t, upstream.URL, 1024, nil, ExposureModePairlingConnect, nil)

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{"tailnet_node_id":"forged-body"}`))
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("X-Pairling-Peer-Node", "forged-header")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if forwardedHeader != "" {
		t.Fatalf("forged peer-node header forwarded to upstream: %q", forwardedHeader)
	}
}

func TestPairlingConnectStripsInternalTokenHeader(t *testing.T) {
	var forwardedHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedHeader = r.Header.Get("X-Pairling-Internal-Token")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	handler := newTestHandlerWithMode(t, upstream.URL, 1024, nil, ExposureModePairlingConnect, nil)

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("X-Pairling-Internal-Token", "forged-internal-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if forwardedHeader != testGatewayToken {
		t.Fatalf("internal token header = %q, want gateway-owned token", forwardedHeader)
	}
}

func TestPairlingConnectSetsPeerNodeHeaderFromResolver(t *testing.T) {
	var forwardedHeader string
	var forwardedProvenance string
	var resolvedRemote string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedHeader = r.Header.Get("X-Pairling-Peer-Node")
		forwardedProvenance = r.Header.Get("X-Pairling-Peer-Provenance")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Options{
		Upstream:     upstreamURL,
		MaxBodyBytes: 1024,
		Mode:         ExposureModePairlingConnect,
		PeerNodeResolver: peerNodeResolverFunc(func(_ context.Context, remoteAddr string) (string, string, bool) {
			resolvedRemote = remoteAddr
			return "nPeerCNTRL", "tagged", true
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`))
	req.RemoteAddr = "100.64.0.50:12345"
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("X-Pairling-Peer-Node", "forged-header")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if resolvedRemote != "100.64.0.50:12345" {
		t.Fatalf("resolver remote addr = %q", resolvedRemote)
	}
	if forwardedHeader != "nPeerCNTRL" {
		t.Fatalf("peer-node header = %q, want trusted resolver value", forwardedHeader)
	}
	if forwardedProvenance != "tagged" {
		t.Fatalf("peer-provenance header = %q, want tagged", forwardedProvenance)
	}
}

// TestRewriteStripsForgedProvenanceAndReinjectsFromResolver proves the rewrite
// step deletes BOTH client-supplied X-Pairling-Peer-Node and
// X-Pairling-Peer-Provenance headers, then re-injects them from the resolver's
// trusted return values. A forged "tagged" provenance from the client must not
// survive when the resolver reports "interactive".
func TestRewriteStripsForgedProvenanceAndReinjectsFromResolver(t *testing.T) {
	var forwardedHeader string
	var forwardedProvenance string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwardedHeader = r.Header.Get("X-Pairling-Peer-Node")
		forwardedProvenance = r.Header.Get("X-Pairling-Peer-Provenance")
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Options{
		Upstream:     upstreamURL,
		MaxBodyBytes: 1024,
		Mode:         ExposureModePairlingConnect,
		PeerNodeResolver: peerNodeResolverFunc(func(_ context.Context, _ string) (string, string, bool) {
			return "nResolverIOS", "interactive", true
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`))
	req.RemoteAddr = "100.64.0.50:12345"
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("X-Pairling-Peer-Node", "forged-node")
	req.Header.Set("X-Pairling-Peer-Provenance", "tagged")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if forwardedHeader != "nResolverIOS" {
		t.Fatalf("peer-node header = %q, want resolver value nResolverIOS", forwardedHeader)
	}
	if forwardedProvenance != "interactive" {
		t.Fatalf("peer-provenance header = %q, want resolver value interactive", forwardedProvenance)
	}
}

// TestRewriteInjectsNoHeadersWhenResolverRejects proves that when the resolver
// returns ok=false, NEITHER the peer-node NOR the peer-provenance header reaches
// the upstream, and any client-supplied copies are stripped.
func TestRewriteInjectsNoHeadersWhenResolverRejects(t *testing.T) {
	var sawNode bool
	var sawProvenance bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawNode = r.Header["X-Pairling-Peer-Node"]
		_, sawProvenance = r.Header["X-Pairling-Peer-Provenance"]
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Options{
		Upstream:     upstreamURL,
		MaxBodyBytes: 1024,
		Mode:         ExposureModePairlingConnect,
		PeerNodeResolver: peerNodeResolverFunc(func(_ context.Context, _ string) (string, string, bool) {
			return "", "", false
		}),
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/send-text", strings.NewReader(`{}`))
	req.RemoteAddr = "100.64.0.50:12345"
	req.Header.Set("Authorization", "Bearer device-token")
	req.Header.Set("X-Pairling-Peer-Node", "forged-node")
	req.Header.Set("X-Pairling-Peer-Provenance", "interactive")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if sawNode {
		t.Fatal("peer-node header reached upstream when resolver rejected")
	}
	if sawProvenance {
		t.Fatal("peer-provenance header reached upstream when resolver rejected")
	}
}

func TestPairlingConnectModeMatchesEndpointContract(t *testing.T) {
	contract := loadEndpointContractForTesting(t)
	var forwarded []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded = append(forwarded, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	handler := newTestHandlerWithMode(t, upstream.URL, 1024, nil, ExposureModePairlingConnect, nil)

	for _, row := range contract.Rows {
		if !row.AssertConnectdParity {
			continue
		}
		req := httptest.NewRequest(row.Method, "http://pairling-connect.local"+row.SamplePath, strings.NewReader(`{}`))
		if row.BearerRequired {
			req.Header.Set("Authorization", "Bearer device-token")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		got := rec.Code == http.StatusOK
		if got != row.ConnectdPairlingConnect {
			t.Fatalf("%s %s connectd allowed = %t, want %t (status=%d body=%s)", row.Method, row.SamplePath, got, row.ConnectdPairlingConnect, rec.Code, rec.Body.String())
		}
	}
	if len(forwarded) == 0 {
		t.Fatal("contract did not exercise any forwarded connectd rows")
	}
}

func TestFileProviderRootsPostBlockedRemotelyGetAllowed(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/fileprovider/roots" {
			t.Fatalf("remote POST /fileprovider/roots reached upstream")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	for _, mode := range []ExposureMode{ExposureModePairlingConnect, ExposureModePostPair, ExposureModeSSH} {
		handler := newTestHandlerWithMode(t, upstream.URL, 16384, nil, mode, nil)

		getReq := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/fileprovider/roots", nil)
		getReq.Header.Set("Authorization", "Bearer device-token")
		getRec := httptest.NewRecorder()
		handler.ServeHTTP(getRec, getReq)
		if getRec.Code != http.StatusOK {
			t.Fatalf("mode=%v GET /fileprovider/roots status=%d, want 200", mode, getRec.Code)
		}

		postReq := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/fileprovider/roots", strings.NewReader(`{"roots":[]}`))
		postReq.Header.Set("Authorization", "Bearer device-token")
		postRec := httptest.NewRecorder()
		handler.ServeHTTP(postRec, postReq)
		if postRec.Code != http.StatusMethodNotAllowed && postRec.Code != http.StatusForbidden {
			t.Fatalf("mode=%v POST /fileprovider/roots status=%d, want 405/403 (body=%s)", mode, postRec.Code, postRec.Body.String())
		}
		if !strings.Contains(postRec.Body.String(), "method_not_allowed") && !strings.Contains(postRec.Body.String(), "path_not_allowlisted") {
			t.Fatalf("mode=%v POST /fileprovider/roots expected method_not_allowed/path_not_allowlisted, got %s", mode, postRec.Body.String())
		}
	}
}

func TestPrePairClaimsAreRateLimitedAndBodyLimited(t *testing.T) {
	for _, path := range []string{"/pair/psk-activate", "/pair/psk-claim-v2"} {
		t.Run(path, func(t *testing.T) {
			var upstreamCalls int
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				upstreamCalls++
				w.WriteHeader(http.StatusOK)
			}))
			defer upstream.Close()
			limiter := NewMemoryRateLimiter(1, time.Minute)
			handler := newTestHandlerWithMode(t, upstream.URL, defaultMaxBodyBytes, nil, ExposureModePrePair, limiter)

			req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local"+path, strings.NewReader(`{}`))
			req.RemoteAddr = "100.64.0.8:12345"
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("first claim status = %d body = %s", rec.Code, rec.Body.String())
			}

			req = httptest.NewRequest(http.MethodPost, "http://pairling-connect.local"+path, strings.NewReader(`{}`))
			req.RemoteAddr = "100.64.0.8:12345"
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("second claim status = %d body = %s", rec.Code, rec.Body.String())
			}

			largeBody := strings.NewReader(strings.Repeat("x", int(prePairMaxBodyBytes)+1))
			req = httptest.NewRequest(http.MethodPost, "http://pairling-connect.local"+path, largeBody)
			req.RemoteAddr = "100.64.0.9:12345"
			req.ContentLength = prePairMaxBodyBytes + 1
			rec = httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Fatalf("large claim status = %d body = %s", rec.Code, rec.Body.String())
			}

			if upstreamCalls != 1 {
				t.Fatalf("upstream calls = %d, want 1", upstreamCalls)
			}
		})
	}
}

type endpointContractForTesting struct {
	Rows []endpointContractRowForTesting `json:"rows"`
}

type endpointContractRowForTesting struct {
	Method                  string `json:"method"`
	SamplePath              string `json:"sample_path"`
	ConnectdPairlingConnect bool   `json:"connectd_pairling_connect"`
	ConnectdSSHGateway      bool   `json:"connectd_ssh_gateway"`
	BearerRequired          bool   `json:"bearer_required"`
	AssertConnectdParity    bool   `json:"assert_connectd_parity"`
}

func loadEndpointContractForTesting(t *testing.T) endpointContractForTesting {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "thoughts", "shared", "contracts", "pairling-connect-endpoints.json"))
	if err != nil {
		t.Fatal(err)
	}
	var contract endpointContractForTesting
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	return contract
}

const testGatewayToken = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newTestHandler(t *testing.T, upstream string, maxBody int64, logger Logger) http.Handler {
	return newTestHandlerWithMode(t, upstream, maxBody, logger, ExposureModePostPair, nil)
}

func newTestHandlerWithMode(t *testing.T, upstream string, maxBody int64, logger Logger, mode ExposureMode, limiter RateLimiter) http.Handler {
	t.Helper()
	upstreamURL, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Options{
		Upstream:     upstreamURL,
		MaxBodyBytes: maxBody,
		Mode:         mode,
		Logger:       logger,
		RateLimiter:  limiter,
		GatewayToken: func() string { return testGatewayToken },
	})
	if err != nil {
		t.Fatal(err)
	}
	return handler
}

func TestReverseProxyTransportPoolBufferPoolAndInstantSSEFlush(t *testing.T) {
	firstFrameSent := make(chan struct{})
	releaseStream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: ping\ndata: one\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		close(firstFrameSent)
		<-releaseStream
		_, _ = w.Write([]byte("event: ping\ndata: two\n\n"))
	}))
	defer upstream.Close()

	upstreamURL, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHandler(Options{
		Upstream: upstreamURL,
		Mode:     ExposureModePairlingConnect,
	})
	if err != nil {
		t.Fatal(err)
	}
	if handler.proxy.BufferPool == nil {
		t.Fatal("ReverseProxy BufferPool must be configured")
	}
	transport, ok := handler.proxy.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatalf("ReverseProxy Transport = %T, want *http.Transport", handler.proxy.Transport)
	}
	if transport.MaxIdleConns != 8 || transport.MaxIdleConnsPerHost != 8 || transport.IdleConnTimeout != 250*time.Millisecond || !transport.DisableCompression {
		t.Fatalf("unexpected loopback transport pooling config: %+v", transport)
	}

	proxyServer := httptest.NewServer(handler)
	defer proxyServer.Close()

	req, err := http.NewRequest(http.MethodGet, proxyServer.URL+"/device-events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer device-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	<-firstFrameSent
	buf := make([]byte, 64)
	type readResult struct {
		n   int
		err error
	}
	ch := make(chan readResult, 1)
	go func() {
		n, rerr := resp.Body.Read(buf)
		ch <- readResult{n: n, err: rerr}
	}()
	select {
	case res := <-ch:
		if res.err != nil || !strings.Contains(string(buf[:res.n]), "data: one") {
			t.Fatalf("SSE first frame read = %q, err = %v", string(buf[:res.n]), res.err)
		}
	case <-time.After(time.Second):
		close(releaseStream)
		t.Fatal("ReverseProxy buffered SSE frame instead of flushing immediately")
	}
	close(releaseStream)
}

func TestPairDropBodyLimitsHonorOneMiBChunksAndTenMiBSmallFiles(t *testing.T) {
	handler := &Handler{maxBodyBytes: defaultMaxBodyBytes}
	if got := handler.requestBodyLimit(http.MethodPost, "/pairdrop/files"); got != pairDropSmallFileMaxBodyBytes {
		t.Fatalf("POST /pairdrop/files body limit = %d, want %d", got, pairDropSmallFileMaxBodyBytes)
	}
	if got := handler.requestBodyLimit(http.MethodPut, "/pairdrop/uploads/pu_123/bytes"); got != pairDropUploadChunkMaxBodyBytes {
		t.Fatalf("PUT /pairdrop/uploads/*/bytes body limit = %d, want %d", got, pairDropUploadChunkMaxBodyBytes)
	}
}

func TestMemoryRateLimiterLazyKeyPruningPeriodicSweepAndScoping(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	limiter := NewMemoryRateLimiter(2, time.Minute)
	limiter.now = func() time.Time { return now }
	limiter.sweepInterval = 60 * time.Second

	if !limiter.Allow("100.64.0.10:1000", http.MethodPost, "/pair/psk-claim-v2") {
		t.Fatal("first request rejected")
	}
	if !limiter.Allow("100.64.0.11:1000", http.MethodPost, "/pair/psk-claim-v2") {
		t.Fatal("second peer request rejected")
	}

	// Advance 30s (within window and before 60s sweep): first peer hits route limit on 3rd call.
	now = now.Add(30 * time.Second)
	if !limiter.Allow("100.64.0.10:1000", http.MethodPost, "/pair/psk-claim-v2") {
		t.Fatal("second request for peer 1 rejected")
	}
	if limiter.Allow("100.64.0.10:1000", http.MethodPost, "/pair/psk-claim-v2") {
		t.Fatal("third request for peer 1 within window should be rejected")
	}

	// Advance 35s more (total 65s >= 60s window & sweepInterval): periodic sweep evicts idle peer .11
	// and lazy key pruning admits peer .10 again.
	now = now.Add(35 * time.Second)
	if !limiter.Allow("100.64.0.10:1000", http.MethodPost, "/pair/psk-claim-v2") {
		t.Fatal("request after window expiry should pass")
	}
	limiter.mu.Lock()
	_, idleStillPresent := limiter.hits["100.64.0.11|*"]
	limiter.mu.Unlock()
	if idleStillPresent {
		t.Fatal("periodic 60s sweep did not evict expired idle peer keys")
	}

	// Verify PairlingConnect scopes strict rate limiting to /pair/* while post-pair bearer traffic is unthrottled.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	strictLimiter := NewMemoryRateLimiter(1, 5*time.Minute)
	connectHandler := newTestHandlerWithMode(t, upstream.URL, defaultMaxBodyBytes, nil, ExposureModePairlingConnect, strictLimiter)

	for i := range 10 {
		req := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil)
		req.RemoteAddr = "100.64.0.50:12345"
		req.Header.Set("Authorization", "Bearer paired-token")
		rec := httptest.NewRecorder()
		connectHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("authenticated post-pair request %d hit pre-pair rate limiter: %d", i+1, rec.Code)
		}
	}
	for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		req := httptest.NewRequest(http.MethodPost, "http://pairling-connect.local/pair/reauth-challenge", strings.NewReader(`{}`))
		req.RemoteAddr = "100.64.0.50:12345"
		rec := httptest.NewRecorder()
		connectHandler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("reauth request %d status = %d, want %d", i+1, rec.Code, want)
		}
	}
}

func TestRequestIDPropagationAndSingleProxyErrorLogWithRedactedCause(t *testing.T) {
	// 1. Caller-provided X-Pairling-Request-ID and Pairling-Request-ID propagate to upstream & echo in response.
	var seenIDs []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenIDs = append(seenIDs, r.Header.Get("X-Pairling-Request-ID"))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	logger := &recordingLogger{}
	h := newTestHandler(t, upstream.URL, 1024, logger)

	req1 := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil)
	req1.Header.Set("Authorization", "Bearer dev-tok")
	req1.Header.Set("X-Pairling-Request-ID", "req_test_123")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("req1 status = %d", rec1.Code)
	}
	if rec1.Header().Get("X-Pairling-Request-ID") != "req_test_123" {
		t.Fatalf("req1 response X-Pairling-Request-ID = %q, want req_test_123", rec1.Header().Get("X-Pairling-Request-ID"))
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil)
	req2.Header.Set("Authorization", "Bearer dev-tok")
	req2.Header.Set("Pairling-Request-ID", "proof_req_456")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Header().Get("X-Pairling-Request-ID") != "proof_req_456" {
		t.Fatalf("req2 response X-Pairling-Request-ID = %q, want proof_req_456", rec2.Header().Get("X-Pairling-Request-ID"))
	}

	req3 := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil)
	req3.Header.Set("Authorization", "Bearer dev-tok")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	minted := rec3.Header().Get("X-Pairling-Request-ID")
	if !strings.HasPrefix(minted, "req_") || len(minted) < 12 {
		t.Fatalf("req3 minted X-Pairling-Request-ID = %q, want req_<hex>", minted)
	}

	if len(seenIDs) != 3 || seenIDs[0] != "req_test_123" || seenIDs[1] != "proof_req_456" || seenIDs[2] != minted {
		t.Fatalf("upstream X-Pairling-Request-IDs = %v", seenIDs)
	}

	// 2. Bad http.sock permissions (0644) must emit EXACTLY ONE 502 upstream_error Event
	//    with RequestID, DurationMs, and root cause Err (NO duplicate outcome=forwarded!).
	tmpDir, err := os.MkdirTemp("/tmp", "pl-uds-obs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)
	badSock := filepath.Join(tmpDir, "http.sock")
	ln, err := net.Listen("unix", badSock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(badSock, 0o644); err != nil {
		t.Fatal(err)
	}

	errLogger := &recordingLogger{}
	u, _ := url.Parse(upstream.URL)
	udsHandler, err := NewHandler(Options{
		Upstream:           u,
		UpstreamSocketPath: badSock,
		Mode:               ExposureModePairlingConnect,
		Logger:             errLogger,
	})
	if err != nil {
		t.Fatal(err)
	}

	badReq := httptest.NewRequest(http.MethodGet, "http://pairling-connect.local/sessions-catalog", nil)
	badReq.Header.Set("Authorization", "Bearer dev-tok")
	badReq.Header.Set("X-Pairling-Request-ID", "req_bad_perms_789")
	badRec := httptest.NewRecorder()
	udsHandler.ServeHTTP(badRec, badReq)

	if badRec.Code != http.StatusBadGateway {
		t.Fatalf("bad perms http.sock status = %d, want 502", badRec.Code)
	}
	if badRec.Header().Get("X-Pairling-Request-ID") != "req_bad_perms_789" {
		t.Fatalf("502 response missing echoed X-Pairling-Request-ID: %q", badRec.Header().Get("X-Pairling-Request-ID"))
	}
	errLogger.mu.Lock()
	evs := append([]Event(nil), errLogger.events...)
	errLogger.mu.Unlock()
	if len(evs) != 1 {
		t.Fatalf("proxyError emitted %d events (double-log bug!), want 1: %+v", len(evs), evs)
	}
	if evs[0].Status != http.StatusBadGateway || evs[0].Outcome != "upstream_error" {
		t.Fatalf("unexpected proxyError event: %+v", evs[0])
	}
	if evs[0].RequestID != "req_bad_perms_789" {
		t.Fatalf("proxyError RequestID = %q, want req_bad_perms_789", evs[0].RequestID)
	}
	if !strings.Contains(evs[0].Err, "unsafe permissions") {
		t.Fatalf("proxyError Err missing root cause: %q", evs[0].Err)
	}

	// 3. sanitizeGatewayErr must redact secrets, bearer tokens, and auth URLs.
	redacted := sanitizeGatewayErr(fmt.Errorf("failed Bearer tok_abc123 sk-secret999 https://login.tailscale.com/a/secretpath\nnewline"))
	for _, forbidden := range []string{"tok_abc123", "sk-secret999", "secretpath", "\n"} {
		if strings.Contains(redacted, forbidden) {
			t.Fatalf("sanitizeGatewayErr leaked %q in %q", forbidden, redacted)
		}
	}
}
