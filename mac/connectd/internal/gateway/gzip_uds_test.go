package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEdgeGzipCompressesLargeJSONAndStripsUpstreamAcceptEncoding(t *testing.T) {
	var upstreamAcceptEncoding string
	largePayload := strings.Repeat(`{"key":"value","nested":[1,2,3]}`, 80)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAcceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, largePayload)
	}))
	defer upstream.Close()

	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Options{Upstream: u, Mode: ExposureModePostPair})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if upstreamAcceptEncoding != "" {
		t.Fatalf("expected Accept-Encoding stripped toward upstream, got %q", upstreamAcceptEncoding)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
		t.Fatalf("expected gzip Content-Encoding, got %q", got)
	}
	gr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip reader failed: %v", err)
	}
	defer gr.Close()
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	if string(decoded) != largePayload {
		t.Fatalf("decoded payload mismatch: got %d bytes, want %d", len(decoded), len(largePayload))
	}
}

func TestEdgeGzipBypassesSmallSSEBinaryAndRoutez(t *testing.T) {
	var logged []Event
	logger := funcLogger(func(ev Event) { logged = append(logged, ev) })

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/device-events":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: hello\ndata: "+strings.Repeat("x", 2048)+"\n\n")
		case "/routez":
			w.Header().Set("Content-Type", "application/json")
			body := map[string]any{
				"ok":               true,
				"schema_version":   1,
				"contract_version": "pairling-runtime-v1",
				"padding":          strings.Repeat("p", 2048),
				"runtime": map[string]any{
					"verified":         true,
					"contract_version": "pairling-runtime-v1",
				},
			}
			_ = json.NewEncoder(w).Encode(body)
		default:
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte(strings.Repeat("P", 2048)))
		}
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	h, err := NewHandler(Options{Upstream: u, Mode: ExposureModePostPair, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"/readyz", "/device-events", "/routez", "/pairdrop/files/f1/thumbnail"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if enc := rec.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("path %s must not be gzip-encoded, got %q", path, enc)
		}
	}
	foundVerified := false
	for _, ev := range logged {
		if ev.Path == "/routez" && ev.Outcome == "route_verified" {
			foundVerified = true
		}
	}
	if !foundVerified {
		t.Fatalf("expected /routez to log route_verified, got %+v", logged)
	}
}

func TestUpstreamUnixSocketTransportWithDisableKeepAlives(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pu-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "http.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := os.Chmod(sockPath, 0o600); err != nil {
		t.Fatal(err)
	}

	var gotConnectionHeader string
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotConnectionHeader = r.Header.Get("Connection")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"via":"unix"}`)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	u, _ := url.Parse("http://127.0.0.1:7773")
	h, err := NewHandler(Options{
		Upstream:           u,
		UpstreamSocketPath: sockPath,
		Mode:               ExposureModePostPair,
	})
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 over UDS, got %d (%s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"via":"unix"`) {
		t.Fatalf("expected response from UDS server, got %q", rec.Body.String())
	}
	if !strings.EqualFold(gotConnectionHeader, "close") {
		t.Fatalf("expected DisableKeepAlives to send Connection: close, got %q", gotConnectionHeader)
	}
}

type funcLogger func(Event)

func (f funcLogger) Log(ev Event) { f(ev) }

func TestEdgeGzipQZeroHeadStatusesPreCompressedAndContentTypes(t *testing.T) {
	largeBody := strings.Repeat(`{"row":"value","payload":"0123456789abcdef"}`, 60)
	var preCompressed bytes.Buffer
	gzw := gzip.NewWriter(&preCompressed)
	_, _ = gzw.Write([]byte(largeBody))
	_ = gzw.Close()
	preCompressedBytes := preCompressed.Bytes()

	t.Run("accept_encoding_q_values", func(t *testing.T) {
		for _, tc := range []struct {
			header string
			want   bool
		}{
			{header: "gzip;q=0", want: false},
			{header: "deflate, gzip; q=0.000", want: false},
			{header: "gzip;q=0.5", want: true},
			{header: "br, GZIP;Q=1.0", want: true},
			{header: "deflate", want: false},
		} {
			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			req.Header.Set("Accept-Encoding", tc.header)
			if got := requestAcceptsGzip(req); got != tc.want {
				t.Fatalf("requestAcceptsGzip(%q) = %t, want %t", tc.header, got, tc.want)
			}
		}
		headReq := httptest.NewRequest(http.MethodHead, "/health", nil)
		headReq.Header.Set("Accept-Encoding", "gzip")
		if requestAcceptsGzip(headReq) {
			t.Fatal("HEAD request must never activate gzip")
		}
	})

	t.Run("non_compressible_statuses_and_precompressed_upstream", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Query().Get("case") {
			case "204":
				w.WriteHeader(http.StatusNoContent)
			case "206":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, largeBody)
			case "304":
				w.WriteHeader(http.StatusNotModified)
			case "pre_gzip":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(preCompressedBytes)
			case "pre_br":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "br")
				_, _ = io.WriteString(w, largeBody)
			case "svg":
				w.Header().Set("Content-Type", "image/svg+xml")
				_, _ = io.WriteString(w, "<svg>"+strings.Repeat("<rect/>", 300)+"</svg>")
			case "pdf":
				w.Header().Set("Content-Type", "application/pdf")
				_, _ = io.WriteString(w, strings.Repeat("%PDF", 500))
			case "video":
				w.Header().Set("Content-Type", "video/mp4")
				_, _ = io.WriteString(w, strings.Repeat("V", 2048))
			case "audio":
				w.Header().Set("Content-Type", "audio/mpeg")
				_, _ = io.WriteString(w, strings.Repeat("A", 2048))
			case "vary_dup":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Vary", "Origin, accept-encoding")
				_, _ = io.WriteString(w, largeBody)
			case "vary_add":
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Vary", "Origin")
				_, _ = io.WriteString(w, largeBody)
			default:
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, largeBody)
			}
		}))
		defer upstream.Close()

		u, _ := url.Parse(upstream.URL)
		h, err := NewHandler(Options{Upstream: u, Mode: ExposureModePostPair})
		if err != nil {
			t.Fatal(err)
		}

		// q=0 must bypass compression end-to-end.
		q0Req := httptest.NewRequest(http.MethodGet, "/health", nil)
		q0Req.Header.Set("Accept-Encoding", "gzip;q=0")
		q0Rec := httptest.NewRecorder()
		h.ServeHTTP(q0Rec, q0Req)
		if enc := q0Rec.Header().Get("Content-Encoding"); enc != "" || q0Rec.Body.String() != largeBody {
			t.Fatalf("q=0 should bypass gzip: enc=%q len=%d", enc, q0Rec.Body.Len())
		}

		// 204, 206, 304 must never be compressed.
		for _, tc := range []struct {
			q    string
			want int
		}{
			{q: "204", want: http.StatusNoContent},
			{q: "206", want: http.StatusPartialContent},
			{q: "304", want: http.StatusNotModified},
		} {
			req := httptest.NewRequest(http.MethodGet, "/health?case="+tc.q, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want || rec.Header().Get("Content-Encoding") != "" {
				t.Fatalf("status %s got code=%d enc=%q", tc.q, rec.Code, rec.Header().Get("Content-Encoding"))
			}
		}

		// Pre-compressed gzip upstream must NOT be double-compressed.
		preGzReq := httptest.NewRequest(http.MethodGet, "/health?case=pre_gzip", nil)
		preGzReq.Header.Set("Accept-Encoding", "gzip")
		preGzRec := httptest.NewRecorder()
		h.ServeHTTP(preGzRec, preGzReq)
		if preGzRec.Header().Get("Content-Encoding") != "gzip" || !bytes.Equal(preGzRec.Body.Bytes(), preCompressedBytes) {
			t.Fatalf("pre-compressed gzip body was altered/double-compressed (got %d bytes, want %d)", preGzRec.Body.Len(), len(preCompressedBytes))
		}

		// Pre-compressed br upstream stays br.
		preBrReq := httptest.NewRequest(http.MethodGet, "/health?case=pre_br", nil)
		preBrReq.Header.Set("Accept-Encoding", "gzip")
		preBrRec := httptest.NewRecorder()
		h.ServeHTTP(preBrRec, preBrReq)
		if preBrRec.Header().Get("Content-Encoding") != "br" || preBrRec.Body.String() != largeBody {
			t.Fatalf("pre-compressed br response altered: enc=%q", preBrRec.Header().Get("Content-Encoding"))
		}

		// image/svg+xml IS compressible; pdf/video/audio are bypassed.
		svgReq := httptest.NewRequest(http.MethodGet, "/health?case=svg", nil)
		svgReq.Header.Set("Accept-Encoding", "gzip")
		svgRec := httptest.NewRecorder()
		h.ServeHTTP(svgRec, svgReq)
		if svgRec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("expected image/svg+xml to compress, got enc=%q", svgRec.Header().Get("Content-Encoding"))
		}
		for _, ctCase := range []string{"pdf", "video", "audio"} {
			req := httptest.NewRequest(http.MethodGet, "/health?case="+ctCase, nil)
			req.Header.Set("Accept-Encoding", "gzip")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Header().Get("Content-Encoding") != "" {
				t.Fatalf("%s must not be compressed, got enc=%q", ctCase, rec.Header().Get("Content-Encoding"))
			}
		}

		// Vary deduplication vs addition.
		dupReq := httptest.NewRequest(http.MethodGet, "/health?case=vary_dup", nil)
		dupReq.Header.Set("Accept-Encoding", "gzip")
		dupRec := httptest.NewRecorder()
		h.ServeHTTP(dupRec, dupReq)
		varyJoined := strings.Join(dupRec.Header().Values("Vary"), ", ")
		if strings.Count(strings.ToLower(varyJoined), "accept-encoding") != 1 {
			t.Fatalf("Vary duplicated Accept-Encoding: %q", varyJoined)
		}

		addReq := httptest.NewRequest(http.MethodGet, "/health?case=vary_add", nil)
		addReq.Header.Set("Accept-Encoding", "gzip")
		addRec := httptest.NewRecorder()
		h.ServeHTTP(addRec, addReq)
		varyAdded := strings.Join(addRec.Header().Values("Vary"), ", ")
		if !strings.Contains(varyAdded, "Origin") || !strings.Contains(varyAdded, "Accept-Encoding") {
			t.Fatalf("Vary missing Origin or Accept-Encoding: %q", varyAdded)
		}
	})
}

func TestEdgeGzipWriterFlushBeforeAndAfterThreshold(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Accept-Encoding", "gzip")

	// 1. Flush with 0 buffered bytes stays pending and still activates gzip when >1024 bytes arrive.
	rec1 := httptest.NewRecorder()
	gw1 := newEdgeGzipWriter(rec1, req, "/health")
	gw1.Header().Set("Content-Type", "application/json")
	gw1.WriteHeader(http.StatusOK)
	gw1.Flush()
	if gw1.state != edgeGzipPending {
		t.Fatalf("empty Flush should remain pending, got state=%d", gw1.state)
	}
	payload := strings.Repeat("a", edgeGzipMinBytes+128)
	if _, err := gw1.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	gw1.Flush()
	gw1.Close()
	if rec1.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip after deferred write, got enc=%q", rec1.Header().Get("Content-Encoding"))
	}
	gr, err := gzip.NewReader(rec1.Body)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil || string(decoded) != payload {
		t.Fatalf("gzip roundtrip mismatch: err=%v len=%d", err, len(decoded))
	}

	// 2. Flush mid-buffer (<1024 bytes) bypasses gzip immediately and stays uncompressed.
	rec2 := httptest.NewRecorder()
	gw2 := newEdgeGzipWriter(rec2, req, "/health")
	gw2.Header().Set("Content-Type", "application/json")
	if _, err := gw2.Write([]byte(`{"chunk":1}`)); err != nil {
		t.Fatal(err)
	}
	gw2.Flush()
	if gw2.state != edgeGzipBypassed {
		t.Fatalf("mid-buffer Flush should bypass gzip, got state=%d", gw2.state)
	}
	if !rec2.Flushed {
		t.Fatal("underlying Flusher was not flushed")
	}
	if _, err := gw2.Write([]byte(strings.Repeat("b", edgeGzipMinBytes+64))); err != nil {
		t.Fatal(err)
	}
	gw2.Close()
	if rec2.Header().Get("Content-Encoding") != "" {
		t.Fatalf("bypassed stream must not set Content-Encoding, got %q", rec2.Header().Get("Content-Encoding"))
	}
	if !strings.HasPrefix(rec2.Body.String(), `{"chunk":1}`) {
		t.Fatalf("unexpected bypassed body: %q", rec2.Body.String()[:32])
	}
}
