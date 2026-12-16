package gateway

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

const (
	edgeGzipMinBytes = 1024
	edgeGzipLevel    = 2
)

var edgeGzipWriterPool = sync.Pool{
	New: func() any {
		w, err := gzip.NewWriterLevel(io.Discard, edgeGzipLevel)
		if err != nil {
			return gzip.NewWriter(io.Discard)
		}
		return w
	},
}

func requestAcceptsGzip(r *http.Request) bool {
	if r == nil || r.Method == http.MethodHead {
		return false
	}
	for _, raw := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(raw, ",") {
			token, params, _ := strings.Cut(part, ";")
			if !strings.EqualFold(strings.TrimSpace(token), "gzip") {
				continue
			}
			if qIsZero(params) {
				return false
			}
			return true
		}
	}
	return false
}

func qIsZero(params string) bool {
	for _, item := range strings.Split(params, ";") {
		k, v, ok := strings.Cut(item, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err == nil && q <= 0 {
			return true
		}
	}
	return false
}

func isCompressibleContentType(raw string) bool {
	ct := strings.ToLower(strings.TrimSpace(strings.SplitN(raw, ";", 2)[0]))
	if ct == "" {
		return true
	}
	if ct == "text/event-stream" {
		return false
	}
	switch {
	case strings.HasPrefix(ct, "image/"):
		return ct == "image/svg+xml"
	case strings.HasPrefix(ct, "video/"), strings.HasPrefix(ct, "audio/"):
		return false
	case ct == "application/zip",
		ct == "application/gzip",
		ct == "application/x-gzip",
		ct == "application/zstd",
		ct == "application/pdf",
		ct == "application/octet-stream":
		return false
	default:
		return true
	}
}

func statusAllowsGzip(status int) bool {
	if status < http.StatusOK {
		return false
	}
	switch status {
	case http.StatusNoContent, http.StatusPartialContent, http.StatusNotModified:
		return false
	default:
		return true
	}
}

type edgeGzipState uint8

const (
	edgeGzipPending edgeGzipState = iota
	edgeGzipBypassed
	edgeGzipActive
)

// edgeGzipWriter buffers up to edgeGzipMinBytes before deciding whether to
// compress a response with a pooled gzip.Writer. It must wrap OUTSIDE
// statusRecorder so routez validation always inspects uncompressed bytes.
type edgeGzipWriter struct {
	w           http.ResponseWriter
	state       edgeGzipState
	status      int
	wroteHeader bool
	buf         bytes.Buffer
	gz          *gzip.Writer
}

func newEdgeGzipWriter(w http.ResponseWriter, r *http.Request, path string) *edgeGzipWriter {
	if path == "/routez" || !requestAcceptsGzip(r) {
		return nil
	}
	return &edgeGzipWriter{
		w:      w,
		status: http.StatusOK,
	}
}

func (g *edgeGzipWriter) Header() http.Header { return g.w.Header() }

func (g *edgeGzipWriter) Unwrap() http.ResponseWriter { return g.w }

func (g *edgeGzipWriter) WriteHeader(status int) {
	if g.wroteHeader {
		return
	}
	g.status = status
	g.wroteHeader = true
	h := g.w.Header()
	if !statusAllowsGzip(status) || h.Get("Content-Encoding") != "" || !isCompressibleContentType(h.Get("Content-Type")) {
		g.bypass()
		return
	}
	if clRaw := strings.TrimSpace(h.Get("Content-Length")); clRaw != "" {
		if cl, err := strconv.ParseInt(clRaw, 10, 64); err == nil {
			if cl < edgeGzipMinBytes {
				g.bypass()
				return
			}
			_ = g.activate()
			return
		}
	}
}

func (g *edgeGzipWriter) bypass() {
	if g.state == edgeGzipBypassed {
		return
	}
	g.state = edgeGzipBypassed
	g.w.WriteHeader(g.status)
	if g.buf.Len() > 0 {
		_, _ = g.w.Write(g.buf.Bytes())
		g.buf.Reset()
	}
}

func (g *edgeGzipWriter) activate() error {
	g.state = edgeGzipActive
	h := g.w.Header()
	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	addVaryHeader(h, "Accept-Encoding")
	g.w.WriteHeader(g.status)
	gz := edgeGzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(g.w)
	g.gz = gz
	if g.buf.Len() > 0 {
		_, err := g.gz.Write(g.buf.Bytes())
		g.buf.Reset()
		return err
	}
	return nil
}

func addVaryHeader(h http.Header, token string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	h.Add("Vary", token)
}

func (g *edgeGzipWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	switch g.state {
	case edgeGzipBypassed:
		return g.w.Write(p)
	case edgeGzipActive:
		return g.gz.Write(p)
	default:
		if g.buf.Len()+len(p) < edgeGzipMinBytes {
			return g.buf.Write(p)
		}
		if err := g.activate(); err != nil {
			return 0, err
		}
		return g.gz.Write(p)
	}
}

func (g *edgeGzipWriter) Flush() {
	switch g.state {
	case edgeGzipPending:
		if !g.wroteHeader {
			g.WriteHeader(http.StatusOK)
		}
		if g.state == edgeGzipPending {
			// ReverseProxy flushes right after WriteHeader when Content-Length
			// is unknown (-1). Text/event-stream already bypassed in WriteHeader;
			// defer deciding on other chunked responses until body bytes arrive.
			if g.buf.Len() == 0 {
				return
			}
			g.bypass()
		}
	case edgeGzipActive:
		if g.gz != nil {
			_ = g.gz.Flush()
		}
	}
	if fl, ok := g.w.(http.Flusher); ok {
		fl.Flush()
	}
}

func (g *edgeGzipWriter) Close() {
	if g == nil {
		return
	}
	switch g.state {
	case edgeGzipPending:
		if g.wroteHeader || g.buf.Len() > 0 {
			g.bypass()
		}
	case edgeGzipActive:
		if g.gz != nil {
			_ = g.gz.Close()
			g.gz.Reset(io.Discard)
			edgeGzipWriterPool.Put(g.gz)
			g.gz = nil
		}
	}
}
