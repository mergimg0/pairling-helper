package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"dev.pairling/connectd/internal/ssehub"
)

const (
	busTokenHeader      = "X-Pairling-Bus-Token"
	streamOpenPath      = "/internal/stream-open"
	streamOpenTimeout   = 8 * time.Second
	streamOpenMaxBytes  = 4 * 1024 * 1024
)

var edgeSSEEligiblePaths = map[string]bool{
	"/device-events":              true,
	"/session-events-v2":          true,
	"/agent-activity-stream":      true,
	"/pairdrop/events-stream":     true,
	"/terminal-stream":            true,
	"/terminal-surface-stream-v2": true,
}

func isBrokerSplicePath(path string) bool {
	return path == "/terminal-stream" || path == "/terminal-surface-stream-v2"
}

func isEdgeSSEEligibleRequest(mode ExposureMode, r *http.Request, path string) bool {
	if mode == ExposureModeFunnelBootstrap || r == nil || r.Method != http.MethodGet {
		return false
	}
	if !edgeSSEEligiblePaths[path] {
		return false
	}
	q := r.URL.Query()
	if q.Get("once") == "1" || q.Get("ack_only") == "1" {
		return false
	}
	return true
}

func candidateTopicsForRequest(path string, r *http.Request) []string {
	switch path {
	case "/device-events":
		scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))
		if scope == "live" {
			return []string{"catalog:live"}
		}
		return []string{"catalog:all"}
	case "/session-events-v2":
		session := strings.TrimSpace(r.URL.Query().Get("session"))
		if session == "" {
			return nil
		}
		variant := "raw"
		if r.URL.Query().Get("raw") == "0" {
			variant = "slim"
		}
		return []string{"log:" + session + ":" + variant}
	case "/agent-activity-stream":
		return []string{"agent-activity"}
	case "/pairdrop/events-stream":
		return []string{"pairdrop:events"}
	default:
		return nil
	}
}

func newStreamID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "st_" + hex.EncodeToString(b[:])
}

// AttachSSEHub attaches an SSE hub and bus secret to a non-Funnel handler.
func (h *Handler) AttachSSEHub(hub *ssehub.Hub, busToken func() string) {
	if h.mode == ExposureModeFunnelBootstrap {
		return
	}
	h.sseHub = hub
	h.busToken = busToken
}

// tryServeEdgeSSE executes the /internal/stream-open handshake against pairlingd
// and, when pairlingd returns mode="stream", serves SSE fan-out directly from
// Go's ssehub without holding a Python worker thread.
// Returns handled=false only when pairlingd asks for normal HTTP passthrough.
func (h *Handler) tryServeEdgeSSE(w http.ResponseWriter, r *http.Request, path string) bool {
	if h.sseHub == nil || !h.sseHub.BusConnected() || !isEdgeSSEEligibleRequest(h.mode, r, path) {
		return false
	}
	if isBrokerSplicePath(path) && !h.sseHub.BrokerConfigured() {
		return false
	}

	streamID := newStreamID()
	if rc := getRequestLogContext(r); rc != nil {
		rc.setStreamID(streamID)
	}
	reqPayload := ssehub.StreamOpenRequest{
		SchemaVersion: 1,
		Method:        r.Method,
		Path:          path,
		Query:         r.URL.RawQuery,
		StreamID:      streamID,
		RingBounds:    h.sseHub.RingBounds(candidateTopicsForRequest(path, r)),
	}
	bodyBytes, err := json.Marshal(reqPayload)
	if err != nil {
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
		return true
	}

	openURL := *h.upstream
	openURL.Path = joinPath(h.upstream.Path, streamOpenPath)
	openURL.RawQuery = ""
	ctx, cancel := context.WithTimeout(r.Context(), streamOpenTimeout)
	defer cancel()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, openURL.String(), bytes.NewReader(bodyBytes))
	if err != nil {
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
		return true
	}
	upReq.Header.Set("Content-Type", "application/json")
	for _, hdr := range []string{
		"Authorization",
		"X-Pairling-Device-Stream-Contract",
		"X-Pairling-App-Build",
		"X-Pairling-App-Source-Revision",
		"X-Pairling-Request-Proof",
		"X-Pairling-Request-Ts",
		"X-Pairling-Request-Nonce",
		"Pairling-Request-ID",
		"Last-Event-ID",
	} {
		if val := r.Header.Get(hdr); val != "" {
			upReq.Header.Set(hdr, val)
		}
	}
	if rc := getRequestLogContext(r); rc != nil && rc.requestID != "" {
		upReq.Header.Set(requestIDHeader, rc.requestID)
	} else if reqID := resolveRequestID(r); reqID != "" {
		upReq.Header.Set(requestIDHeader, reqID)
	}
	if h.mode == ExposureModeSSH {
		upReq.Header.Set(peerProvenanceHeader, "ssh_gateway")
	}
	if h.peerNodeResolver != nil {
		if nodeID, prov, ok := h.peerNodeResolver.PeerNodeID(r.Context(), r.RemoteAddr); ok {
			if nodeID = strings.TrimSpace(nodeID); nodeID != "" {
				upReq.Header.Set(peerNodeHeader, nodeID)
				upReq.Header.Set(peerProvenanceHeader, prov)
			}
		}
	}
	if h.gatewayToken != nil {
		if token := strings.TrimSpace(h.gatewayToken()); token != "" {
			upReq.Header.Set("X-Pairling-Connect-Gateway", "pairling-connectd")
			upReq.Header.Set(internalTokenHeader, token)
		}
	}
	if h.busToken != nil {
		if btok := strings.TrimSpace(h.busToken()); btok != "" {
			upReq.Header.Set(busTokenHeader, btok)
		}
	}

	client := h.streamOpenClient
	if client == nil {
		client = h.probeClient
	}
	if client == nil {
		client = &http.Client{Timeout: streamOpenTimeout}
	}
	resp, err := client.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			h.rejectErr(w, r, 499, "client_cancelled", err)
			return true
		}
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
		return true
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, streamOpenMaxBytes+1))
	if err != nil {
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
		return true
	}
	if resp.StatusCode >= 400 {
		if int64(len(respBody)) > streamOpenMaxBytes {
			respBody = respBody[:streamOpenMaxBytes]
		}
		for _, k := range []string{"Content-Type", "Retry-After"} {
			if v := resp.Header.Get(k); v != "" {
				w.Header().Set(k, v)
			}
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
		h.log(r, resp.StatusCode, "stream_open_rejected")
		return true
	}
	if int64(len(respBody)) > streamOpenMaxBytes {
		// StreamPlan envelope exceeded the bounded cap; fall back to direct
		// HTTP passthrough instead of surfacing an upstream_error 502.
		return false
	}

	var plan ssehub.StreamPlan
	if err := json.Unmarshal(respBody, &plan); err != nil {
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", err)
		return true
	}
	if plan.Mode == "passthrough" {
		return false
	}
	if plan.Mode != "stream" {
		h.rejectErr(w, r, http.StatusBadGateway, "upstream_error", fmt.Errorf("unexpected stream-open mode %q", plan.Mode))
		return true
	}

	status := h.sseHub.ServeStream(w, r, &plan)
	outcome := "stream_completed"
	if status == 499 {
		outcome = "client_cancelled"
	} else if status >= 400 {
		outcome = "stream_revoked"
	}
	h.log(r, status, outcome)
	return true
}
