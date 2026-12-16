package main

// SPEC-p5 §2.1 — the SSH gateway: a third listener on loopback 7775 running
// the SAME gateway Handler in ExposureModeSSH. The SSH tunnel's remote end
// targets 7775 and nothing else; the perimeter holds identically because it
// IS the perimeter — no fifth allowlist copy exists.

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"dev.pairling/connectd/internal/gateway"
)

// sshGatewayEnabledFromEnv parses PAIRLING_SSH_GATEWAY. Off by default;
// `pairling setup --ssh` writes the LaunchAgent env that turns it on.
func sshGatewayEnabledFromEnv(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

// newSSHGatewayHandler builds the ExposureModeSSH gateway handler after
// refusing any non-loopback bind address: the tunnel's remote end is the
// only intended client, so 7775 never faces a network.
func newSSHGatewayHandler(upstream *url.URL, maxBodyBytes int64, addr string, gatewayToken func() string, logger gateway.Logger, extraSocketPaths ...string) (*gateway.Handler, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !loopbackHost(host) {
		return nil, errors.New("ssh gateway must bind loopback only")
	}
	var resolvedScreenSocket, resolvedUpstreamSocket string
	if len(extraSocketPaths) > 0 {
		resolvedScreenSocket = strings.TrimSpace(extraSocketPaths[0])
	}
	if len(extraSocketPaths) > 1 {
		resolvedUpstreamSocket = strings.TrimSpace(extraSocketPaths[1])
	}
	if logger == nil {
		logger = gatewayLogger{mode: "ssh"}
	}
	// Every request arriving over `ssh -L` shares loopback 127.0.0.1 and
	// carries a bearer token (/pair/* is structurally absent in ExposureModeSSH).
	// Size the operational budget for interactive sessions, terminal input, and
	// chunked PairDrop transfers (20 req/s per route class, 320 req/s global).
	return gateway.NewHandler(gateway.Options{
		Upstream:                  upstream,
		UpstreamSocketPath:        resolvedUpstreamSocket,
		UpstreamSocketFallbackTCP: resolvedUpstreamSocket != "",
		MaxBodyBytes:              maxBodyBytes,
		Mode:                      gateway.ExposureModeSSH,
		Logger:                    logger,
		RateLimiter:               gateway.NewMemoryRateLimiter(1200, time.Minute),
		GatewayToken:              gatewayToken,
		ScreenStreamSocketPath:    resolvedScreenSocket,
	})
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
