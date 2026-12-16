package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dev.pairling/connectd/internal/e2eerelay"
	"dev.pairling/connectd/internal/gateway"
	runtimecfg "dev.pairling/connectd/internal/runtime"
	"dev.pairling/connectd/internal/ssehub"
	"dev.pairling/connectd/internal/status"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

var (
	buildVersion        = "development"
	buildSourceRevision = "unknown"
	buildSourceDirty    = "true"
)

type buildInfo struct {
	SchemaVersion  int    `json:"schema_version"`
	Version        string `json:"version"`
	SourceRevision string `json:"source_revision"`
	SourceDirty    bool   `json:"source_dirty"`
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && args[0] == "--build-info-json" {
		if err := writeBuildInfo(os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "cannot write build info: %v\n", err)
			return 1
		}
		return 0
	}

	fs := flag.NewFlagSet("pairling-connectd", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	home, _ := os.UserHomeDir()
	appSupport := runtimecfg.DefaultAppSupportRoot(home)
	defaultStateDir := runtimecfg.DefaultStateDir(home)
	defaultHostname := runtimecfg.StableHostname(appSupport, defaultStateDir)
	defaultControlSocket := strings.TrimSpace(os.Getenv("PAIRLING_CONNECTD_CONTROL_SOCKET"))
	if defaultControlSocket == "" {
		defaultControlSocket = filepath.Join(home, ".claude", "companion", "connectd-control.sock")
	}
	defaultPairlingControlSocket := strings.TrimSpace(os.Getenv("PAIRLING_CONTROL_SOCKET"))
	if defaultPairlingControlSocket == "" {
		defaultPairlingControlSocket = filepath.Join(home, ".claude", "companion", "control.sock")
	}
	defaultBusSocket := strings.TrimSpace(os.Getenv("PAIRLING_BUS_SOCKET"))
	if defaultBusSocket == "" {
		defaultBusSocket = filepath.Join(home, ".claude", "companion", "connectd-bus.sock")
	}
	defaultPtyBrokerSocket := strings.TrimSpace(os.Getenv("PAIRLING_PTY_BROKER_SOCKET"))
	if defaultPtyBrokerSocket == "" {
		defaultPtyBrokerSocket = filepath.Join(home, ".claude", "companion", "pty-broker.sock")
	}

	defaultUpstreamSocket := strings.TrimSpace(os.Getenv("PAIRLING_HTTP_SOCKET"))
	upstreamSocketAuto := false
	if defaultUpstreamSocket == "" {
		defaultUpstreamSocket = filepath.Join(home, ".claude", "companion", "http.sock")
		upstreamSocketAuto = true
	}

	upstreamRaw := fs.String("upstream", "http://127.0.0.1:7773", "Pairling daemon upstream URL")
	upstreamSocket := fs.String("upstream-socket", defaultUpstreamSocket, "optional pairlingd same-UID Unix HTTP socket path")
	listenAddr := fs.String("listen", ":7773", "tailnet-only service listen address")
	statusAddr := fs.String("status-addr", "127.0.0.1:7774", "loopback status server address")
	controlSocket := fs.String("control-socket", defaultControlSocket, "same-UID Unix status/control socket path")
	pairlingControlSocket := fs.String("pairling-control-socket", defaultPairlingControlSocket, "pairlingd same-UID Unix control socket path")
	busSocket := fs.String("bus-socket", defaultBusSocket, "same-UID Unix SSE pub/sub bus socket path")
	ptyBrokerSocket := fs.String("pty-broker-socket", defaultPtyBrokerSocket, "same-UID Unix pty-broker.sock path for direct terminal splicing")
	stateDir := fs.String("state-dir", defaultStateDir, "tsnet state directory")
	hostname := fs.String("hostname", defaultHostname, "tailnet hostname for this Pairling Connect node")
	controlURL := fs.String("control-url", defaultControlURL(), "advanced: custom Tailscale-compatible control server URL")
	maxBodyBytes := fs.Int64("max-body-bytes", 1_000_000, "maximum proxied request body size")
	verbose := fs.Bool("verbose", false, "enable verbose tsnet backend logs")
	// WS1: a tagged auth key (minted from an OAuth client scoped to
	// tag:pairling-connect) registers this node pre-authorized AND with key
	// expiry disabled — no 180-day re-auth cliff, no per-node REST call.
	// Empty uses the current interactive browser-approval fallback.
	authKeyTag := fs.String("auth-key-tag", defaultAuthKeyTag(), "tag applied to this node when registering with an auth key")
	funnelDefault := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PAIRLING_CONNECT_FUNNEL"))) {
	case "1", "true", "on", "yes":
		funnelDefault = true
	}
	funnelEnabled := fs.Bool("funnel", funnelDefault, "expose a public Tailscale Funnel listener for the pre-pair bootstrap claim (off by default)")
	sshGatewayEnabled := fs.Bool("ssh-gateway", sshGatewayEnabledFromEnv(os.Getenv("PAIRLING_SSH_GATEWAY")), "open the loopback SSH-tunnel gateway listener (off by default)")
	sshGatewayAddr := fs.String("ssh-gateway-addr", "127.0.0.1:7775", "loopback address the SSH-tunnel gateway listens on")
	e2eeRelayURL := fs.String("e2ee-relay-url", defaultE2EERelayURL(), "E2EE reverse-stream relay base URL for short iOS extensions (set to 'off' to disable)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if strings.TrimSpace(*hostname) == "" {
		*hostname = runtimecfg.HostnameFromInstallID("")
	}

	upstream, err := url.Parse(*upstreamRaw)
	if err != nil {
		log.Printf("invalid upstream: %v", err)
		return 2
	}
	if err := ensurePrivateDir(*stateDir); err != nil {
		log.Printf("cannot prepare state dir: %v", err)
		return 1
	}
	info, err := currentBuildInfo()
	if err != nil {
		log.Printf("cannot read build identity: %v", err)
		return 1
	}
	gatewayToken := (&internalHookTokenCache{home: home}).load
	busToken := (&busSecretCache{home: home}).load
	brokerToken := (&ptyBrokerSecretCache{home: home}).load
	var sseHub *ssehub.Hub
	if busSockPath := strings.TrimSpace(*busSocket); busSockPath != "" {
		if hub, hubErr := ssehub.NewHub(busSockPath, busToken); hubErr != nil {
			log.Printf("cannot start SSE bus hub (%s): %v (continuing with proxy fallback)", busSockPath, hubErr)
		} else {
			if brokerSockPath := strings.TrimSpace(*ptyBrokerSocket); brokerSockPath != "" {
				hub.AttachBroker(brokerSockPath, brokerToken)
			}
			sseHub = hub
			defer func() { _ = sseHub.Close() }()
		}
	}

	statusStore := status.NewStore(*hostname)
	statusStore.SetControlURLMode(controlURLMode(*controlURL))
	statusStore.SetListenPort(listenPort(*listenAddr))
	statusStore.SetBuildIdentity(os.Getpid(), info.Version, info.SourceRevision, info.SourceDirty)
	if sseHub != nil {
		statusStore.SetSSEHubStatsProvider(sseHub.Stats)
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	authOpener := newAuthOpenGate()
	statusServer, err := startStatusServer(*statusAddr, statusStore, home, authOpener)
	if err != nil {
		log.Printf("cannot start status server: %v", err)
		return 1
	}
	defer shutdownHTTPServer(statusServer)
	controlServer, err := startUnixControlServer(*controlSocket, statusStore, authOpener)
	if err != nil {
		log.Printf("cannot start Unix control server: %v", err)
		return 1
	}
	defer controlServer.Close()

	srv := &tsnet.Server{
		Dir:        *stateDir,
		Hostname:   *hostname,
		ControlURL: strings.TrimSpace(*controlURL),
		UserLogf:   userLogf(statusStore),
	}
	// WS1: tagged auth-key registration. A tagged node never expires its key,
	// eliminating the 180-day re-auth cliff without any Tailscale REST call.
	if authKey := loadTailscaleAuthKey(appSupport); authKey != "" {
		srv.AuthKey = authKey
		if tag := strings.TrimSpace(*authKeyTag); tag != "" {
			srv.AdvertiseTags = []string{tag}
		}
		statusStore.SetAuthKeyMode("tagged")
		log.Printf("pairling-connectd registering with tagged auth key (tag=%s)", strings.TrimSpace(*authKeyTag))
	} else {
		statusStore.SetAuthKeyMode("interactive")
	}
	if *verbose {
		srv.Logf = func(format string, args ...any) {
			log.Printf("tsnet: "+format, args...)
		}
	}

	peerResolver := newTailscalePeerNodeResolver(func() (whoIsClient, error) {
		return srv.LocalClient()
	})
	screenMediaSocket := strings.TrimSpace(os.Getenv("PAIRLING_SCREEN_MEDIA_SOCKET"))
	if screenMediaSocket == "" {
		screenMediaSocket = filepath.Join(appSupport, "automation", "screen-media.sock")
	}
	resolvedUpstreamSocket := strings.TrimSpace(*upstreamSocket)
	upstreamSocketFallbackTCP := false
	if upstreamSocketAuto && resolvedUpstreamSocket == defaultUpstreamSocket {
		if strings.TrimSpace(*upstreamRaw) != "http://127.0.0.1:7773" {
			resolvedUpstreamSocket = ""
		} else {
			upstreamSocketFallbackTCP = true
		}
	}
	handler, err := gateway.NewHandler(gateway.Options{
		Upstream:                  upstream,
		UpstreamSocketPath:        resolvedUpstreamSocket,
		UpstreamSocketFallbackTCP: upstreamSocketFallbackTCP,
		MaxBodyBytes:              *maxBodyBytes,
		Mode:                      gateway.ExposureModePairlingConnect,
		Logger:                    gatewayLogger{store: statusStore, mode: "tailnet"},
		RateLimiter:               gateway.NewMemoryRateLimiter(20, 5*time.Minute),
		PeerNodeResolver:          peerResolver,
		GatewayToken:              gatewayToken,
		BusToken:                  busToken,
		SSEHub:                    sseHub,
		ScreenStreamSocketPath:    screenMediaSocket,
	})
	if err != nil {
		log.Printf("cannot create gateway: %v", err)
		return 1
	}

	ln, err := srv.Listen("tcp", *listenAddr)
	if err != nil {
		statusStore.SetLastError(err.Error())
		log.Printf("cannot start tailnet listener: %v", err)
		return 1
	}
	defer srv.Close()
	// Register sseHub.Close() AFTER srv.Close() so LIFO guarantees active SSE
	// handlers flush daemon_restarting while tsnet is still open on any exit path.
	if sseHub != nil {
		defer func() { _ = sseHub.Close() }()
	}
	statusStore.SetListenerRunning(true)
	go monitorTailnetState(ctx, srv, statusStore, peerResolver)
	go monitorUpstream(
		ctx,
		upstream,
		*pairlingControlSocket,
		statusStore,
		upstreamHealthyProbeInterval,
		upstreamRecoveryProbeInterval,
	)
	startE2EERelayWorker(ctx, appSupport, *hostname, upstream.String(), *e2eeRelayURL, statusStore)

	// Optional public Funnel listener for the pre-pair bootstrap claim, off by
	// default. A SEPARATE handler in ExposureModeFunnelBootstrap,
	// never the tailnet pairling_connect handler, so the bearer post-pair surface
	// is structurally unreachable over Funnel. A failure to open is logged and
	// recorded but does not bring down the tailnet listener.
	var funnelServer *http.Server
	if *funnelEnabled {
		funnelMacIDHash := ""
		if id := strings.TrimSpace(runtimecfg.LoadInstallID(appSupport)); id != "" {
			sum := sha256.Sum256([]byte(id))
			funnelMacIDHash = hex.EncodeToString(sum[:])
		}
		funnelHandler, ferr := gateway.NewHandler(gateway.Options{
			Upstream:                  upstream,
			UpstreamSocketPath:        resolvedUpstreamSocket,
			UpstreamSocketFallbackTCP: upstreamSocketFallbackTCP,
			MaxBodyBytes:              *maxBodyBytes,
			Mode:                      gateway.ExposureModeFunnelBootstrap,
			Logger:                    gatewayLogger{store: statusStore, mode: "funnel"},
			FunnelLimiter:             gateway.NewFunnelLimiter(120, 5, 6),
			FunnelMacIDHash:           funnelMacIDHash,
			GatewayToken:              gatewayToken,
		})
		if ferr != nil {
			log.Printf("cannot create funnel gateway: %v", ferr)
			return 1
		}
		funnelLn, ferr := srv.ListenFunnel("tcp", ":443", tsnet.FunnelOnly())
		if ferr != nil {
			statusStore.SetLastError(ferr.Error())
			log.Printf("cannot start funnel listener: %v", ferr)
		} else {
			funnelServer = newFunnelHTTPServer(funnelHandler, ctx)
			if domains := srv.CertDomains(); len(domains) > 0 {
				statusStore.SetFunnelHostname(domains[0])
				log.Printf("pairling-connectd funnel listener open host=%s", domains[0])
			}
			go func() {
				if serr := funnelServer.Serve(funnelLn); serr != nil && !errors.Is(serr, http.ErrServerClosed) {
					statusStore.SetLastError(serr.Error())
					log.Printf("funnel server stopped: %v", serr)
				}
			}()
		}
	}

	baseCtxFn := func(net.Listener) context.Context { return ctx }

	// SPEC-p5 §2.1: the loopback SSH-tunnel gateway, off by default. A
	// SEPARATE handler in ExposureModeSSH — post-pair surface only, no
	// /pair/* lifecycle — so a user-supplied `ssh -L` targets the perimeter
	// and never the daemon's loopback trust tier. A failure to open is
	// logged but does not bring down the tailnet listener.
	var sshServer *http.Server
	if *sshGatewayEnabled {
		sshHandler, serr := newSSHGatewayHandler(
			upstream,
			*maxBodyBytes,
			*sshGatewayAddr,
			gatewayToken,
			gatewayLogger{store: statusStore, mode: "ssh"},
			screenMediaSocket,
			resolvedUpstreamSocket,
		)
		if serr != nil {
			log.Printf("cannot create ssh gateway: %v", serr)
			return 1
		}
		if sseHub != nil {
			sshHandler.AttachSSEHub(sseHub, busToken)
		}
		sshLn, serr := net.Listen("tcp", *sshGatewayAddr)
		if serr != nil {
			statusStore.SetLastError(serr.Error())
			log.Printf("cannot start ssh gateway listener: %v", serr)
		} else {
			sshServer = &http.Server{
				Handler:           sshHandler,
				BaseContext:       baseCtxFn,
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       60 * time.Second,
			}
			log.Printf("pairling-connectd ssh gateway open addr=%s", *sshGatewayAddr)
			go func() {
				if serveErr := sshServer.Serve(sshLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
					statusStore.SetLastError(serveErr.Error())
					log.Printf("ssh gateway server stopped: %v", serveErr)
				}
			}()
		}
	}

	log.Printf("pairling-connectd hostname=%s state_dir=%s listen=%s upstream=%s status=%s", *hostname, *stateDir, *listenAddr, upstream.String(), *statusAddr)
	server := &http.Server{
		Handler:           handler,
		BaseContext:       baseCtxFn,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(ln)
	}()

	select {
	case <-sigCtx.Done():
		peerResolver.Invalidate()
		drainAndShutdown(sseHub, cancel, server, funnelServer, sshServer)
		return 0
	case err := <-errCh:
		peerResolver.Invalidate()
		drainAndShutdown(sseHub, cancel, server, funnelServer, sshServer)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			statusStore.SetLastError(err.Error())
			log.Printf("tailnet server stopped: %v", err)
			return 1
		}
		return 0
	}
}

func drainAndShutdown(sseHub *ssehub.Hub, cancel context.CancelFunc, servers ...*http.Server) {
	// Close sseHub FIRST while HTTP listeners and tsnet remain open so active
	// SSE handlers flush daemon_restarting cleanly before teardown.
	if sseHub != nil {
		_ = sseHub.Close()
	}
	// Cancel BaseContext and background workers so non-hub long-lived handlers
	// exit promptly instead of waiting for shutdownHTTPServer's 3s deadline.
	if cancel != nil {
		cancel()
	}
	var wg sync.WaitGroup
	for _, s := range servers {
		if s == nil {
			continue
		}
		wg.Add(1)
		go func(srv *http.Server) {
			defer wg.Done()
			shutdownHTTPServer(srv)
		}(s)
	}
	wg.Wait()
}

func newFunnelHTTPServer(handler http.Handler, baseCtx context.Context) *http.Server {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if baseCtx != nil {
		srv.BaseContext = func(net.Listener) context.Context { return baseCtx }
	}
	return srv
}

func currentBuildInfo() (buildInfo, error) {
	dirty, err := strconv.ParseBool(strings.TrimSpace(buildSourceDirty))
	if err != nil {
		return buildInfo{}, fmt.Errorf("invalid source dirty stamp: %w", err)
	}
	return buildInfo{
		SchemaVersion:  1,
		Version:        strings.TrimSpace(buildVersion),
		SourceRevision: strings.TrimSpace(buildSourceRevision),
		SourceDirty:    dirty,
	}, nil
}

func writeBuildInfo(writer io.Writer) error {
	info, err := currentBuildInfo()
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(info)
}

func defaultControlURL() string {
	return strings.TrimSpace(os.Getenv("PAIRLING_CONTROL_URL"))
}

func controlURLMode(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return status.DefaultControlURLMode
	}
	return status.CustomControlURLMode
}

// defaultAuthKeyTag is the ACL tag applied to Pairling Connect nodes that
// register with a tagged auth key. Tagged nodes do not expire their keys.
func defaultAuthKeyTag() string {
	if tag := strings.TrimSpace(os.Getenv("PAIRLING_TS_AUTHKEY_TAG")); tag != "" {
		return tag
	}
	return "tag:pairling-connect"
}

func defaultE2EERelayURL() string {
	if raw := strings.TrimSpace(os.Getenv("PAIRLING_E2EE_RELAY_URL")); raw != "" {
		return raw
	}
	return "https://relay.pairling.dev"
}

func startE2EERelayWorker(
	ctx context.Context,
	appSupport string,
	hostname string,
	upstreamBaseURL string,
	relayURL string,
	statusStore *status.Store,
) {
	trimmedURL := strings.TrimSpace(relayURL)
	switch strings.ToLower(trimmedURL) {
	case "", "off", "disabled", "none", "0", "false":
		statusStore.SetE2EERelayState("disabled")
		return
	}
	identityDir := filepath.Join(appSupport, "connectd")
	identity, err := e2eerelay.LoadOrCreateIdentity(identityDir)
	if err != nil {
		log.Printf("e2ee relay identity unavailable: %v", err)
		statusStore.SetE2EERelayState("identity_error")
		return
	}
	macID := strings.TrimSpace(runtimecfg.LoadInstallID(appSupport))
	if macID == "" {
		macID = strings.TrimSpace(hostname)
	}
	statusStore.SetE2EERelayConfig(macID, identity.PublicKeyB64, trimmedURL)
	statusStore.SetE2EERelayState("connecting")

	client := &e2eerelay.Client{
		RelayBaseURL:    trimmedURL,
		UpstreamBaseURL: upstreamBaseURL,
		MacID:           macID,
		StreamToken:     identity.StreamToken,
		PrivateKey:      identity.PrivateKey,
		OnStateChange: func(state string, err error) {
			statusStore.SetE2EERelayState(state)
			if err != nil && state == "backoff" {
				log.Printf("e2ee relay stream disconnected (will retry): %v", err)
			}
		},
	}
	log.Printf("pairling-connectd e2ee relay worker started mac_id=%s relay=%s", macID, trimmedURL)
	go client.RunLoop(ctx)
}

// loadTailscaleAuthKey resolves a tagged auth key, preferring the environment
// (PAIRLING_TS_AUTHKEY) over a mode-600 credential file under Application
// Support. Returns "" when neither is present, selecting interactive auth.
func loadTailscaleAuthKey(appSupport string) string {
	if key := strings.TrimSpace(os.Getenv("PAIRLING_TS_AUTHKEY")); key != "" {
		return key
	}
	path := filepath.Join(appSupport, "connectd", "connectd-ts-authkey")
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func listenPort(addr string) int {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return status.DefaultListenPort
	}
	_, portString, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.HasPrefix(addr, ":") {
			portString = strings.TrimPrefix(addr, ":")
		} else {
			idx := strings.LastIndex(addr, ":")
			if idx >= 0 && idx < len(addr)-1 {
				portString = addr[idx+1:]
			}
		}
	}
	port, err := strconv.Atoi(portString)
	if err != nil || port <= 0 {
		return status.DefaultListenPort
	}
	return port
}

type gatewayLogger struct {
	store *status.Store
	mode  string
}

func (l gatewayLogger) Log(event gateway.Event) {
	isQuietChunk := event.Method == http.MethodPut &&
		strings.HasPrefix(event.Path, "/pairdrop/uploads/") &&
		strings.HasSuffix(event.Path, "/bytes") &&
		event.Status >= 200 && event.Status < 300
	if !isQuietChunk {
		var b strings.Builder
		fmt.Fprintf(&b, "gateway method=%s path=%s status=%d outcome=%s duration_ms=%d",
			event.Method, event.Path, event.Status, event.Outcome, event.DurationMs)
		if l.mode != "" {
			fmt.Fprintf(&b, " mode=%s", l.mode)
		}
		if event.RequestID != "" {
			fmt.Fprintf(&b, " req_id=%s", event.RequestID)
		}
		if event.StreamID != "" {
			fmt.Fprintf(&b, " stream_id=%s", event.StreamID)
		}
		if event.Err != "" {
			fmt.Fprintf(&b, " err=%q", status.Redact(event.Err))
		}
		log.Print(b.String())
	}
	if l.store != nil {
		l.store.RecordGatewayEvent(event.Method, event.Path, event.Status, event.Outcome)
	}
}

func userLogf(store *status.Store) func(string, ...any) {
	return func(format string, args ...any) {
		msg := fmt.Sprintf(format, args...)
		redacted := status.Redact(msg)
		log.Printf("tailscale: %s", redacted)
		if strings.Contains(msg, "login.tailscale.com") || strings.Contains(strings.ToLower(msg), "auth") {
			store.SetAuthPending(msg)
		}
	}
}

func ensurePrivateDir(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("state dir is required")
	}
	cleaned := filepath.Clean(path)
	if err := os.MkdirAll(cleaned, 0o700); err != nil {
		return err
	}
	return os.Chmod(cleaned, 0o700)
}

func newStatusHandler(home string, store *status.Store, openers ...*authOpenGate) http.Handler {
	mux := http.NewServeMux()
	authOpener := newAuthOpenGate()
	if len(openers) > 0 && openers[0] != nil {
		authOpener = openers[0]
	}
	mux.Handle("/status", store.Handler())
	mux.HandleFunc("/auth/open", func(w http.ResponseWriter, r *http.Request) {
		handleAuthOpen(w, r, store, authOpener)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})
	return requireInternalStatusToken(home, mux)
}

func startStatusServer(addr string, store *status.Store, home string, openers ...*authOpenGate) (*http.Server, error) {
	server := &http.Server{
		Addr:              addr,
		Handler:           newStatusHandler(home, store, openers...),
		ReadHeaderTimeout: 5 * time.Second,
	}
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("status server stopped: %v", err)
			store.SetLastError(err.Error())
		}
	}()
	return server, nil
}

const internalStatusTokenHeader = "X-Pairling-Internal-Token"

func requireInternalStatusToken(home string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackRemote(r.RemoteAddr) {
			http.Error(w, "loopback required", http.StatusForbidden)
			return
		}
		expected := loadInternalHookToken(home)
		provided := strings.TrimSpace(r.Header.Get(internalStatusTokenHeader))
		if expected == "" {
			http.Error(w, "internal status authentication unavailable", http.StatusServiceUnavailable)
			return
		}
		if len(provided) != len(expected) || subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

const authOpenRetryCooldown = 30 * time.Second

type authOpenProcess interface {
	Wait() error
}

type authOpenStarter func(rawURL string) (authOpenProcess, error)

type authOpenOutcome uint8

const (
	authOpenStarted authOpenOutcome = iota
	authOpenAlreadyRequested
	authOpenRetryBlocked
)

type authOpenGate struct {
	mu                 sync.Mutex
	currentURL         string
	lastAttempt        time.Time
	lastStartSucceeded bool
	inFlight           bool
	retryCooldown      time.Duration
	now                func() time.Time
	start              authOpenStarter
	runWorker          func(func())
}

func newAuthOpenGate() *authOpenGate {
	return &authOpenGate{
		retryCooldown: authOpenRetryCooldown,
		now:           time.Now,
		start: func(rawURL string) (authOpenProcess, error) {
			command := exec.Command("/usr/bin/open", rawURL)
			if err := command.Start(); err != nil {
				return nil, err
			}
			return command, nil
		},
		runWorker: func(work func()) {
			go work()
		},
	}
}

func (g *authOpenGate) open(rawURL string) (authOpenOutcome, error) {
	now := g.now()
	g.mu.Lock()
	urlChanged := rawURL != g.currentURL
	if urlChanged {
		g.currentURL = rawURL
		g.lastAttempt = time.Time{}
		g.lastStartSucceeded = false
	}
	if g.inFlight {
		g.mu.Unlock()
		if urlChanged {
			return authOpenRetryBlocked, nil
		}
		return authOpenAlreadyRequested, nil
	}
	if !g.lastAttempt.IsZero() && now.Before(g.lastAttempt.Add(g.retryCooldown)) {
		startSucceeded := g.lastStartSucceeded
		g.mu.Unlock()
		if startSucceeded {
			return authOpenAlreadyRequested, nil
		}
		return authOpenRetryBlocked, nil
	}
	g.lastAttempt = now
	process, err := g.start(rawURL)
	if err != nil {
		g.lastStartSucceeded = false
		g.mu.Unlock()
		return authOpenRetryBlocked, err
	}
	g.lastStartSucceeded = true
	g.inFlight = true
	g.mu.Unlock()

	g.runWorker(func() {
		_ = process.Wait()
		g.mu.Lock()
		g.inFlight = false
		g.mu.Unlock()
	})
	return authOpenStarted, nil
}

func handleAuthOpen(w http.ResponseWriter, r *http.Request, store *status.Store, opener *authOpenGate) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	if !isLoopbackRemote(r.RemoteAddr) {
		http.Error(w, "loopback required", http.StatusForbidden)
		return
	}
	writeAuthOpenResponse(w, store, opener)
}

func writeAuthOpenResponse(w http.ResponseWriter, store *status.Store, opener *authOpenGate) {

	w.Header().Set("Content-Type", "application/json")
	rawURL, ok := store.AuthURLForOpen()
	if !ok {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               false,
			"opened":           false,
			"auth_url_present": store.Snapshot().AuthURLPresent,
			"error":            "Pairling Connect auth URL is not available yet.",
		})
		return
	}
	outcome, err := opener.open(rawURL)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               false,
			"opened":           false,
			"auth_url_present": true,
			"error":            "Pairling Connect could not open browser approval.",
		})
		return
	}
	if outcome == authOpenRetryBlocked {
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":               false,
			"opened":           false,
			"auth_url_present": true,
			"error":            "Pairling Connect browser approval is temporarily unavailable.",
		})
		return
	}
	response := map[string]any{
		"ok":               true,
		"opened":           outcome == authOpenStarted,
		"auth_url_present": true,
	}
	if outcome == authOpenAlreadyRequested {
		response["error"] = "Pairling Connect browser approval was already requested."
	}
	_ = json.NewEncoder(w).Encode(response)
}

func isLoopbackRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	return ip != nil && ip.IsLoopback()
}

func shutdownHTTPServer(server *http.Server) {
	if server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = server.Shutdown(ctx)
}

type internalHookTokenCache struct {
	mu        sync.RWMutex
	home      string
	token     string
	checkedAt time.Time
}

func (cache *internalHookTokenCache) load() string {
	now := time.Now()
	cache.mu.RLock()
	if !cache.checkedAt.IsZero() && now.Sub(cache.checkedAt) < 30*time.Second && cache.token != "" {
		token := cache.token
		cache.mu.RUnlock()
		return token
	}
	cache.mu.RUnlock()

	cache.mu.Lock()
	defer cache.mu.Unlock()
	now = time.Now()
	if !cache.checkedAt.IsZero() && now.Sub(cache.checkedAt) < 30*time.Second && cache.token != "" {
		return cache.token
	}
	cache.token = loadInternalHookToken(cache.home)
	cache.checkedAt = now
	return cache.token
}

func loadInternalHookToken(home string) string {
	path := strings.TrimSpace(os.Getenv("PAIRLING_INTERNAL_HOOK_TOKEN_FILE"))
	if path == "" {
		path = filepath.Join(home, ".claude", "companion", "internal-hook-token")
	}
	metadata, err := os.Lstat(path)
	if err != nil || !metadata.Mode().IsRegular() || metadata.Mode().Perm()&0o077 != 0 {
		return ""
	}
	if system, ok := metadata.Sys().(*syscall.Stat_t); !ok || int(system.Uid) != os.Getuid() {
		return ""
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	token := strings.TrimSpace(string(payload))
	if len(token) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(token); err != nil {
		return ""
	}
	return token
}

type secretFileStamp struct {
	dev     uint64
	ino     uint64
	size    int64
	mtimeNS int64
	mode    uint32
	uid     uint32
}

func statSecretFile(path string) (secretFileStamp, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return secretFileStamp{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return secretFileStamp{}, false
	}
	return secretFileStamp{
		dev:     uint64(st.Dev),
		ino:     uint64(st.Ino),
		size:    info.Size(),
		mtimeNS: info.ModTime().UnixNano(),
		mode:    uint32(st.Mode),
		uid:     st.Uid,
	}, true
}

func busSecretPath(home string) string {
	if path := strings.TrimSpace(os.Getenv("PAIRLING_BUS_TOKEN_FILE")); path != "" {
		return path
	}
	return filepath.Join(home, ".claude", "companion", "connectd-bus-token")
}

func ptyBrokerSecretPath(home string) string {
	if path := strings.TrimSpace(os.Getenv("PAIRLING_PTY_BROKER_TOKEN_FILE")); path != "" {
		return path
	}
	return filepath.Join(home, ".claude", "companion", "pty-broker-token")
}

type busSecretCache struct {
	mu    sync.RWMutex
	home  string
	token string
	stamp secretFileStamp
}

func (cache *busSecretCache) load() string {
	path := busSecretPath(cache.home)
	curStamp, hasStamp := statSecretFile(path)
	cache.mu.RLock()
	if hasStamp && cache.token != "" && cache.stamp == curStamp {
		tok := cache.token
		cache.mu.RUnlock()
		return tok
	}
	cache.mu.RUnlock()

	cache.mu.Lock()
	defer cache.mu.Unlock()
	curStamp, hasStamp = statSecretFile(path)
	if hasStamp && cache.token != "" && cache.stamp == curStamp {
		return cache.token
	}
	cache.token = loadOrCreateBusSecret(cache.home)
	if nextStamp, ok := statSecretFile(path); ok {
		cache.stamp = nextStamp
	} else {
		cache.stamp = secretFileStamp{}
	}
	return cache.token
}

type ptyBrokerSecretCache struct {
	mu    sync.RWMutex
	home  string
	token string
	stamp secretFileStamp
}

func (cache *ptyBrokerSecretCache) load() string {
	path := ptyBrokerSecretPath(cache.home)
	curStamp, hasStamp := statSecretFile(path)
	cache.mu.RLock()
	if hasStamp && cache.token != "" && cache.stamp == curStamp {
		tok := cache.token
		cache.mu.RUnlock()
		return tok
	}
	cache.mu.RUnlock()

	cache.mu.Lock()
	defer cache.mu.Unlock()
	curStamp, hasStamp = statSecretFile(path)
	if hasStamp && cache.token != "" && cache.stamp == curStamp {
		return cache.token
	}
	cache.token = readValidOwnerSecret(path)
	if hasStamp && cache.token != "" {
		cache.stamp = curStamp
	} else {
		cache.stamp = secretFileStamp{}
	}
	return cache.token
}

func readValidOwnerSecret(path string) string {
	metadata, err := os.Lstat(path)
	if err != nil || !metadata.Mode().IsRegular() || metadata.Mode().Perm()&0o077 != 0 {
		return ""
	}
	if system, ok := metadata.Sys().(*syscall.Stat_t); !ok || int(system.Uid) != os.Getuid() {
		return ""
	}
	payload, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	token := strings.TrimSpace(string(payload))
	if len(token) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(token); err != nil {
		return ""
	}
	return token
}

func fsyncDir(dirPath string) error {
	d, err := os.Open(dirPath)
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func isSelfHealableOwnerSecretFile(path string) (absent bool, selfHealable bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return true, false
		}
		return false, false
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return false, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return false, false
	}
	return false, true
}

func acquireSecretFileLock(parent string) (*os.File, error) {
	lockPath := filepath.Join(parent, ".connectd-bus-token.lock")
	lockFile, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := lockFile.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = lockFile.Close()
		return nil, errors.New("invalid bus token lock file")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
		_ = lockFile.Close()
		return nil, errors.New("bus token lock file uid mismatch")
	}
	_ = lockFile.Chmod(0o600)
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		_ = lockFile.Close()
		return nil, err
	}
	return lockFile, nil
}

func loadOrCreateBusSecret(home string) string {
	path := strings.TrimSpace(os.Getenv("PAIRLING_BUS_TOKEN_FILE"))
	if path == "" {
		path = filepath.Join(home, ".claude", "companion", "connectd-bus-token")
	}
	if tok := readValidOwnerSecret(path); tok != "" {
		return tok
	}
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return ""
	}
	_ = os.Chmod(parent, 0o700)

	lockFile, err := acquireSecretFileLock(parent)
	if err != nil {
		return ""
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	// Re-check under flock in case a sibling daemon finished creating it.
	if tok := readValidOwnerSecret(path); tok != "" {
		return tok
	}
	absent, selfHealable := isSelfHealableOwnerSecretFile(path)
	if !absent && !selfHealable {
		// Refuse to overwrite symlinks, foreign-owned files, or files with unsafe perms (e.g. 0644).
		return ""
	}

	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return ""
	}
	tok := hex.EncodeToString(buf[:])

	tmpFile, err := os.CreateTemp(parent, ".connectd-bus-token-*.tmp")
	if err != nil {
		return ""
	}
	tmpPath := tmpFile.Name()
	published := false
	defer func() {
		if !published {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return ""
	}
	payload := tok + "\n"
	if n, err := tmpFile.WriteString(payload); err != nil || n != len(payload) {
		_ = tmpFile.Close()
		return ""
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return ""
	}
	if err := tmpFile.Close(); err != nil {
		return ""
	}

	if absent {
		if err := os.Link(tmpPath, path); err != nil {
			if errors.Is(err, os.ErrExist) {
				return readValidOwnerSecret(path)
			}
			return ""
		}
		_ = os.Remove(tmpPath)
		published = true
	} else {
		if err := os.Rename(tmpPath, path); err != nil {
			return ""
		}
		published = true
	}
	if err := fsyncDir(parent); err != nil {
		log.Printf("connectd-bus-token parent dir fsync failed: %v", err)
	}
	return tok
}

func monitorTailnetState(
	ctx context.Context,
	srv *tsnet.Server,
	store *status.Store,
	peerResolver tailscalePeerNodeResolver,
) {
	for {
		if ctx.Err() != nil {
			peerResolver.Invalidate()
			return
		}
		localClient, err := srv.LocalClient()
		if err != nil {
			peerResolver.Invalidate()
			store.SetTailnetIP("")
			store.SetTailnetIdentity("", nil, nil)
			store.SetAuthPending("")
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		watcher, err := localClient.WatchIPNBus(
			ctx,
			ipn.NotifyInitialState|
				ipn.NotifyInitialNetMap|
				ipn.NotifyInitialHealthState,
		)
		if err != nil {
			peerResolver.Invalidate()
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
				continue
			}
		}
		refreshTailnetStatus(ctx, srv, store, peerResolver)
		for {
			notification, err := watcher.Next()
			if err != nil {
				peerResolver.Invalidate()
				_ = watcher.Close()
				break
			}
			if notification.ErrMessage != nil {
				peerResolver.Invalidate()
				store.SetTailnetIP("")
				store.SetTailnetIdentity("", nil, nil)
				store.SetAuthPending(*notification.ErrMessage)
			}
			if notification.State != nil {
				switch *notification.State {
				case ipn.Running:
					refreshTailnetStatus(ctx, srv, store, peerResolver)
				case ipn.NeedsLogin, ipn.NeedsMachineAuth,
					ipn.Stopped, ipn.NoState:
					peerResolver.Invalidate()
					store.SetTailnetIP("")
					store.SetTailnetIdentity("", nil, nil)
					store.SetAuthPending("")
				case ipn.Starting, ipn.InUseOtherUser:
					peerResolver.Invalidate()
					store.SetTailnetIP("")
					store.SetTailnetIdentity("", nil, nil)
				}
			}
			if shouldInvalidatePeerResolverOnNotify(notification) {
				peerResolver.Invalidate()
			}
			if notification.NetMap != nil ||
				notification.SelfChange != nil ||
				notification.LoginFinished != nil {
				refreshTailnetStatus(ctx, srv, store, peerResolver)
			}
		}
		select {
		case <-ctx.Done():
			peerResolver.Invalidate()
			return
		case <-time.After(time.Second):
		}
	}
}

func shouldInvalidatePeerResolverOnNotify(notification ipn.Notify) bool {
	return notification.NetMap != nil ||
		notification.SelfChange != nil ||
		notification.LoginFinished != nil ||
		notification.ErrMessage != nil
}

func refreshTailnetStatus(
	ctx context.Context,
	srv *tsnet.Server,
	store *status.Store,
	peerResolver tailscalePeerNodeResolver,
) {
	localClient, err := srv.LocalClient()
	if err != nil {
		peerResolver.Invalidate()
		return
	}
	if lock, err := localClient.NetworkLockStatus(ctx); err == nil {
		store.SetTailnetLockEnabled(lock.Enabled)
	}
	identity := NodeIdentity{}
	if current, err := localClient.StatusWithoutPeers(ctx); err == nil {
		identity = nodeIdentityFromStatus(current)
		store.SetTailnetIdentity(
			identity.NodeID,
			identity.Tags,
			identity.TailnetIPs,
		)
	}
	if len(identity.TailnetIPs) > 0 {
		store.SetTailnetIP(identity.TailnetIPs[0])
		store.SetAuthenticated()
		return
	}
	ipv4, _ := srv.TailscaleIPs()
	if ipv4.IsValid() {
		store.SetTailnetIP(ipv4.String())
		store.SetAuthenticated()
		return
	}
	peerResolver.Invalidate()
	store.SetTailnetIP("")
	store.SetTailnetIdentity("", nil, nil)
}

type NodeIdentity struct {
	NodeID     string
	Tags       []string
	TailnetIPs []string
}

type whoIsClient interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

const (
	defaultWhoIsCacheMaxEntries = 512
	defaultWhoIsCacheTTL        = 60 * time.Second
)

type whoIsCacheEntry struct {
	nodeID     string
	provenance string
	expiresAt  time.Time
}

type whoIsCache struct {
	mu         sync.RWMutex
	entries    map[string]whoIsCacheEntry
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
}

func newWhoIsCache(maxEntries int, ttl time.Duration) *whoIsCache {
	if maxEntries <= 0 {
		maxEntries = defaultWhoIsCacheMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultWhoIsCacheTTL
	}
	return &whoIsCache{
		entries:    make(map[string]whoIsCacheEntry),
		maxEntries: maxEntries,
		ttl:        ttl,
		now:        time.Now,
	}
}

func normalizeWhoIsRemoteKey(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap().String()
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		if addr, addrErr := netip.ParseAddr(strings.TrimSpace(host)); addrErr == nil {
			return addr.Unmap().String()
		}
		return strings.ToLower(strings.TrimSpace(host))
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(trimmed)
}

func (c *whoIsCache) get(key string) (string, string, bool) {
	if c == nil || key == "" {
		return "", "", false
	}
	now := c.now()
	c.mu.RLock()
	entry, exists := c.entries[key]
	c.mu.RUnlock()
	if !exists {
		return "", "", false
	}
	if !entry.expiresAt.After(now) {
		c.mu.Lock()
		if cur, ok := c.entries[key]; ok && !cur.expiresAt.After(now) {
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return "", "", false
	}
	return entry.nodeID, entry.provenance, true
}

func (c *whoIsCache) put(key, nodeID, provenance string) {
	if c == nil || key == "" || nodeID == "" {
		return
	}
	now := c.now()
	expiresAt := now.Add(c.ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]whoIsCacheEntry)
	}
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		for k, v := range c.entries {
			if !v.expiresAt.After(now) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.maxEntries {
			oldestKey := ""
			var oldestExpiry time.Time
			for k, v := range c.entries {
				if oldestKey == "" || v.expiresAt.Before(oldestExpiry) {
					oldestKey = k
					oldestExpiry = v.expiresAt
				}
			}
			if oldestKey != "" {
				delete(c.entries, oldestKey)
			}
		}
	}
	c.entries[key] = whoIsCacheEntry{
		nodeID:     nodeID,
		provenance: provenance,
		expiresAt:  expiresAt,
	}
}

func (c *whoIsCache) invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

type tailscalePeerNodeResolver struct {
	localClient func() (whoIsClient, error)
	cache       *whoIsCache
}

func newTailscalePeerNodeResolver(localClient func() (whoIsClient, error)) tailscalePeerNodeResolver {
	return tailscalePeerNodeResolver{
		localClient: localClient,
		cache:       newWhoIsCache(defaultWhoIsCacheMaxEntries, defaultWhoIsCacheTTL),
	}
}

func (r tailscalePeerNodeResolver) Invalidate() {
	if r.cache != nil {
		r.cache.invalidate()
	}
}

func (r tailscalePeerNodeResolver) PeerNodeID(ctx context.Context, remoteAddr string) (string, string, bool) {
	cacheKey := normalizeWhoIsRemoteKey(remoteAddr)
	if r.cache != nil && cacheKey != "" {
		if nodeID, provenance, ok := r.cache.get(cacheKey); ok {
			return nodeID, provenance, true
		}
	}
	if r.localClient == nil {
		return "", "", false
	}
	lc, err := r.localClient()
	if err != nil || lc == nil {
		return "", "", false
	}
	who, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		// Never cache transient WhoIs failures so subsequent requests recover immediately.
		return "", "", false
	}
	nodeID, provenance, ok := peerNodeIDFromWhoIs(who)
	if ok && r.cache != nil && cacheKey != "" {
		r.cache.put(cacheKey, nodeID, provenance)
	}
	return nodeID, provenance, ok
}

// peerNodeIDFromWhoIs resolves a peer's tailnet node ID and its provenance from
// a WhoIs response. The node ID is always the WhoIs StableID; it is never
// derived from any client-controlled value. Two provenance paths are admitted:
//
//   - "tagged": the old minted path, where the node carries tag:pairling-phone.
//   - "interactive": an untagged, user-owned Pairling iOS node from the D2
//     sign-in path, identified by a WhoIs hostname with the pairling-ios- prefix.
//
// connectd's hostname gate here is defense-in-depth; pairlingd performs the real
// bearer + request-proof gate. As a guard against a non-iOS node spoofing the
// pairling-ios- hostname, an untagged node is rejected when its Hostinfo reports
// a non-empty OS that is not iOS.
func peerNodeIDFromWhoIs(who *apitype.WhoIsResponse) (string, string, bool) {
	if who == nil || who.Node == nil {
		return "", "", false
	}
	nodeID := strings.TrimSpace(string(who.Node.StableID))
	if nodeID == "" {
		return "", "", false
	}
	for _, tag := range who.Node.Tags {
		if tag == "tag:pairling-phone" {
			return nodeID, "tagged", true
		}
	}
	hostname := who.Node.ComputedName
	if hostname == "" && who.Node.Hostinfo.Valid() {
		hostname = who.Node.Hostinfo.Hostname()
	}
	if strings.HasPrefix(strings.ToLower(hostname), "pairling-ios-") {
		if who.Node.Hostinfo.Valid() {
			if os := who.Node.Hostinfo.OS(); os != "" && !strings.EqualFold(os, "iOS") {
				return "", "", false
			}
		}
		return nodeID, "interactive", true
	}
	return "", "", false
}

func nodeIdentityFromStatus(st *ipnstate.Status) NodeIdentity {
	if st == nil || st.Self == nil {
		return NodeIdentity{}
	}
	self := st.Self
	identity := NodeIdentity{NodeID: string(self.ID)}
	if self.Tags != nil {
		for _, tag := range self.Tags.All() {
			identity.Tags = append(identity.Tags, tag)
		}
	}
	for _, ip := range self.TailscaleIPs {
		if ip.IsValid() {
			identity.TailnetIPs = append(identity.TailnetIPs, ip.String())
		}
	}
	return identity
}

const (
	upstreamHealthyProbeInterval  = 30 * time.Second
	upstreamRecoveryProbeInterval = 5 * time.Second
	upstreamProbeTimeout          = 3 * time.Second
)

func monitorUpstream(
	ctx context.Context,
	upstream *url.URL,
	pairlingControlSocket string,
	store *status.Store,
	healthyInterval time.Duration,
	unhealthyInterval time.Duration,
) {
	if healthyInterval <= 0 {
		healthyInterval = upstreamHealthyProbeInterval
	}
	if unhealthyInterval <= 0 {
		unhealthyInterval = upstreamRecoveryProbeInterval
	}

	probeOnce := func() bool {
		return refreshUpstreamStatus(ctx, upstream, pairlingControlSocket, store)
	}

	healthy := probeOnce()
	// On startup (or right when recovering), complete the recovery proof streak
	// without making diagnostics wait a full steady-state interval.
	if healthy && !store.Snapshot().GatewayHealthy {
		for attempt := 1; attempt < status.GatewayRecoveryProofs; attempt++ {
			if ctx.Err() != nil {
				return
			}
			if !probeOnce() {
				healthy = false
				break
			}
			if store.Snapshot().GatewayHealthy {
				break
			}
		}
	}

	nextDelay := func(ok bool) time.Duration {
		if ok && store.Snapshot().GatewayHealthy {
			return healthyInterval
		}
		return unhealthyInterval
	}

	timer := time.NewTimer(nextDelay(healthy))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			healthy = probeOnce()
			timer.Reset(nextDelay(healthy))
		}
	}
}

func refreshUpstreamStatus(
	ctx context.Context,
	upstream *url.URL,
	pairlingControlSocket string,
	store *status.Store,
) bool {
	probeCtx, cancel := context.WithTimeout(ctx, upstreamProbeTimeout)
	defer cancel()

	socketPath := strings.TrimSpace(pairlingControlSocket)
	if socketPath != "" {
		if _, err := os.Lstat(socketPath); err == nil {
			if probePairlingRoute(probeCtx, socketPath, store) {
				store.SetUpstreamReachable(true)
				return true
			}
			// The Unix control socket exists, so a failed /routez proof means
			// upstream semantic readiness failed even if TCP accepts connections.
			store.SetUpstreamReachable(false)
			return false
		}
	}

	if probeUpstreamReadyz(probeCtx, upstream, store) {
		store.SetUpstreamReachable(true)
		return true
	}
	store.SetUpstreamReachable(false)
	return false
}

const expectedRuntimeContractVersion = "pairling-runtime-v1"

func probeUpstreamReadyz(ctx context.Context, upstream *url.URL, store *status.Store) bool {
	if upstream == nil {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", 0, "upstream_error")
		}
		return false
	}
	target := *upstream
	target.Path = "/readyz"
	target.RawPath = ""
	target.RawQuery = ""
	target.Fragment = ""
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", 0, "upstream_error")
		}
		return false
	}
	client := &http.Client{Timeout: upstreamProbeTimeout}
	resp, err := client.Do(req)
	if err != nil {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", 0, probeErrorOutcome(err))
		}
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", resp.StatusCode, "upstream_error")
		}
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if err != nil || len(body) > 64<<10 {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", resp.StatusCode, "upstream_error")
		}
		return false
	}
	var payload struct {
		OK              bool   `json:"ok"`
		ContractVersion string `json:"contract_version"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", resp.StatusCode, "validation_failed")
		}
		return false
	}
	if !payload.OK || strings.TrimSpace(payload.ContractVersion) != expectedRuntimeContractVersion {
		if store != nil {
			store.RecordGatewayEvent(http.MethodGet, "/readyz", resp.StatusCode, "validation_failed")
		}
		return false
	}
	if store != nil {
		store.RecordGatewayEvent(http.MethodGet, "/routez", resp.StatusCode, "route_verified")
	}
	return true
}
