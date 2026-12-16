package status

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dev.pairling/connectd/internal/ssehub"
)

func hasRouteKind(routes []AdvertisedRoute, kind string) bool {
	for _, r := range routes {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

func proveGatewayReady(store *Store) {
	for range GatewayRecoveryProofs {
		store.RecordGatewayEvent(http.MethodGet, "/routez", http.StatusOK, "route_verified")
	}
}

func TestRouteAvailabilityDependsOnlyOnTailnetState(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetListenerRunning(true)

	if got := store.Snapshot().AdvertisedRoutes; len(got) != 1 {
		t.Fatalf("authenticated listener should advertise one route: %+v", got)
	} else if got[0].Status != RouteStatusDegraded {
		t.Fatalf("unproven route must fail closed as degraded, got %+v", got[0])
	}
	store.SetUpstreamReachable(false)
	store.RecordGatewayEvent("GET", "/routez", http.StatusBadGateway, "upstream_error")
	if got := store.Snapshot().AdvertisedRoutes; len(got) != 1 {
		t.Fatalf("application failures must not hide tailnet route identity: %+v", got)
	} else if got[0].Status != RouteStatusDegraded {
		t.Fatalf("failed gateway route must report degraded, got %+v", got[0])
	}
	store.SetTailnetIP("")
	if got := store.Snapshot().AdvertisedRoutes; len(got) != 0 {
		t.Fatalf("missing tailnet identity should remove route: %+v", got)
	}
}


func TestStoreServesHelperReadableSnapshotWithoutSecrets(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthPending("https://login.tailscale.com/a/secret-auth-token")
	store.SetTailnetIP("100.64.0.10")
	store.SetUpstreamReachable(true)
	store.SetListenerRunning(true)
	store.SetLastError("provider key sk-secret leaked elsewhere")

	rec := httptest.NewRecorder()
	store.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Hostname != "pairling-inst-abcdef" || body.TailnetIP != "100.64.0.10" {
		t.Fatalf("bad snapshot: %+v", body)
	}
	if body.SchemaVersion != 2 || body.AuthState != "pending" || !body.AuthURLPresent || !body.UpstreamReachable || !body.ListenerRunning {
		t.Fatalf("bad status fields: %+v", body)
	}
	if body.TailnetIPCount != 1 || body.ControlURLMode != DefaultControlURLMode || body.ListenPort != DefaultListenPort {
		t.Fatalf("bad v2 status fields: %+v", body)
	}
	if len(body.AdvertisedRoutes) != 0 {
		t.Fatalf("pending auth should not advertise routes: %+v", body.AdvertisedRoutes)
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{"secret-auth-token", "sk-secret"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("status leaked %q: %s", forbidden, raw)
		}
	}
}

func TestSnapshotSerializesTailnetIdentityFields(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetTailnetIdentity("nXb6CNTRL", []string{"tag:pairling-connect"}, []string{"100.79.217.7"})

	raw, err := json.Marshal(store.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{
		`"tailnet_node_id":"nXb6CNTRL"`,
		`"tags":["tag:pairling-connect"]`,
		`"tailnet_ips":["100.79.217.7"]`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("snapshot missing %s: %s", want, body)
		}
	}
}

func TestSnapshotSerializesKnownTailnetLockStatus(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetTailnetLockEnabled(false)

	raw, err := json.Marshal(store.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	if !strings.Contains(body, `"tailnet_lock_enabled":false`) {
		t.Fatalf("snapshot missing known lock status: %s", body)
	}
}

func TestSnapshotOmitsTailnetIdentityWhenUnknown(t *testing.T) {
	raw, err := json.Marshal(NewStore("pairling-inst-abcdef").Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, forbidden := range []string{"tailnet_node_id", "tags", "tailnet_ips"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("fresh snapshot should omit %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(body, `"auth_state":"starting"`) {
		t.Fatalf("fresh snapshot lost coherent auth state: %s", body)
	}
}

func TestSetTailnetIdentityIsIdempotentAndReplaces(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetTailnetIdentity("old-node", []string{"tag:old"}, []string{"100.64.0.1"})
	store.SetTailnetIdentity("new-node", []string{"tag:pairling-connect"}, []string{"100.79.217.7", "fd7a:115c:a1e0::1"})

	snapshot := store.Snapshot()
	if snapshot.TailnetNodeID != "new-node" {
		t.Fatalf("node ID = %q, want new-node", snapshot.TailnetNodeID)
	}
	if got, want := strings.Join(snapshot.Tags, ","), "tag:pairling-connect"; got != want {
		t.Fatalf("tags = %q, want %q", got, want)
	}
	if got, want := strings.Join(snapshot.TailnetIPs, ","), "100.79.217.7,fd7a:115c:a1e0::1"; got != want {
		t.Fatalf("tailnet IPs = %q, want %q", got, want)
	}
}

func TestTailnetIdentityCarriesNoSecrets(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetTailnetIdentity("tskey-auth-example", []string{"AuthKey=bad"}, []string{"NLPrivate=bad"})

	raw, err := json.Marshal(store.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, forbidden := range []string{"tskey", "authkey", "AuthKey", "NLPrivate"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("tailnet identity leaked %q: %s", forbidden, body)
		}
	}
}

func TestStoreAdvertisesRouteOnlyWhenReady(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthPending("open https://login.tailscale.com/a/example-token")
	store.SetListenPort(7773)
	store.SetTailnetIP("100.64.0.10")
	store.SetListenerRunning(true)
	store.SetUpstreamReachable(true)
	proveGatewayReady(store)

	if got := store.Snapshot().AdvertisedRoutes; len(got) != 0 {
		t.Fatalf("unauthenticated status advertised routes: %+v", got)
	}

	store.SetAuthenticated()
	snapshot := store.Snapshot()
	if len(snapshot.AdvertisedRoutes) != 1 {
		t.Fatalf("advertised routes = %+v, want one ready route", snapshot.AdvertisedRoutes)
	}
	route := snapshot.AdvertisedRoutes[0]
	if route.ID != RouteIDPairlingConnect || route.Source != RouteSourceConnectd || route.Kind != RouteKindTailnet {
		t.Fatalf("bad route identity: %+v", route)
	}
	if route.BaseURL != "http://100.64.0.10:7773" || route.Host != "100.64.0.10" || route.Port != 7773 || route.Status != RouteStatusReady {
		t.Fatalf("bad route fields: %+v", route)
	}
	if snapshot.AuthURLPresent {
		t.Fatalf("authenticated snapshot should clear auth URL presence: %+v", snapshot)
	}
	if authURL, ok := store.AuthURLForOpen(); ok || authURL != "" {
		t.Fatalf("authenticated status should clear raw auth URL, got ok=%t url=%q", ok, authURL)
	}
}






func TestGatewayFailureClassification(t *testing.T) {
	for _, test := range []struct {
		name    string
		status  int
		outcome string
	}{
		{name: "upstream error", status: 502, outcome: "upstream_error"},
		{name: "validation failure", status: 422, outcome: "validation_failed"},
		{name: "timeout", status: 408, outcome: "timeout"},
		{name: "connection refused", status: 0, outcome: "connection_refused"},
		{name: "bad gateway response", status: 502, outcome: "forwarded"},
		{name: "gateway timeout response", status: 504, outcome: "forwarded"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if !gatewayEventIsFailure(test.status, test.outcome) {
				t.Fatalf("status=%d outcome=%q should be a gateway failure", test.status, test.outcome)
			}
		})
	}
}

func TestForwardedApplicationResponsesDoNotPoisonGatewayHealth(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
	}{
		{name: "application error", status: 500},
		{name: "runtime load shedding", status: 503},
		{name: "rate limited", status: 429},
		{name: "not found", status: 404},
	} {
		t.Run(test.name, func(t *testing.T) {
			if gatewayEventIsFailure(test.status, "forwarded") {
				t.Fatalf("forwarded status=%d should not mark the gateway unhealthy", test.status)
			}
		})
	}
}

func TestStoreGatewayFailureResetsRecoveryProofStreak(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetListenerRunning(true)
	store.SetUpstreamReachable(true)
	proveGatewayReady(store)

	store.RecordGatewayEvent("GET", "/routez", 502, "upstream_error")
	if store.Snapshot().GatewayHealthy {
		t.Fatalf("route proof failure should mark route unhealthy")
	}

	store.RecordGatewayEvent("GET", "/routez", 200, "route_verified")
	store.RecordGatewayEvent("GET", "/routez", 502, "upstream_error")
	store.RecordGatewayEvent("GET", "/routez", 200, "route_verified")
	snapshot := store.Snapshot()
	if snapshot.GatewayHealthy {
		t.Fatalf("failure between routez successes should reset recovery streak: %+v", snapshot)
	}

	store.RecordGatewayEvent("GET", "/routez", 200, "route_verified")
	snapshot = store.Snapshot()
	if !snapshot.GatewayHealthy {
		t.Fatalf("two routez successes after latest failure should recover route health: %+v", snapshot)
	}
	if len(snapshot.AdvertisedRoutes) != 1 {
		t.Fatalf("consecutive routez proofs should restore advertised route: %+v", snapshot.AdvertisedRoutes)
	}
}


func TestStoreKeepsRawAuthURLPrivateForLocalOpenOnly(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	rawAuthURL := "https://login.tailscale.com/a/secret-auth-token?next=pairling"
	store.SetAuthPending("Approve Pairling Connect at " + rawAuthURL)

	authURL, ok := store.AuthURLForOpen()
	if !ok || authURL != rawAuthURL {
		t.Fatalf("auth URL for local open = %q, %t; want raw in-memory URL", authURL, ok)
	}

	rec := httptest.NewRecorder()
	store.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if strings.Contains(rec.Body.String(), "secret-auth-token") || strings.Contains(rec.Body.String(), "login.tailscale.com/a/") {
		t.Fatalf("status response leaked raw auth URL: %s", rec.Body.String())
	}
}

func TestStoreRejectsInvalidAuthURLForLocalOpen(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthPending("Approve Pairling Connect at http://login.tailscale.com/a/not-secure")

	if authURL, ok := store.AuthURLForOpen(); ok || authURL != "" {
		t.Fatalf("invalid auth URL should not be available for local open, got ok=%t url=%q", ok, authURL)
	}

	snapshot := store.Snapshot()
	if snapshot.AuthURLPresent {
		t.Fatalf("invalid auth URL should not set presence: %+v", snapshot)
	}
	if !ValidAuthURL("https://login.tailscale.com/a/example-token?next=pairling") {
		t.Fatal("valid auth URL was rejected")
	}
	if ValidAuthURL("https://login.tailscale.com.evil/a/example-token") {
		t.Fatal("evil host was accepted")
	}
}


func TestRedactRemovesAuthURLsAndBearerMaterial(t *testing.T) {
	cases := map[string][]string{
		"open https://login.tailscale.com/a/abc123DEF456 to authenticate": {
			"abc123DEF456",
		},
		"Authorization: Bearer device-token-value": {
			"device-token-value",
		},
		"auth key tskey-auth-k9uFq_secret_part": {
			"tskey-auth-k9uFq_secret_part",
		},
	}

	for input, forbidden := range cases {
		t.Run(input, func(t *testing.T) {
			redacted := Redact(input)
			for _, value := range forbidden {
				if strings.Contains(redacted, value) {
					t.Fatalf("redacted output leaked %q: %s", value, redacted)
				}
			}
		})
	}
}

func TestRecordGatewayEventFastPathZeroAllocsAndSnapshotDefensiveCopy(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetTailnetIdentity("nNode1", []string{"tag:pairling-connect"}, []string{"100.64.0.10"})
	store.SetListenerRunning(true)
	store.SetUpstreamReachable(true)
	proveGatewayReady(store)

	before := store.Snapshot()
	if !before.GatewayHealthy || len(before.AdvertisedRoutes) != 1 {
		t.Fatalf("unexpected initial snapshot: %+v", before)
	}

	allocs := testing.AllocsPerRun(100, func() {
		store.RecordGatewayEvent(http.MethodGet, "/sessions-catalog", http.StatusOK, "forwarded")
	})
	if allocs != 0 {
		t.Fatalf("RecordGatewayEvent 200 OK fast path allocated %.1f objects, want 0", allocs)
	}

	after := store.Snapshot()
	if !after.GatewayHealthy || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("200 OK fast path unexpectedly mutated snapshot: before=%+v after=%+v", before, after)
	}

	// Mutating slices returned by Snapshot() must never corrupt internal Store state.
	after.AdvertisedRoutes[0].Host = "mutated-host"
	after.Tags[0] = "tag:mutated"
	after.TailnetIPs[0] = "192.0.2.1"

	clean := store.Snapshot()
	if clean.AdvertisedRoutes[0].Host != "100.64.0.10" || clean.Tags[0] != "tag:pairling-connect" || clean.TailnetIPs[0] != "100.64.0.10" {
		t.Fatalf("Snapshot() exposed mutable internal slices: %+v", clean)
	}
}

func TestStoreFailClosedRouteReadinessAndTwoProofRecovery(t *testing.T) {
	store := NewStore("pairling-inst-abcdef")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetFunnelHostname("pairling-inst-abcdef.tail1234.ts.net")
	store.SetListenerRunning(true)

	// Before upstream reachability & route proofs, routes must fail closed as degraded.
	initial := store.Snapshot()
	if initial.OK || initial.GatewayHealthy {
		t.Fatalf("unproven authenticated listener must not report OK/GatewayHealthy: %+v", initial)
	}
	if len(initial.AdvertisedRoutes) != 2 {
		t.Fatalf("expected tailnet + funnel routes, got %+v", initial.AdvertisedRoutes)
	}
	for _, r := range initial.AdvertisedRoutes {
		if r.Status != RouteStatusDegraded {
			t.Fatalf("unproven route %s status = %q, want %q", r.ID, r.Status, RouteStatusDegraded)
		}
	}

	store.SetUpstreamReachable(true)
	proveGatewayReady(store)
	ready := store.Snapshot()
	if !ready.OK || !ready.GatewayHealthy || !ready.UpstreamReachable || ready.LastRouteProofAt == "" {
		t.Fatalf("proven gateway should be healthy and OK: %+v", ready)
	}
	for _, r := range ready.AdvertisedRoutes {
		if r.Status != RouteStatusReady {
			t.Fatalf("proven route %s status = %q, want %q", r.ID, r.Status, RouteStatusReady)
		}
	}

	failures := []struct {
		name    string
		path    string
		status  int
		outcome string
	}{
		{name: "502 upstream_error", path: "/sessions-catalog", status: 502, outcome: "upstream_error"},
		{name: "504 gateway_timeout", path: "/health", status: 504, outcome: "forwarded"},
		{name: "validation_failed", path: "/routez", status: 200, outcome: "validation_failed"},
		{name: "connection_refused", path: "/routez", status: 0, outcome: "connection_refused"},
	}

	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			store.RecordGatewayEvent(http.MethodGet, tc.path, tc.status, tc.outcome)
			degraded := store.Snapshot()
			if degraded.OK || degraded.GatewayHealthy {
				t.Fatalf("gateway failure must flip OK=false & GatewayHealthy=false: %+v", degraded)
			}
			if degraded.LastGatewayFailure == "" || degraded.LastGatewayFailureAt == "" {
				t.Fatalf("gateway failure must populate failure reason/timestamp: %+v", degraded)
			}
			for _, r := range degraded.AdvertisedRoutes {
				if r.Status != RouteStatusDegraded {
					t.Fatalf("failed route %s status = %q, want %q", r.ID, r.Status, RouteStatusDegraded)
				}
			}

			// Single valid /routez proof is NOT enough to recover.
			store.RecordGatewayEvent(http.MethodGet, "/routez", http.StatusOK, "route_verified")
			afterOne := store.Snapshot()
			if afterOne.OK || afterOne.GatewayHealthy {
				t.Fatalf("1 valid /routez proof must not recover gateway: %+v", afterOne)
			}
			for _, r := range afterOne.AdvertisedRoutes {
				if r.Status != RouteStatusDegraded {
					t.Fatalf("route %s must stay degraded after 1 proof, got %q", r.ID, r.Status)
				}
			}

			// Second consecutive valid /routez proof restores ready state.
			store.RecordGatewayEvent(http.MethodGet, "/routez", http.StatusOK, "route_verified")
			recovered := store.Snapshot()
			if !recovered.OK || !recovered.GatewayHealthy || recovered.LastGatewayFailure != "" {
				t.Fatalf("2 consecutive valid /routez proofs must recover gateway: %+v", recovered)
			}
			for _, r := range recovered.AdvertisedRoutes {
				if r.Status != RouteStatusReady {
					t.Fatalf("recovered route %s status = %q, want %q", r.ID, r.Status, RouteStatusReady)
				}
			}
		})
	}
}

func TestStoreUpstreamUnreachableFromBootRecordsFailureAndDegradesRoute(t *testing.T) {
	store := NewStore("pairling-boot-broken")
	store.SetAuthenticated()
	store.SetTailnetIP("100.64.0.10")
	store.SetListenerRunning(true)
	store.SetUpstreamReachable(false)

	snap := store.Snapshot()
	if snap.OK || snap.GatewayHealthy || snap.UpstreamReachable {
		t.Fatalf("boot-broken upstream must fail closed: %+v", snap)
	}
	if snap.LastGatewayFailure == "" {
		t.Fatalf("boot-broken upstream must record LastGatewayFailure: %+v", snap)
	}
	if len(snap.AdvertisedRoutes) != 1 || snap.AdvertisedRoutes[0].Status != RouteStatusDegraded {
		t.Fatalf("boot-broken upstream route must be degraded: %+v", snap.AdvertisedRoutes)
	}
}

func TestStoreSnapshotIncludesLiveSSEHubTelemetry(t *testing.T) {
	store := NewStore("pairling-sse-telemetry")
	if got := store.Snapshot().SSEHub; got != nil {
		t.Fatalf("expected nil SSEHub without provider, got %+v", got)
	}

	store.SetSSEHubStatsProvider(func() ssehub.HubStats {
		return ssehub.HubStats{
			BusConnected:           true,
			ActiveSubscribers:      3,
			ActiveTopics:           2,
			KeepAwakeStreams:       1,
			LatestDropped:          4,
			QueueGapEvictions:      5,
			LeaseEvictions:         6,
			BusConnects:            7,
			BusDisconnects:         2,
			BusAuthFailures:        1,
			BrokerWatcherOverflows: 8,
			BrokerReconnects:       9,
		}
	})

	rec := httptest.NewRecorder()
	store.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var decoded Snapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SSEHub == nil {
		t.Fatalf("expected sse_hub in /status JSON: %s", rec.Body.String())
	}
	if !decoded.SSEHub.BusConnected ||
		decoded.SSEHub.ActiveSubscribers != 3 ||
		decoded.SSEHub.ActiveTopics != 2 ||
		decoded.SSEHub.KeepAwakeStreams != 1 ||
		decoded.SSEHub.LatestDropped != 4 ||
		decoded.SSEHub.QueueGapEvictions != 5 ||
		decoded.SSEHub.LeaseEvictions != 6 ||
		decoded.SSEHub.BusConnects != 7 ||
		decoded.SSEHub.BusDisconnects != 2 ||
		decoded.SSEHub.BusAuthFailures != 1 ||
		decoded.SSEHub.BrokerWatcherOverflows != 8 ||
		decoded.SSEHub.BrokerReconnects != 9 {
		t.Fatalf("unexpected sse_hub telemetry: %+v", decoded.SSEHub)
	}
}
