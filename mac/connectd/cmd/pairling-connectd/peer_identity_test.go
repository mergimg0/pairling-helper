package main

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/types/netmap"
)

type fakeWhoIsClient struct {
	addr string
	resp *apitype.WhoIsResponse
	err  error
}

func (f *fakeWhoIsClient) WhoIs(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	f.addr = remoteAddr
	return f.resp, f.err
}

func TestPeerNodeResolverUsesWhoIsRemoteAddr(t *testing.T) {
	fake := &fakeWhoIsClient{
		resp: &apitype.WhoIsResponse{
			Node: &tailcfg.Node{
				StableID: tailcfg.StableNodeID("nPeerCNTRL"),
				Tags:     []string{"tag:pairling-phone"},
			},
		},
	}
	resolver := tailscalePeerNodeResolver{
		localClient: func() (whoIsClient, error) {
			return fake, nil
		},
	}

	nodeID, provenance, ok := resolver.PeerNodeID(context.Background(), "100.64.0.50:12345")
	if !ok {
		t.Fatal("resolver should accept tagged peer")
	}
	if fake.addr != "100.64.0.50:12345" {
		t.Fatalf("WhoIs addr = %q", fake.addr)
	}
	if nodeID != "nPeerCNTRL" {
		t.Fatalf("node ID = %q", nodeID)
	}
	if provenance != "tagged" {
		t.Fatalf("provenance = %q, want tagged", provenance)
	}
}

func TestWhoIsResolvesPeerStableID(t *testing.T) {
	nodeID, provenance, ok := peerNodeIDFromWhoIs(&apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID: tailcfg.StableNodeID("nPeerCNTRL"),
			Tags:     []string{"tag:pairling-phone"},
		},
	})

	if !ok {
		t.Fatal("WhoIs peer should resolve")
	}
	if nodeID != "nPeerCNTRL" {
		t.Fatalf("node ID = %q, want nPeerCNTRL", nodeID)
	}
	if provenance != "tagged" {
		t.Fatalf("provenance = %q, want tagged", provenance)
	}
}

func TestAssertsGrantedPhoneTagBeforePersist(t *testing.T) {
	cases := []struct {
		name string
		tags []string
	}{
		{name: "untagged"},
		{name: "wrong tag", tags: []string{"tag:pairling-connect"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodeID, provenance, ok := peerNodeIDFromWhoIs(&apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					StableID: tailcfg.StableNodeID("nPeerCNTRL"),
					Tags:     tc.tags,
				},
			})
			if ok || nodeID != "" || provenance != "" {
				t.Fatalf("wrongly accepted node ID %q provenance %q with tags %#v", nodeID, provenance, tc.tags)
			}
		})
	}
}

// TestPeerNodeIDProvenanceFromWhoIs covers the interactive-sign-in provenance
// path: an untagged, user-owned iOS node whose WhoIs hostname starts with
// pairling-ios- is admitted as "interactive", while a tagged phone is admitted
// as "tagged". Non-Pairling untagged nodes and OS-mismatched nodes are rejected.
func TestPeerNodeIDProvenanceFromWhoIs(t *testing.T) {
	cases := []struct {
		name           string
		node           *tailcfg.Node
		wantNodeID     string
		wantProvenance string
		wantOK         bool
	}{
		{
			name: "tagged phone",
			node: &tailcfg.Node{
				StableID: tailcfg.StableNodeID("nPeerCNTRL"),
				Tags:     []string{"tag:pairling-phone"},
			},
			wantNodeID:     "nPeerCNTRL",
			wantProvenance: "tagged",
			wantOK:         true,
		},
		{
			name: "untagged interactive ios computed name",
			node: &tailcfg.Node{
				StableID:     tailcfg.StableNodeID("nInteractiveIOS"),
				ComputedName: "pairling-ios-b702bb49",
			},
			wantNodeID:     "nInteractiveIOS",
			wantProvenance: "interactive",
			wantOK:         true,
		},
		{
			name: "untagged non-pairling laptop",
			node: &tailcfg.Node{
				StableID:     tailcfg.StableNodeID("nLaptop"),
				ComputedName: "my-laptop",
			},
			wantNodeID:     "",
			wantProvenance: "",
			wantOK:         false,
		},
		{
			name: "untagged pairling-ios prefix but macOS hostinfo rejected",
			node: &tailcfg.Node{
				StableID:     tailcfg.StableNodeID("nFakeIOS"),
				ComputedName: "pairling-ios-x",
				Hostinfo:     (&tailcfg.Hostinfo{OS: "macOS"}).View(),
			},
			wantNodeID:     "",
			wantProvenance: "",
			wantOK:         false,
		},
		{
			name: "empty stable id",
			node: &tailcfg.Node{
				StableID: tailcfg.StableNodeID(""),
				Tags:     []string{"tag:pairling-phone"},
			},
			wantNodeID:     "",
			wantProvenance: "",
			wantOK:         false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nodeID, provenance, ok := peerNodeIDFromWhoIs(&apitype.WhoIsResponse{Node: tc.node})
			if ok != tc.wantOK {
				t.Fatalf("ok = %t, want %t (nodeID=%q provenance=%q)", ok, tc.wantOK, nodeID, provenance)
			}
			if nodeID != tc.wantNodeID {
				t.Fatalf("nodeID = %q, want %q", nodeID, tc.wantNodeID)
			}
			if provenance != tc.wantProvenance {
				t.Fatalf("provenance = %q, want %q", provenance, tc.wantProvenance)
			}
		})
	}
}

// TestPeerNodeIDInteractiveAcceptsIOSHostinfo confirms an untagged Pairling iOS
// node with Hostinfo OS reported as "iOS" (case-insensitive) is still admitted
// as interactive — the OS check only rejects a non-empty, non-iOS OS.
func TestPeerNodeIDInteractiveAcceptsIOSHostinfo(t *testing.T) {
	nodeID, provenance, ok := peerNodeIDFromWhoIs(&apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID:     tailcfg.StableNodeID("nIOS"),
			ComputedName: "pairling-ios-abc123",
			Hostinfo:     (&tailcfg.Hostinfo{OS: "iOS"}).View(),
		},
	})
	if !ok {
		t.Fatal("untagged pairling iOS node with iOS Hostinfo should be admitted")
	}
	if nodeID != "nIOS" {
		t.Fatalf("nodeID = %q, want nIOS", nodeID)
	}
	if provenance != "interactive" {
		t.Fatalf("provenance = %q, want interactive", provenance)
	}
}

// TestPeerNodeIDInteractiveFallsBackToHostinfoHostname confirms that when
// ComputedName is empty, the WhoIs hostname is derived from a valid Hostinfo's
// Hostname() and the pairling-ios- prefix is still honored.
func TestPeerNodeIDInteractiveFallsBackToHostinfoHostname(t *testing.T) {
	nodeID, provenance, ok := peerNodeIDFromWhoIs(&apitype.WhoIsResponse{
		Node: &tailcfg.Node{
			StableID: tailcfg.StableNodeID("nIOSHost"),
			Hostinfo: (&tailcfg.Hostinfo{Hostname: "pairling-ios-fallback", OS: "iOS"}).View(),
		},
	})
	if !ok {
		t.Fatal("untagged pairling iOS node identified via Hostinfo hostname should be admitted")
	}
	if nodeID != "nIOSHost" {
		t.Fatalf("nodeID = %q, want nIOSHost", nodeID)
	}
	if provenance != "interactive" {
		t.Fatalf("provenance = %q, want interactive", provenance)
	}
}

// TestPeerNodeIDRejectsNilNode confirms a nil WhoIs or nil Node yields the
// empty-rejection tuple.
func TestPeerNodeIDRejectsNilNode(t *testing.T) {
	for _, who := range []*apitype.WhoIsResponse{nil, {Node: nil}} {
		nodeID, provenance, ok := peerNodeIDFromWhoIs(who)
		if ok || nodeID != "" || provenance != "" {
			t.Fatalf("nil node wrongly accepted: nodeID=%q provenance=%q ok=%t", nodeID, provenance, ok)
		}
	}
}

type countingWhoIsClient struct {
	calls atomic.Int32
	fn    func(remoteAddr string) (*apitype.WhoIsResponse, error)
}

func (c *countingWhoIsClient) WhoIs(_ context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
	c.calls.Add(1)
	return c.fn(remoteAddr)
}

func TestWhoIsCacheHitsWithinTTLNormalizesAddrPortAndExpires(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	client := &countingWhoIsClient{
		fn: func(string) (*apitype.WhoIsResponse, error) {
			return &apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					StableID: tailcfg.StableNodeID("nCachedPhone"),
					Tags:     []string{"tag:pairling-phone"},
				},
			}, nil
		},
	}
	cache := newWhoIsCache(512, 15*time.Second)
	cache.now = func() time.Time { return now }
	resolver := tailscalePeerNodeResolver{
		localClient: func() (whoIsClient, error) { return client, nil },
		cache:       cache,
	}

	for _, addr := range []string{
		"100.64.0.50:54321",
		" 100.64.0.50:54321 ",
		"[::ffff:100.64.0.50]:54321",
	} {
		nodeID, provenance, ok := resolver.PeerNodeID(context.Background(), addr)
		if !ok || nodeID != "nCachedPhone" || provenance != "tagged" {
			t.Fatalf("addr %q resolved = (%q, %q, %t)", addr, nodeID, provenance, ok)
		}
	}
	if got := client.calls.Load(); got != 1 {
		t.Fatalf("WhoIs IPC calls during burst = %d, want 1", got)
	}

	// Advance past 15s TTL; cache entry must expire and re-query WhoIs.
	now = now.Add(16 * time.Second)
	nodeID, provenance, ok := resolver.PeerNodeID(context.Background(), "100.64.0.50:54321")
	if !ok || nodeID != "nCachedPhone" || provenance != "tagged" {
		t.Fatalf("after TTL resolved = (%q, %q, %t)", nodeID, provenance, ok)
	}
	if got := client.calls.Load(); got != 2 {
		t.Fatalf("WhoIs IPC calls after TTL expiry = %d, want 2", got)
	}
}

func TestWhoIsCacheNeverCachesErrorsInvalidatesOnResetAndBoundsSize(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	shouldFail := true
	currentNodeID := "nPhoneOne"
	client := &countingWhoIsClient{
		fn: func(string) (*apitype.WhoIsResponse, error) {
			if shouldFail {
				return nil, errors.New("transient localapi socket busy")
			}
			return &apitype.WhoIsResponse{
				Node: &tailcfg.Node{
					StableID: tailcfg.StableNodeID(currentNodeID),
					Tags:     []string{"tag:pairling-phone"},
				},
			}, nil
		},
	}
	cache := newWhoIsCache(4, 15*time.Second)
	cache.now = func() time.Time { return now }
	resolver := tailscalePeerNodeResolver{
		localClient: func() (whoIsClient, error) { return client, nil },
		cache:       cache,
	}

	if _, _, ok := resolver.PeerNodeID(context.Background(), "100.64.0.50:11111"); ok {
		t.Fatal("expected failure while WhoIs errors")
	}
	// Transient error must NOT be cached: next request recovers immediately.
	shouldFail = false
	nodeID, _, ok := resolver.PeerNodeID(context.Background(), "100.64.0.50:11111")
	if !ok || nodeID != "nPhoneOne" {
		t.Fatalf("WhoIs error was cached instead of recovering: ok=%t nodeID=%q", ok, nodeID)
	}

	// State reset / stop invalidates cached peer bindings immediately.
	currentNodeID = "nPhoneTwo"
	resolver.Invalidate()
	nodeID, _, ok = resolver.PeerNodeID(context.Background(), "100.64.0.50:11111")
	if !ok || nodeID != "nPhoneTwo" {
		t.Fatalf("cache invalidation did not evict stale node: ok=%t nodeID=%q", ok, nodeID)
	}

	// Verify bounded capacity (maxEntries = 4).
	for i := range 20 {
		now = now.Add(10 * time.Millisecond)
		addr := fmt.Sprintf("100.64.0.50:%d", 20000+i)
		if _, _, ok := resolver.PeerNodeID(context.Background(), addr); !ok {
			t.Fatalf("lookup %d failed", i)
		}
	}
	cache.mu.RLock()
	entryCount := len(cache.entries)
	cache.mu.RUnlock()
	if entryCount > 4 {
		t.Fatalf("whoIsCache grew to %d entries, maxEntries = 4", entryCount)
	}
}

func TestNetMapNotificationInvalidatesWhoIsPeerResolver(t *testing.T) {
	if !shouldInvalidatePeerResolverOnNotify(ipn.Notify{NetMap: &netmap.NetworkMap{}}) {
		t.Fatal("NetMap notification must invalidate cached WhoIs peer identity")
	}
	if shouldInvalidatePeerResolverOnNotify(ipn.Notify{}) {
		t.Fatal("empty notification should not invalidate WhoIs cache")
	}
}
