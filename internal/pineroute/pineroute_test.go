package pineroute

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-gost/core/chain"
	"github.com/go-gost/core/metadata"
	mdx "github.com/go-gost/x/metadata"
)

func TestMain(m *testing.M) {
	Enabled = true
	Escalation = true
	m.Run()
}

func pineNode(id string) *chain.Node {
	var md metadata.Metadata = mdx.NewMetadata(map[string]any{"pine_route_id": id})
	return chain.NewNode(id, "proxy.example:1080", chain.MetadataNodeOption(md))
}

type replyError uint8

func (e replyError) Error() string          { return fmt.Sprintf("reply %d", uint8(e)) }
func (e replyError) SOCKS5ReplyCode() uint8 { return uint8(e) }

func TestDestinationScoped(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"not allowed":        {fmt.Errorf("wrapped: %w", replyError(2)), true},
		"connection refused": {replyError(5), true},
		"general failure":    {replyError(1), false},
		"host unreachable":   {replyError(4), true},
		"plain error":        {errors.New("dial tcp: i/o timeout"), false},
		"nil":                {nil, false},
	}
	for name, tc := range cases {
		if got := DestinationScoped("tcp", tc.err); got != tc.want {
			t.Errorf("%s: DestinationScoped = %v, want %v", name, got, tc.want)
		}
	}
	if DestinationScoped("udp", replyError(2)) {
		t.Error("a UDP reply was treated as a destination refusal")
	}
}

func TestSkipTracksTriedNodesPerRequest(t *testing.T) {
	node := pineNode("er_route_a")
	if Skip(context.Background(), node, "tcp", "example.com:443") {
		t.Fatal("untracked request skipped a node")
	}
	first := WithAttempts(context.Background())
	MarkTried(first, node)
	if !Skip(first, node, "tcp", "example.com:443") {
		t.Fatal("tried node was not skipped for the same request")
	}
	if Skip(WithAttempts(context.Background()), node, "tcp", "example.com:443") {
		t.Fatal("tried node leaked into another request")
	}
	if Skip(first, chain.NewNode("direct-fallback", ""), "tcp", "example.com:443") {
		t.Fatal("a node without a Pine route id was skipped")
	}
}

func TestRefusalCacheScopesByNodeAndHost(t *testing.T) {
	cache := newRefusalCache(8)
	now := time.Unix(1_700_000_000, 0)
	cache.add(routeKey{managedID: "route-a"}, "tcp", "Accounts.Google.com.:443", classTransient, now)

	if !cache.contains(routeKey{managedID: "route-a"}, "tcp", "accounts.google.com:443", now) {
		t.Fatal("refused host was not remembered")
	}
	if cache.contains(routeKey{managedID: "route-a"}, "tcp", "example.com:443", now) {
		t.Fatal("refusal spread to another host")
	}
	if cache.contains(routeKey{managedID: "route-b"}, "tcp", "accounts.google.com:443", now) {
		t.Fatal("refusal spread to another route")
	}
	if cache.contains(routeKey{managedID: "route-a"}, "tcp", "accounts.google.com:443", now.Add(transientTTL)) {
		t.Fatal("refusal outlived its TTL")
	}
}

func TestRefusalCacheStaysBounded(t *testing.T) {
	cache := newRefusalCache(4)
	now := time.Unix(1_700_000_000, 0)
	for i := 0; i < 10; i++ {
		cache.add(routeKey{managedID: "route-a"}, "tcp", fmt.Sprintf("host-%d.example:443", i), classPolicy, now)
	}
	if len(cache.entries) > 4 {
		t.Fatalf("cache holds %d entries, want at most 4", len(cache.entries))
	}

	cache = newRefusalCache(2)
	cache.add(routeKey{managedID: "route-a"}, "tcp", "old.example:443", classPolicy, now)
	cache.add(routeKey{managedID: "route-a"}, "tcp", "kept.example:443", classPolicy, now.Add(time.Minute))
	cache.add(routeKey{managedID: "route-a"}, "tcp", "new.example:443", classPolicy, now.Add(2*time.Minute))
	if cache.contains(routeKey{managedID: "route-a"}, "tcp", "old.example:443", now.Add(2*time.Minute)) {
		t.Fatal("a full cache kept its oldest refusal")
	}
	if !cache.contains(routeKey{managedID: "route-a"}, "tcp", "kept.example:443", now.Add(2*time.Minute)) {
		t.Fatal("a full cache dropped a newer live refusal")
	}
}

func TestNestedDialGetsFreshAttempts(t *testing.T) {
	node := pineNode("er_route_nested")
	outer := WithAttempts(context.Background())
	MarkTried(outer, node)
	if Skip(WithAttempts(outer), node, "tcp", "example.com:443") {
		t.Fatal("a nested dial inherited the outer request's attempts")
	}
}

func TestDisabledOutsidePine(t *testing.T) {
	Enabled = false
	defer func() { Enabled = true }()
	if DestinationScoped("tcp", replyError(2)) {
		t.Fatal("a refusal was scoped to the destination outside Pine")
	}
	if Tracking(WithAttempts(context.Background())) {
		t.Fatal("attempts were tracked outside Pine")
	}
}

func TestDestinationReplyClassification(t *testing.T) {
	for code := 0; code <= 255; code++ {
		want := code == 2 || code == 3 || code == 4 || code == 5 || code == 6 || code == 8
		for _, network := range []string{"tcp", "tcp4", "tcp6"} {
			if got := DestinationScoped(network, fmt.Errorf("wrapped: %w", replyError(code))); got != want {
				t.Fatalf("network=%s reply=%d scoped=%v, want %v", network, code, got, want)
			}
		}
	}
}

func TestRefusalCacheSeparatesPortsNetworksAndIPFamilies(t *testing.T) {
	cache := newRefusalCache(8)
	now := time.Now()
	cache.add(routeKey{managedID: "route"}, "tcp", "Example.COM.:0443", classTransient, now)
	if !cache.contains(routeKey{managedID: "route"}, "tcp", "example.com:443", now) {
		t.Fatal("equivalent hostname/port did not match")
	}
	for _, endpoint := range []struct{ network, address string }{
		{"tcp", "example.com:80"}, {"tcp4", "example.com:443"}, {"tcp6", "example.com:443"},
	} {
		if cache.contains(routeKey{managedID: "route"}, endpoint.network, endpoint.address, now) {
			t.Fatalf("refusal crossed endpoint boundary: %+v", endpoint)
		}
	}
	cache.add(routeKey{managedID: "route"}, "tcp", "[2001:0db8::1]:443", classTransient, now)
	if !cache.contains(routeKey{managedID: "route"}, "tcp", "[2001:db8::1]:443", now) {
		t.Fatal("equivalent IPv6 address did not match")
	}
	for _, address := range []string{"", "example.com", ":443", "example.com:0", "example.com:65536"} {
		cache.add(routeKey{managedID: "invalid"}, "tcp", address, classTransient, now)
		if cache.contains(routeKey{managedID: "invalid"}, "tcp", address, now) {
			t.Fatalf("invalid endpoint cached: %q", address)
		}
	}
}

func TestTransientRefusalExpiresWithoutSlidingOnReads(t *testing.T) {
	cache := newRefusalCache(8)
	now := time.Now()
	cache.add(routeKey{managedID: "route"}, "tcp", "gone.example:443", classTransient, now)
	if !cache.contains(routeKey{managedID: "route"}, "tcp", "gone.example:443", now.Add(transientTTL-time.Nanosecond)) {
		t.Fatal("transient refusal expired too early")
	}
	if cache.contains(routeKey{managedID: "route"}, "tcp", "gone.example:443", now.Add(transientTTL)) {
		t.Fatal("cache reads prolonged a transient refusal")
	}
}

func TestDirectAndCancellationIsolation(t *testing.T) {
	node := chain.NewNode("direct-fallback", "", chain.MetadataNodeOption(mdx.NewMetadata(map[string]any{"pine_route_kind": "direct"})))
	ctx := WithAttempts(context.Background())
	MarkTried(ctx, node)
	if !Skip(ctx, node, "tcp", "example.com:443") {
		t.Fatal("explicit direct connector can be retried within one request")
	}
	if Skip(WithAttempts(context.Background()), node, "tcp", "example.com:443") {
		t.Fatal("direct attempt leaked into another request")
	}
	if !IgnoreFailure(context.Background(), node, "tcp", &net.DNSError{IsNotFound: true}) {
		t.Fatal("direct destination DNS error would cool the shared direct route")
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	proxy := pineNode("er_canceled")
	if !IgnoreFailure(canceled, proxy, "tcp", errors.New("interrupted dial")) {
		t.Fatal("request cancellation would damage proxy health")
	}
	RecordRefusal(canceled, proxy, "tcp", "example.com:443", replyError(4))
	if Skip(WithAttempts(context.Background()), proxy, "tcp", "example.com:443") {
		t.Fatal("request cancellation polluted the destination cache")
	}
	RecordRefusal(context.Background(), node, "tcp", "missing.example:443", &net.DNSError{IsNotFound: true})
	if !Skip(WithAttempts(context.Background()), node, "tcp", "missing.example:443") ||
		Skip(WithAttempts(context.Background()), node, "tcp", "healthy.example:443") {
		t.Fatal("direct DNS failure was not isolated to its endpoint")
	}
}

func TestRefusalCacheConcurrentChurn(t *testing.T) {
	cache := newRefusalCache(32)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				address := fmt.Sprintf("host-%d-%d.example:443", worker, i)
				cache.add(routeKey{managedID: "route"}, "tcp", address, classTransient, time.Now())
				cache.contains(routeKey{managedID: "route"}, "tcp", address, time.Now())
			}
		}(worker)
	}
	wg.Wait()
	if len(cache.entries) > 32 {
		t.Fatalf("concurrent churn exceeded the cache bound: %d", len(cache.entries))
	}
}

func TestUpstreamFailurePreservesErrorIdentityAndScope(t *testing.T) {
	cause := replyError(4)
	err := fmt.Errorf("outer: %w", UpstreamFailure(cause))
	var reply socks5ReplyError
	if !errors.Is(err, cause) || !errors.As(err, &reply) || reply.SOCKS5ReplyCode() != 4 {
		t.Fatal("upstream phase marker lost the original error")
	}
	direct := chain.NewNode("direct", "", chain.MetadataNodeOption(mdx.NewMetadata(map[string]any{"pine_route_kind": "direct"})))
	if DestinationScoped("tcp", err) || IgnoreFailure(context.Background(), direct, "tcp", err) {
		t.Fatal("upstream error was treated as a destination failure")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !IgnoreFailure(ctx, direct, "tcp", err) {
		t.Fatal("upstream phase marker hid caller cancellation")
	}
	Enabled = false
	defer func() { Enabled = true }()
	if UpstreamFailure(cause) != cause {
		t.Fatal("upstream wrapping changed non-Pine behavior")
	}
}

func TestOnlyTCPConnectNetworksAreDestinationScoped(t *testing.T) {
	for _, network := range []string{"", "udp", "udp4", "udp6", "unix", "tcp-invalid"} {
		if DestinationScoped(network, replyError(4)) {
			t.Fatalf("unsupported network %q classified as TCP CONNECT", network)
		}
	}
}

func TestEscalationNeedsDistinctHostsWithinWindow(t *testing.T) {
	tracker := newEscalationTracker(8)
	route := incarnation{id: "er_window", marker: pineNode("er_window").Marker()}
	now := time.Now()
	if tracker.charge(route, "a.example", now, now) || tracker.charge(route, "a.example", now, now) ||
		tracker.charge(route, "b.example", now, now) {
		t.Fatal("escalated before three distinct hosts")
	}
	if !tracker.charge(route, "c.example", now, now.Add(escalationWindow-time.Second)) {
		t.Fatal("three distinct hosts inside the window did not escalate")
	}
	if tracker.charge(route, "d.example", now, now) {
		t.Fatal("history survived an escalation")
	}
	spread := incarnation{id: "er_spread", marker: pineNode("er_spread").Marker()}
	for i := 0; i < 5; i++ {
		at := now.Add(time.Duration(i) * escalationWindow)
		if tracker.charge(spread, fmt.Sprintf("h%d.example", i), at, at) {
			t.Fatal("hosts spread beyond the window escalated")
		}
	}
}

func TestDelayedAttributionUsesFailureTime(t *testing.T) {
	tracker := newEscalationTracker(8)
	route := incarnation{id: "er_delayed", marker: pineNode("er_delayed").Marker()}
	now := time.Now()
	old := now.Add(-escalationWindow - time.Second)
	for i, host := range []string{"a.example", "b.example", "c.example"} {
		if tracker.charge(route, host, old.Add(time.Duration(i)*time.Millisecond), now) {
			t.Fatal("failures older than the window escalated when charged late")
		}
	}
	// Out-of-order arrival inside the window still counts once per host.
	if tracker.charge(route, "x.example", now.Add(-time.Second), now) ||
		tracker.charge(route, "y.example", now.Add(-2*time.Second), now) ||
		!tracker.charge(route, "z.example", now.Add(-3*time.Second), now) {
		t.Fatal("out-of-order failures inside the window were not counted")
	}
}

func TestEscalationTrackerAndEjectionsStayBounded(t *testing.T) {
	tracker := newEscalationTracker(4)
	store := newEjectionStore(4, time.Second)
	store.after = func(time.Duration, func()) {}
	store.emit = func(RouteEvent) {}
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				route := incarnation{id: fmt.Sprintf("er_%d_%d", worker, i), marker: pineNode("m").Marker()}
				other := incarnation{id: "er_other", marker: route.marker}
				tracker.charge(route, "h.example", time.Now(), time.Now())
				store.eject(route, routeInfo{}, []incarnation{route, other}, ReasonDestinationFailures)
				store.noteBad(route)
				store.ejected(route, time.Now())
			}
		}(worker)
	}
	wg.Wait()
	if len(tracker.routes) > 4 || len(store.entries) > 4 {
		t.Fatalf("bounds exceeded: tracker=%d ejections=%d", len(tracker.routes), len(store.entries))
	}
}

func TestSuspectsRequireSameDialedAddressAndLiveRequest(t *testing.T) {
	ctx := WithAttempts(context.Background())
	failed := pineNode("er_suspect_dns")
	winner := pineNode("er_suspect_winner")
	for i := 0; i < 5; i++ {
		address := fmt.Sprintf("multi-%d.example:443", i)
		ctx := WithAttempts(context.Background())
		NoteSuspect(ctx, failed, "tcp", address, "192.0.2.1:443", replyError(4))
		BlameSuspects(ctx, winner, "tcp", "198.51.100.1:443")
	}
	if WithoutEjected([]*chain.Node{failed, winner}) != nil {
		t.Fatal("a route was charged for a different resolved address")
	}
	canceled, cancel := context.WithCancel(context.Background())
	tracked := WithAttempts(canceled)
	for i := 0; i < 5; i++ {
		NoteSuspect(tracked, failed, "tcp", fmt.Sprintf("c%d.example:443", i), "c:443", replyError(4))
	}
	cancel()
	BlameSuspects(tracked, winner, "tcp", "c:443")
	if WithoutEjected([]*chain.Node{failed, winner}) != nil {
		t.Fatal("a canceled request charged its suspects")
	}
	BlameSuspects(ctx, nil, "tcp", "x:443")
}

// One refused CONNECT that another route completes for the same request is
// enough to eject the refusing route; other transient replies still need
// escalationHosts distinct hosts, and the fixed rules keep the old threshold.
func TestRefusedConnectEjectsOnTheFirstFailover(t *testing.T) {
	restore := SetTimingForTest(defaultEjectionBase, time.Second)
	defer restore()
	for i, tc := range []struct {
		name       string
		reply      uint8
		escalation bool
		ejected    bool
	}{
		{"refused", 5, true, true},
		{"host unreachable needs more hosts", 4, true, false},
		{"refused under the fixed rules", 5, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := Escalation
			Escalation = tc.escalation
			defer func() { Escalation = previous }()
			failed, winner := pineNode(fmt.Sprintf("er_first_refusal_%d", i)), pineNode(fmt.Sprintf("er_first_winner_%d", i))
			ctx := WithAttempts(context.Background())
			NoteHop(ctx, []*chain.Node{failed, winner, pineNode("er_first_c"), pineNode("er_first_d")})
			NoteSuspect(ctx, failed, "tcp", "site.example:443", "site.example:443", replyError(tc.reply))
			BlameSuspects(ctx, winner, "tcp", "site.example:443")
			if got := Ejected(failed); got != tc.ejected {
				t.Fatalf("refusing route ejected=%t, want %t", got, tc.ejected)
			}
			if Ejected(winner) {
				t.Fatal("the route that reached the site was ejected")
			}
		})
	}
	// A site that refuses every route convicts none of them: nothing else
	// reached it, so BlameSuspects never runs for the request.
	refused := pineNode("er_site_refuses_all")
	ctx := WithAttempts(context.Background())
	NoteHop(ctx, []*chain.Node{refused, pineNode("er_site_b"), pineNode("er_site_c"), pineNode("er_site_d")})
	NoteSuspect(ctx, refused, "tcp", "blocked.example:443", "blocked.example:443", replyError(5))
	if Ejected(refused) {
		t.Fatal("a refusal nobody else got past ejected the route")
	}
}

func TestOnlyManagedTransientRepliesBecomeSuspects(t *testing.T) {
	direct := chain.NewNode("direct", "", chain.MetadataNodeOption(mdx.NewMetadata(map[string]any{"pine_route_kind": "direct"})))
	unnamed := chain.NewNode("unnamed", "proxy.example:1080")
	route := pineNode("er_classes")
	cases := map[string]struct {
		node *chain.Node
		err  error
	}{
		"policy":         {route, replyError(2)},
		"address family": {route, replyError(8)},
		"general":        {route, replyError(1)},
		"upstream":       {route, UpstreamFailure(replyError(4))},
		"direct":         {direct, replyError(4)},
		"unnamed":        {unnamed, replyError(4)},
	}
	for name, tc := range cases {
		ctx := WithAttempts(context.Background())
		NoteSuspect(ctx, tc.node, "tcp", "x.example:443", "x.example:443", tc.err)
		if a := ctx.Value(attemptsKey{}).(*attempts); len(a.suspects) != 0 {
			t.Errorf("%s became a suspect", name)
		}
	}
	ctx := WithAttempts(context.Background())
	NoteSuspect(ctx, route, "tcp", "x.example:443", "x.example:443", replyError(4))
	NoteSuspect(ctx, route, "udp", "x.example:443", "x.example:443", replyError(4))
	if a := ctx.Value(attemptsKey{}).(*attempts); len(a.suspects) != 1 {
		t.Fatalf("suspects=%d, want only the TCP host-unreachable", len(a.suspects))
	}
}

func TestOlderDuplicateDoesNotReplaceNewerEvidence(t *testing.T) {
	tracker := newEscalationTracker(8)
	route := incarnation{id: "er_dup", marker: pineNode("er_dup").Marker()}
	base := time.Now()
	tracker.charge(route, "a.example", base.Add(25*time.Second), base.Add(25*time.Second))
	tracker.charge(route, "a.example", base.Add(1*time.Second), base.Add(26*time.Second))
	tracker.charge(route, "b.example", base.Add(31*time.Second), base.Add(31*time.Second))
	if !tracker.charge(route, "c.example", base.Add(32*time.Second), base.Add(32*time.Second)) {
		t.Fatal("a late duplicate erased newer evidence for the same host")
	}
}

func TestRepeatRefusalDoublesTTLUpToTheCap(t *testing.T) {
	for _, tc := range []struct {
		class     refusalClass
		base, cap time.Duration
	}{
		{classPolicy, refusalTTL, refusalTTLCap},
		{classTransient, transientTTL, transientTTL}, // transient refusals never double
	} {
		cache := newRefusalCache(8)
		route := routeKey{managedID: "route"}
		now := time.Unix(1_700_000_000, 0)
		want := tc.base
		for i := 0; i < 12; i++ {
			cache.add(route, "tcp", "blocked.example:443", tc.class, now)
			entry := cache.entries[endpointKey{route: route, network: "tcp", address: "blocked.example:443"}]
			if entry.ttl != want {
				t.Fatalf("class %d refusal %d: ttl %s, want %s", tc.class, i+1, entry.ttl, want)
			}
			if !cache.contains(route, "tcp", "blocked.example:443", now.Add(want-time.Nanosecond)) ||
				cache.contains(route, "tcp", "blocked.example:443", now.Add(want)) {
				t.Fatalf("class %d refusal %d: exclusion does not last %s", tc.class, i+1, want)
			}
			// The route is tried again as soon as the exclusion ends.
			now = now.Add(want)
			want = min(2*want, tc.cap)
		}
	}
}

func TestRefusalWhileExcludedDoesNotEscalate(t *testing.T) {
	cache := newRefusalCache(8)
	route := routeKey{managedID: "route"}
	key := endpointKey{route: route, network: "tcp", address: "x.example:443"}
	now := time.Unix(1_700_000_000, 0)
	cache.add(route, "tcp", "x.example:443", classTransient, now)
	cache.add(route, "tcp", "x.example:443", classTransient, now.Add(time.Second))
	if entry := cache.entries[key]; entry.ttl != transientTTL || !entry.expires.Equal(now.Add(time.Second+transientTTL)) {
		t.Fatalf("a concurrent duplicate should keep the later expiry without doubling: %+v", entry)
	}
	// A policy refusal replaces a live transient entry at the policy base.
	cache.add(route, "tcp", "x.example:443", classPolicy, now.Add(2*time.Second))
	if entry := cache.entries[key]; entry.class != classPolicy || entry.ttl != refusalTTL {
		t.Fatalf("policy refusal over a transient entry: %+v", entry)
	}
	// A transient refusal never shortens a live policy entry.
	cache.add(route, "tcp", "x.example:443", classTransient, now.Add(3*time.Second))
	if entry := cache.entries[key]; entry.class != classPolicy {
		t.Fatalf("transient refusal replaced a policy entry: %+v", entry)
	}
}

func TestRefusalHistoryResetsOnClassChangeForgetAndSuccess(t *testing.T) {
	route := routeKey{managedID: "route"}
	key := endpointKey{route: route, network: "tcp", address: "x.example:443"}
	now := time.Unix(1_700_000_000, 0)

	cache := newRefusalCache(8)
	cache.add(route, "tcp", "x.example:443", classTransient, now)
	cache.add(route, "tcp", "x.example:443", classPolicy, now.Add(transientTTL))
	if entry := cache.entries[key]; entry.ttl != refusalTTL {
		t.Fatalf("class change kept the old history: %+v", entry)
	}

	cache = newRefusalCache(8)
	cache.add(route, "tcp", "x.example:443", classTransient, now)
	// Forgotten one TTL after the exclusion ended.
	cache.add(route, "tcp", "x.example:443", classTransient, now.Add(2*transientTTL))
	if entry := cache.entries[key]; entry.ttl != transientTTL {
		t.Fatalf("a forgotten refusal still doubled: %+v", entry)
	}

	cache = newRefusalCache(8)
	cache.add(route, "tcp", "x.example:443", classTransient, now)
	cache.remove(route, "tcp", "X.example.:443")
	cache.add(route, "tcp", "x.example:443", classTransient, now.Add(transientTTL))
	if entry := cache.entries[key]; entry.ttl != transientTTL {
		t.Fatalf("a success did not reset the history: %+v", entry)
	}
}

func TestRecordSuccessForgetsThePair(t *testing.T) {
	node := pineNode("er_success_reset")
	ctx := WithAttempts(context.Background())
	RecordRefusal(ctx, node, "tcp", "reset.example:443", replyError(2))
	if !Skip(WithAttempts(context.Background()), node, "tcp", "reset.example:443") {
		t.Fatal("precondition: refusal not cached")
	}
	RecordSuccess(ctx, node, "tcp", "reset.example:443")
	if Skip(WithAttempts(context.Background()), node, "tcp", "reset.example:443") {
		t.Fatal("a success did not clear the refusal")
	}
}
