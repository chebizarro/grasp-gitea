package proactivesync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestPlanSubscriptionsAcceptedTargets(t *testing.T) {
	owner := nostr.Generate().Public()
	coord := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: "project"}).String()
	peer := "wss://example.org/relay"
	ann := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, PubKey: owner, Tags: nostr.Tags{{"d", "project"}, {"relays", "wss://EXAMPLE.org:443/relay", peer, "wss://self.example/"}}}
	anchor := nostr.Event{Kind: nostr.KindIssue, Tags: nostr.Tags{{"relays", "wss://not-an-accepted-target.example/"}}}
	index := map[string]acceptedTarget{"announcement": {ann, coord}, "anchor": {anchor, coord}}
	plans := planSubscriptions(index, map[string]bool{"wss://self.example/": true})
	filters := plans[peer]
	if len(plans) != 1 || len(filters) != 7 {
		t.Fatalf("unexpected planned scopes: %v", plans)
	}
	for key, f := range filters {
		if fingerprint(f) != key || !relay.Scoped(f) {
			t.Fatalf("unstable or broad filter: %v", f)
		}
	}
	foundThread, foundState := false, false
	for _, f := range filters {
		foundThread = foundThread || slices.Contains(f.Tags["E"], "anchor")
		foundState = foundState || slices.Contains(f.Kinds, nostr.KindRepositoryState) && slices.Contains(f.Tags["d"], "project") && slices.Contains(f.Authors, owner)
	}
	if !foundThread || !foundState {
		t.Fatal("missing state or accepted thread relationship")
	}
	delete(index, "anchor")
	for _, f := range planSubscriptions(index, nil)[peer] {
		if slices.Contains(f.Tags["q"], "anchor") {
			t.Fatal("removed anchor is still planned")
		}
	}
	delete(index, "announcement")
	if len(planSubscriptions(index, nil)) != 0 {
		t.Fatal("target survived its last accepted announcement")
	}
}

type scriptedFailures struct {
	probes chan time.Time
	now    func() time.Time
	calls  int
}

func (p *scriptedFailures) Probe(ctx context.Context, _ string) (relay.Capabilities, error) {
	p.calls++
	select {
	case p.probes <- p.now():
	case <-ctx.Done():
		return relay.Capabilities{}, ctx.Err()
	}
	if p.calls == 1 {
		return relay.Capabilities{}, &relay.Refusal{Reason: "rate-limited: fixture"}
	}
	return relay.Capabilities{}, nil
}
func (*scriptedFailures) Connect(context.Context, string) (*relay.Session, error) {
	return nil, errors.New("fixture disconnected")
}

type scheduledWait struct {
	duration time.Duration
	resume   chan struct{}
}

func TestPlannerReconnectPacingDrivenClock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var mu sync.Mutex
	current := time.Unix(100, 0)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return current }
	waits := make(chan scheduledWait)
	wait := func(ctx context.Context, d time.Duration) error {
		next := scheduledWait{d, make(chan struct{})}
		select {
		case waits <- next:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-next.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
		mu.Lock()
		current = current.Add(d)
		mu.Unlock()
		return nil
	}
	failures := &scriptedFailures{probes: make(chan time.Time, 1), now: now}
	p := &subscriptionPlanner{client: failures, clock: plannerClock{now, wait}, logger: slog.New(slog.NewTextHandler(io.Discard, nil)), dialing: make(chan struct{}, 8), spacing: make(chan struct{}, 1)}
	peer := &relayPeer{endpoint: "wss://example.org/", done: make(chan struct{}), changed: make(chan struct{}, 1)}
	go p.peerLoop(ctx, peer)
	defer func() { cancel(); <-peer.done }()
	probe := func() time.Time {
		t.Helper()
		select {
		case ts := <-failures.probes:
			return ts
		case <-ctx.Done():
			t.Fatal("missing probe")
			return time.Time{}
		}
	}
	step := func(want time.Duration) {
		t.Helper()
		select {
		case w := <-waits:
			if w.duration != want {
				t.Fatalf("wait %v, wanted %v", w.duration, want)
			}
			select {
			case <-failures.probes:
				t.Fatal("started before clock advanced")
			default:
			}
			close(w.resume)
		case <-ctx.Done():
			t.Fatal("missing driven wait")
		}
	}
	start := probe()
	step(65 * time.Second)
	if delta := probe().Sub(start); delta != 65*time.Second {
		t.Fatalf("cooldown %v", delta)
	}
	step(250 * time.Millisecond)
	step(10 * time.Second)
	if delta := probe().Sub(start); delta != 75*time.Second+250*time.Millisecond {
		t.Fatalf("reconnect %v", delta)
	}
	step(250 * time.Millisecond)
	step(20 * time.Second)
}

func TestFilterFingerprintStableAcrossValueOrder(t *testing.T) {
	a := nostr.Filter{Kinds: []nostr.Kind{nostr.KindIssue, nostr.KindGitPullRequest}, Tags: nostr.TagMap{"q": {"a", "b"}}}
	b := nostr.Filter{Kinds: []nostr.Kind{nostr.KindGitPullRequest, nostr.KindIssue}, Tags: nostr.TagMap{"q": {"b", "a"}}}
	if fingerprint(a) != fingerprint(b) || strings.TrimSpace(fingerprint(a)) == "" {
		t.Fatal("unstable fingerprint")
	}
}

func TestPlannerCapsPeersAndWorkersWithoutDroppingDeferredCount(t *testing.T) {
	plan := make(map[string]filtersByKey)
	for i := 0; i < maxActiveRelayPeers+3; i++ {
		scopes := make(filtersByKey)
		for j := 0; j < maxActiveFiltersPerPeer+5; j++ {
			scopes[fmt.Sprintf("anchor-%03d", j)] = nostr.Filter{Kinds: anchorKinds, Tags: nostr.TagMap{"e": {fmt.Sprint(j)}}}
		}
		scopes["owner"] = nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryState}, Authors: []nostr.PubKey{{1}}}
		plan[fmt.Sprintf("wss://peer-%03d.example/", i)] = scopes
	}
	active, deferred := admitScopes(plan)
	if len(active) != maxActiveRelayPeers || deferred.count != (maxActiveRelayPeers+3)*(maxActiveFiltersPerPeer+6)-maxActiveRelayPeers*maxActiveFiltersPerPeer {
		t.Fatalf("peers=%d deferred=%+v", len(active), deferred)
	}
	if deferred.sample[0] == "" {
		t.Fatal("deferred scopes were not identified")
	}
	for endpoint, filters := range active {
		if len(filters) != maxActiveFiltersPerPeer || len(filters["owner"].Authors) != 1 {
			t.Fatalf("wrong scope allocation for %s: %v", endpoint, filters)
		}
	}
}
