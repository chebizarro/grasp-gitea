package proactivesync

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"

	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

func TestSharedSessionReservesSubscriptionSlots(t *testing.T) {
	caps := relay.Capabilities{}
	caps.Limitation.MaxSubscriptions = 7
	desired := filtersByKey{
		"repo-a": {}, "repo-b": {}, discoveryScope + "index": {}, liveMailboxScope + "thread": {}, historyScope + "thread": {},
	}
	selected := sessionFilters(desired, caps)
	if len(selected) != 3 {
		t.Fatalf("expected two repository REQs and configured discovery, got %v", selected)
	}
	for _, k := range []string{"repo-a", "repo-b", discoveryScope + "index"} {
		if _, ok := selected[k]; !ok {
			t.Fatalf("reserved REQ not selected: %s", k)
		}
	}
	caps.Limitation.MaxSubscriptions = 9
	selected = sessionFilters(desired, caps)
	if _, ok := selected[historyScope+"thread"]; !ok {
		t.Fatal("retained mailbox probe didn't use its remaining non-live slots")
	}
	if _, ok := selected[liveMailboxScope+"thread"]; ok {
		t.Fatal("live mailbox route exceeded the remaining allowance")
	}
}

func TestSharedMailboxRefsAreBatchedBeforePeerCap(t *testing.T) {
	f := func(ids ...string) nostr.Filter { return nostr.Filter{Tags: nostr.TagMap{"e": ids}} }
	a, b := nostr.ID{1}, nostr.ID{2}
	merged, ok := combineMailboxFilters(f(a.Hex()), f(b.Hex()))
	if !ok || len(merged.Tags["e"]) != 2 {
		t.Fatalf("same-role references cannot share a REQ: %s", merged)
	}
	full := make([]string, filterChunk)
	for i := range full {
		id := nostr.ID{3, byte(i)}
		full[i] = id.Hex()
	}
	if _, ok := combineMailboxFilters(f(full...), f(b.Hex())); ok {
		t.Fatal("merging exceeded the filter chunk budget")
	}
	owner := nostr.Generate().Public()
	coord := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: "repo"}).String()
	peer := "wss://common.example/"
	index := make(map[string]acceptedTarget)
	add := func(id nostr.ID, kind nostr.Kind, author nostr.PubKey, tags nostr.Tags) {
		index[id.Hex()] = acceptedTarget{event: nostr.Event{ID: id, Kind: kind, PubKey: author, Tags: tags}}
	}
	add(nostr.ID{3}, relay.KindRepositoryAnnouncement, owner, nostr.Tags{{"d", "repo"}})
	for i, id := range []nostr.ID{a, b} {
		author := nostr.Generate().Public()
		add(id, relay.KindIssue, author, nostr.Tags{{"a", coord}})
		add(nostr.ID{4, byte(i)}, repoadmission.KindMailboxRelays, author, nostr.Tags{{"r", peer, "read"}})
	}
	targets, _, ready := planMailboxScopes(index, &MailboxOptions{UserIndex: []string{"wss://index.example/"}}, nil, time.Now(), allowMailboxRepo)
	if !ready || len(targets[peer]) != 3 {
		t.Fatalf("coalescible threads exhausted learned peer cap: %v", targets[peer])
	}
	for _, filter := range targets[peer] {
		for _, ids := range filter.Tags {
			if len(ids) != 2 {
				t.Fatalf("shared filter lacks an eligible root: %s", filter)
			}
		}
	}
}

func TestMailboxRetryOnlyOnTransientProtocolFailures(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want time.Duration
	}{
		{&relay.Refusal{Reason: "blocked: policy"}, 0},
		{&relay.Refusal{Reason: "rate-limited: slow down"}, 65 * time.Second},
		{&relay.Refusal{Reason: "error: temporarily unavailable"}, 5 * time.Second},
		{context.DeadlineExceeded, 5 * time.Second},
	} {
		if delay := mailboxRetryDelay(tc.err, 5*time.Second); delay != tc.want {
			t.Fatalf("%v: wanted %s, got %s", tc.err, tc.want, delay)
		}
	}
}

type gatedMailboxTransport struct{ entered chan string }

func (g gatedMailboxTransport) Probe(ctx context.Context, endpoint string) (relay.Capabilities, error) {
	select {
	case g.entered <- endpoint:
	case <-ctx.Done():
		return relay.Capabilities{}, ctx.Err()
	}
	if endpoint == "learned" {
		<-ctx.Done() // the learned peers hold the dial permits
	}
	return relay.Capabilities{}, ctx.Err()
}

func (gatedMailboxTransport) Connect(context.Context, string) (*relay.Session, error) {
	return nil, errors.New("fixture stops after NIP-11 probe")
}

func TestLearnedMailboxWorkersCannotExhaustOtherLanes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	transport := gatedMailboxTransport{entered: make(chan string, 8)}
	p := &subscriptionPlanner{client: transport, dialing: make(chan struct{}, 2), history: make(chan struct{}, 2), spacing: make(chan struct{}, 1), clock: plannerClock{time.Now, func(ctx context.Context, _ time.Duration) error { return ctx.Err() }}}
	p.overlayLanes[discoveryRoute] = newOverlayLane(maxDiscoveryWorkers)
	p.overlayLanes[learnedRoute] = newOverlayLane(maxLearnedWorkers)
	dial := func(name string, lane routeLane) {
		wg.Go(func() { _, _, _ = p.connect(ctx, name, lane) })
	}
	for range cap(p.overlayLanes[learnedRoute].dialing) {
		dial("learned", learnedRoute)
	}
	for range cap(p.overlayLanes[learnedRoute].dialing) {
		select {
		case <-transport.entered:
		case <-ctx.Done():
			t.Fatal("learned dialers did not reach the barrier")
		}
	}
	dial("repository", repoRoute)
	dial("configured-index", discoveryRoute)
	want := map[string]bool{"repository": true, "configured-index": true}
	for range 2 {
		select {
		case endpoint := <-transport.entered:
			if !want[endpoint] {
				t.Fatalf("unexpected probe %q", endpoint)
			}
			delete(want, endpoint)
		case <-ctx.Done():
			t.Fatalf("learned dials blocked reserved lanes %v", want)
		}
	}
	learned := p.historyGate(learnedRoute)
	for range cap(learned) {
		learned <- struct{}{}
	}
	for _, lane := range []routeLane{repoRoute, discoveryRoute} {
		select {
		case p.historyGate(lane) <- struct{}{}:
		default:
			t.Fatalf("learned retained workers blocked lane %d", lane)
		}
	}
}
