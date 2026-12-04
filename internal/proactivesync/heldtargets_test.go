package proactivesync

import (
	"fmt"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestHeldPlannerCapsAndExpiry(t *testing.T) {
	now := time.Unix(1000, 0)
	expiry := now.Add(time.Hour)
	key := [32]byte{31: 8}
	var maintainer nostr.Event
	if err := maintainer.Sign([32]byte{31: 9}); err != nil {
		t.Fatal(err)
	}
	var candidates []heldTarget
	for i := 0; i < maxActiveRelayPeers+4; i++ {
		for j := 0; j < maxActiveFiltersPerPeer+4; j++ {
			ev := nostr.Event{Kind: relay.KindRepositoryAnnouncement, CreatedAt: nostr.Timestamp(now.Unix()), Tags: nostr.Tags{{"d", fmt.Sprintf("repo-%d-%d", i, j)}, {"maintainers", maintainer.PubKey.Hex()}, {"relays", fmt.Sprintf("wss://peer-%02d.test", i)}}}
			if err := ev.Sign(key); err != nil {
				t.Fatal(err)
			}
			candidates = append(candidates, heldTarget{ev, expiry})
		}
	}
	accepted := "wss://peer-00.test"
	preserved := nostr.Filter{Kinds: []nostr.Kind{relay.KindIssue}, Tags: nostr.TagMap{"a": {"accepted"}}}
	active := map[string]filtersByKey{accepted: {"accepted": preserved}}
	var deferrals scopeDeferral
	next := addHeldScopes(active, &deferrals, candidates, nil, now)
	if !next.Equal(expiry) || len(active) != maxActiveRelayPeers || len(active[accepted]) > maxActiveFiltersPerPeer || deferrals.count == 0 {
		t.Fatalf("expiry=%v peers=%d deferrals=%+v", next, len(active), deferrals)
	}
	targets := 0
	for _, filters := range active {
		if len(filters) > maxActiveFiltersPerPeer {
			t.Fatal("per-peer cap exceeded")
		}
		for id, f := range filters {
			if id == "accepted" {
				if !f.Matches(nostr.Event{Kind: relay.KindIssue, Tags: nostr.Tags{{"a", "accepted"}}}) {
					t.Fatal("held topology replaced accepted scope")
				}
				continue
			}
			targets++
			if len(f.Kinds) != 1 || f.Kinds[0] != relay.KindRepositoryState || len(f.Authors) != 2 || len(f.Tags) != 1 || len(f.Tags["d"]) != 1 {
				t.Fatalf("unscoped held REQ: %s", f.String())
			}
		}
	}
	if targets+deferrals.count != len(candidates) {
		t.Fatalf("unaccounted held scope: active=%d deferred=%d candidates=%d", targets, deferrals.count, len(candidates))
	}
	expired := map[string]filtersByKey{accepted: {"accepted": preserved}}
	if when := addHeldScopes(expired, &scopeDeferral{}, candidates, nil, expiry); !when.IsZero() || len(expired) != 1 || len(expired[accepted]) != 1 {
		t.Fatalf("expired scopes survived: %v %v", expired, when)
	}
}

func TestPlannerCoverageRequiresLiveAndRetained(t *testing.T) {
	var reported coverageState
	c := plannerCoverage{report: func(live, retained bool) { reported = coverageState{live, retained} }}
	scope := scopeIdentity{"wss://peer.test", "fingerprint"}
	desired := map[string]filtersByKey{scope.endpoint: {scope.filter: {}}}
	c.plan(desired, false)
	if reported != (coverageState{}) {
		t.Fatalf("scope advertised before EOSE: %+v", reported)
	}
	c.ready(scope, coverageState{live: true})
	if reported != (coverageState{live: true}) {
		t.Fatalf("retained path prematurely complete: %+v", reported)
	}
	c.ready(scope, coverageState{live: true, retained: true})
	if reported != (coverageState{true, true}) {
		t.Fatalf("covered scope not ready: %+v", reported)
	}
	c.plan(desired, true)
	if reported != (coverageState{}) {
		t.Fatalf("deferred scopes still advertised: %+v", reported)
	}
	c.plan(desired, false)
	c.ready(scope, coverageState{})
	if reported != (coverageState{}) {
		t.Fatalf("closed subscription still advertised: %+v", reported)
	}
}

func TestGitHydrationDomainBudget(t *testing.T) {
	now := time.Unix(1000, 0)
	b := gitBudget{now: func() time.Time { return now }}
	permits := make([]*gitPermit, 0, domainPasses)
	for range domainPasses {
		p, e := b.acquire("peer.test")
		if e != nil {
			t.Fatal(e)
		}
		permits = append(permits, p)
	}
	if _, e := b.acquire("peer.test"); e != errGitBudget {
		t.Fatalf("sixth pass: %v", e)
	}
	for i, p := range permits {
		for j := 0; j < passSpeculations; j++ {
			err := p.command(true)
			if i < 3 && err != nil || i >= 3 && err != errGitBudget {
				t.Fatalf("pass %d speculation %d: %v", i, j, err)
			}
		}
	}
	for i := domainSpeculations; i < domainCommands; i++ {
		if err := permits[0].command(false); err != nil {
			t.Fatal(err)
		}
	}
	if e := permits[0].command(false); e != errGitBudget {
		t.Fatalf("61st command: %v", e)
	}
	for _, p := range permits {
		p.release()
	}
	now = now.Add(time.Minute)
	p, e := b.acquire("peer.test")
	if e != nil {
		t.Fatal(e)
	}
	for range domainCommands / 2 {
		if err := p.command(false); err != nil {
			t.Fatal(err)
		}
	}
	if e := p.command(true); e != errGitBudget {
		t.Fatalf("speculation after half budget: %v", e)
	}
	p.rateLimited()
	p.release()
	if _, e := b.acquire("peer.test"); e != errGitBudget {
		t.Fatalf("rate-limited domain admitted: %v", e)
	}
	if other, e := b.acquire("elsewhere.test"); e != nil {
		t.Fatal(e)
	} else {
		other.release()
	}
	now = now.Add(time.Minute)
	p, e = b.acquire("peer.test")
	if e != nil {
		t.Fatal(e)
	}
	p.release()
}
