package proactivesync

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

func allowMailboxRepo(c nostrauthz.RepositoryCoordinate) bool { return c.RepoID != "" }

func TestMailboxRelayRolesAreBoundedAndCanonical(t *testing.T) {
	list := nostr.Event{Tags: nostr.Tags{
		{"r", "wss://127.0.0.1/", "read"}, {"r", "wss://host.local/"}, {"r", "wss://invalid.example/", "unknown"},
		{"r", "wss://READ.example:443", "read"}, {"r", "wss://read.example/", "read"},
		{"r", "wss://write.example/", "write"}, {"r", "wss://both.example/"},
		{"r", "wss://third.example/", "read"}, {"r", "wss://fourth.example/", "read"}, {"r", "wss://extra.example/", "read"},
	}}
	roles := mailboxRelays(list, nil)
	if !slices.Equal(roles.read, []string{"wss://read.example/", "wss://both.example/", "wss://third.example/", "wss://fourth.example/"}) ||
		!slices.Equal(roles.write, []string{"wss://write.example/", "wss://both.example/"}) ||
		!slices.Equal(roles.history, []string{"wss://write.example/", "wss://both.example/", "wss://read.example/", "wss://third.example/"}) {
		t.Fatalf("unexpected relay roles: %+v", roles)
	}
}

func TestLearnedMailboxBudgetReservesDiscoveryAndRepositoryCapacity(t *testing.T) {
	owner := nostr.Generate().Public()
	repo := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: "repo"}).String()
	root := nostr.Event{ID: nostr.ID{2}, Kind: relay.KindIssue, PubKey: owner, Tags: nostr.Tags{{"a", repo}}}
	list := nostr.Event{ID: nostr.ID{3}, Kind: repoadmission.KindMailboxRelays, PubKey: owner}
	for i := range 4 {
		list.Tags = append(list.Tags, nostr.Tag{"r", fmt.Sprintf("wss://%d-read.example/", i), "read"}, nostr.Tag{"r", fmt.Sprintf("wss://%d-write.example/", i), "write"})
	}
	index := map[string]acceptedTarget{root.ID.Hex(): {event: root}, list.ID.Hex(): {event: list}}
	for i := range maxActiveRelayPeers {
		ev := nostr.Event{ID: nostr.ID{1, byte(i)}, Kind: relay.KindRepositoryAnnouncement, PubKey: owner, Tags: nostr.Tags{{"d", "repo"}, {"relays", fmt.Sprintf("wss://repo%d.example/", i)}}}
		index[ev.ID.Hex()] = acceptedTarget{event: ev, coordinate: repo}
	}
	base, _ := admitScopes(planSubscriptions(index, nil))
	opt := &MailboxOptions{UserIndex: []string{"wss://z-index.example/"}}
	mailbox, _, ready := planMailboxScopes(index, opt, nil, time.Now(), allowMailboxRepo)
	if ready || peerClass(mailbox["wss://z-index.example/"]) != discoveryRoute || len(mailbox)-1 > maxAuthorPeers || len(base) != maxActiveRelayPeers {
		t.Fatalf("bad lane allocation: base=%d mailbox=%v ready=%t", len(base), mailbox, ready)
	}
	n := 0
	for _, filters := range mailbox {
		for k := range filters {
			if routeClass(k) == learnedRoute {
				n++
			}
		}
	}
	if n == 0 || n > maxAuthorRoutes {
		t.Fatalf("one list admitted %d learned workers", n)
	}
}

func TestMailboxSharedDescendantExpansionIsBounded(t *testing.T) {
	owner := nostr.Generate().Public()
	repo := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: "repo"}).String()
	index := map[string]acceptedTarget{}
	seed := func(n int, kind nostr.Kind, tags nostr.Tags) string {
		var id nostr.ID
		binary.BigEndian.PutUint64(id[:], uint64(n))
		index[id.Hex()] = acceptedTarget{event: nostr.Event{ID: id, PubKey: owner, Kind: kind, Tags: tags}}
		return id.Hex()
	}
	seed(1, relay.KindRepositoryAnnouncement, nostr.Tags{{"d", "repo"}})
	var parents nostr.Tags
	for i := 2; i < 70; i++ {
		parents = append(parents, nostr.Tag{"e", seed(i, relay.KindIssue, nostr.Tags{{"a", repo}})})
	}
	previous := seed(70, relay.KindNIP22Comment, parents)
	for i := 71; i < maxMailboxThreadVisits+100; i++ {
		previous = seed(i, relay.KindNIP22Comment, nostr.Tags{{"e", previous}})
	}
	topology, _ := deriveMailboxTopology(index, time.Now(), allowMailboxRepo)
	members := 0
	for _, thread := range topology.threads {
		members += len(thread.members)
	}
	_, _, ready := planMailboxScopes(index, &MailboxOptions{UserIndex: []string{"wss://index.example/"}}, nil, time.Now(), allowMailboxRepo)
	if !topology.deferred || ready || members == 0 || members > maxMailboxGraphVisits {
		t.Fatalf("fan-out coverage: deferred=%t ready=%t materialized=%d", topology.deferred, ready, members)
	}
}

func TestMailboxDiscoveryOnlyAndRootExpiry(t *testing.T) {
	owner, rootAuthor := nostr.Generate().Public(), nostr.Generate().Public()
	repo := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Hex(), RepoID: "repo"}).String()
	index := map[string]acceptedTarget{}
	seed := func(ev nostr.Event) {
		index[ev.ID.Hex()] = acceptedTarget{ev, repo}
	}
	seed(nostr.Event{ID: nostr.ID{1}, Kind: relay.KindRepositoryAnnouncement, PubKey: owner, Tags: nostr.Tags{{"d", "repo"}}})
	seed(nostr.Event{ID: nostr.ID{2}, Kind: relay.KindIssue, PubKey: rootAuthor, Tags: nostr.Tags{{"a", repo}, {"expiration", "150"}}})
	seed(nostr.Event{ID: nostr.ID{3}, Kind: repoadmission.KindMailboxRelays, PubKey: rootAuthor, Tags: nostr.Tags{{"r", "wss://inbox.example/"}}})
	opt := &MailboxOptions{UserIndex: []string{"wss://index.example/"}, DiscoveryOnly: true}
	targets, expires, ready := planMailboxScopes(index, opt, nil, time.Unix(149, 0), allowMailboxRepo)
	if expires.Unix() != 150 || ready || len(targets) != 2 {
		t.Fatalf("discovery-only targets=%v expiry=%v advertised-ready=%v", targets, expires, ready)
	}
	for _, scopes := range targets {
		for key, f := range scopes {
			if !(strings.HasPrefix(key, identityScope) || strings.HasPrefix(key, discoveryScope)) || len(f.Tags) != 0 || !slices.Contains(f.Authors, rootAuthor) {
				t.Fatalf("repository scope or missing eligible author on public discovery: %s", f)
			}
		}
	}
	opt.DiscoveryOnly = false
	targets, _, _ = planMailboxScopes(index, opt, nil, time.Unix(149, 0), allowMailboxRepo)
	if len(targets["wss://inbox.example/"]) < 2 {
		t.Fatal("public root inbox lacks scoped mailbox work")
	}
	targets, expires, _ = planMailboxScopes(index, opt, nil, time.Unix(150, 0), allowMailboxRepo)
	if !expires.IsZero() || len(targets) != 1 || targets["wss://index.example/"] == nil {
		t.Fatalf("expired root retained a relay target: %v", targets)
	}
	for _, f := range targets["wss://index.example/"] {
		if !slices.Equal(f.Authors, []nostr.PubKey{owner}) {
			t.Fatalf("expired root retained an identity lookup: %s", f)
		}
	}
}
