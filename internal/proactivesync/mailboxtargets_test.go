package proactivesync

import (
	"slices"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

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
	targets, expires, ready := planMailboxScopes(index, opt, nil, time.Unix(149, 0))
	if expires.Unix() != 150 || ready || len(targets) != 2 {
		t.Fatalf("discovery-only targets=%v expiry=%v advertised-ready=%v", targets, expires, ready)
	}
	for _, scopes := range targets {
		for key, f := range scopes {
			if !strings.HasPrefix(key, identityScope) || len(f.Tags) != 0 || !slices.Contains(f.Authors, rootAuthor) {
				t.Fatalf("repository scope or missing eligible author on public discovery: %s", f)
			}
		}
	}
	opt.DiscoveryOnly = false
	targets, _, _ = planMailboxScopes(index, opt, nil, time.Unix(149, 0))
	if len(targets["wss://inbox.example/"]) < 2 {
		t.Fatal("public root inbox lacks scoped mailbox work")
	}
	targets, expires, _ = planMailboxScopes(index, opt, nil, time.Unix(150, 0))
	if !expires.IsZero() || len(targets) != 1 || targets["wss://index.example/"] == nil {
		t.Fatalf("expired root retained a relay target: %v", targets)
	}
	for _, f := range targets["wss://index.example/"] {
		if !slices.Equal(f.Authors, []nostr.PubKey{owner}) {
			t.Fatalf("expired root retained an identity lookup: %s", f)
		}
	}
}
