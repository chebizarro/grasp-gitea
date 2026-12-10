package purgatory

import (
	"testing"

	"fiatjaf.com/nostr"
)

func stateEvent(t *testing.T, sha string) *nostr.Event {
	t.Helper()
	sk := nostr.Generate()
	ev := nostr.Event{
		Kind:      30618,
		CreatedAt: nostr.Now(),
		Tags:      nostr.Tags{{"d", "repo"}, {"refs/heads/main", sha}},
	}
	if err := ev.Sign(sk); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return &ev
}

func TestRequiredSHAsPerKind(t *testing.T) {
	sha := "dddddddddddddddddddddddddddddddddddddddd"
	state := stateEvent(t, sha)
	if got := RequiredSHAs(state); len(got) != 1 || got[0] != sha {
		t.Fatalf("state event SHAs = %v", got)
	}

	pr := &nostr.Event{Kind: 1618, Tags: nostr.Tags{{"a", "30617:pk:repo"}, {"c", sha}}}
	if got := RequiredSHAs(pr); len(got) != 1 || got[0] != sha {
		t.Fatalf("pr event SHAs = %v", got)
	}

	announcement := &nostr.Event{Kind: 30617, Tags: nostr.Tags{{"d", "repo"}}}
	if got := RequiredSHAs(announcement); len(got) != 0 {
		t.Fatalf("announcement should require no objects, got %v", got)
	}
}
