// Copyright 2026 The Grasp Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package publisher

import (
	"context"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

// What is said once and then recorded as said has to reach every relay: a
// relay that is away must fail the publication, and offering the same event
// again once it is back must succeed everywhere, including where it already is.
func TestPublishEventToEveryRelayNeedsEveryRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	here, away := newTestRelay(t), newTestRelay(t)
	awayURL := away.url
	away.server.Close()

	svc, err := New(genNsec(t), newTestStore(t), []string{here.url, awayURL}, t.TempDir(), discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	status := func() *nostr.Event {
		return &nostr.Event{Kind: nostr.KindStatusApplied, CreatedAt: nostr.Timestamp(1800000000),
			Tags: nostr.Tags{{"e", strings.Repeat("ab", 32), "", "root"}, {"merge-commit", strings.Repeat("1", 40)}}}
	}

	first := status()
	err = svc.PublishEventToEveryRelay(ctx, first)
	if err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Fatalf("a relay was away and the publication reported: %v", err)
	}
	if got := here.savedEventsByKind(nostr.KindStatusApplied); len(got) != 1 {
		t.Fatalf("the relay that was there holds %d statuses, want 1", len(got))
	}

	// The relay set now has only relays that are there; the same event again.
	svc.relayURLs = []string{here.url, newTestRelay(t).url}
	again := status()
	if err := svc.PublishEventToEveryRelay(ctx, again); err != nil {
		t.Fatalf("offering the same event again: %v", err)
	}
	if again.ID != first.ID {
		t.Fatalf("the repeat is a different event: %s then %s", first.ID.Hex(), again.ID.Hex())
	}
	if got := here.query(t, nostr.Filter{Kinds: []nostr.Kind{nostr.KindStatusApplied}}); len(got) != 1 {
		t.Fatalf("the relay that had it holds %d statuses, want 1", len(got))
	}
}
