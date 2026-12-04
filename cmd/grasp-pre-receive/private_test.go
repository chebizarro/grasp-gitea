package main

import (
	"context"
	"iter"
	"net/http/httptest"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
)

func TestPublicHookStillAcceptsHTTPSpelledRelay(t *testing.T) {
	const tip = "1111111111111111111111111111111111111111"
	ev := nostr.Event{Kind: 1618, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"c", tip}}}
	if err := ev.Sign(nostr.Generate()); err != nil {
		t.Fatal(err)
	}
	r := khatru.NewRelay()
	r.QueryStored = func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if f.Matches(ev) {
				yield(ev)
			}
		}
	}
	srv := httptest.NewServer(r)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := newRelayNostrRefChecker(ctx, srv.URL, false)(ev.ID.Hex(), tip); err != nil {
		t.Fatalf("legacy http relay did not use WebSocket: %v", err)
	}
}
