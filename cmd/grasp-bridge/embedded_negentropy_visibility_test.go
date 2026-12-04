//go:build full

package main

import (
	"context"
	"iter"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// This is a contract test for the pinned khatru hooks, not a test of the
// admission ledger. NEG-OPEN snapshots visible IDs; REQ must still consult
// current visibility even for an ID learned from an older snapshot.
func TestKhatruNegentropyVisibilitySnapshot(t *testing.T) {
	var expired atomic.Bool
	event := nostr.Event{Kind: 39842, CreatedAt: 99, Tags: nostr.Tags{{"d", "probe"}, {"expiration", "101"}}}
	if err := event.Sign([32]byte{31: 1}); err != nil {
		t.Fatal(err)
	}
	r := khatru.NewRelay()
	r.Negentropy = true
	r.QueryStored = func(_ context.Context, filter nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if !expired.Load() && filter.Matches(event) {
				yield(event)
			}
		}
	}
	r.Count = func(ctx context.Context, filter nostr.Filter) (uint32, error) {
		var n uint32
		for range r.QueryStored(ctx, filter) {
			n++
		}
		return n, nil
	}
	server := httptest.NewServer(r)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	exchange := func(frame ...any) string {
		t.Helper()
		if err := wsjson.Write(ctx, conn, frame); err != nil {
			t.Fatal(err)
		}
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	id := event.ID.Hex()
	filter := map[string]any{"ids": []string{id}}
	empty := vector.New()
	empty.Seal()
	message := negentropy.New(empty, 0, false, false).Start()
	if got := exchange("NEG-OPEN", "old", filter, message); !strings.HasPrefix(got, `["NEG-MSG","old",`) || !strings.Contains(got, id) {
		t.Fatalf("visible ID missing at NEG-OPEN: %s", got)
	}

	expired.Store(true)
	if got := exchange("COUNT", "count", filter); got != `["COUNT","count",{"count":0}]` {
		t.Fatalf("COUNT did not exclude the expired event: %s", got)
	}
	if got := exchange("NEG-OPEN", "fresh", filter, message); !strings.HasPrefix(got, `["NEG-MSG","fresh",`) || strings.Contains(got, id) {
		t.Fatalf("fresh NEG-OPEN did not exclude the expired ID: %s", got)
	}
	if got := exchange("NEG-MSG", "old", message); !strings.HasPrefix(got, `["NEG-MSG","old",`) || !strings.Contains(got, id) {
		t.Fatalf("pinned khatru no longer returns the ID from its sealed snapshot: %s", got)
	}
	if got := exchange("REQ", "req", filter); got != `["EOSE","req"]` {
		t.Fatalf("REQ for a stale ID should return only EOSE: %s", got)
	}
}
