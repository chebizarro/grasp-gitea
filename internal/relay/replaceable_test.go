package relay

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
)

func TestTagOnlyScopeRequiresMailboxOptIn(t *testing.T) {
	id := nostr.ID{1}
	valid := nostr.Filter{Tags: nostr.TagMap{"e": {id.Hex()}}}
	var s *Session // a rejected filter must never touch the transport
	if Scoped(valid) || !referenceScope(valid) {
		t.Fatal("exact references must use the mailbox-only transport path")
	}
	if _, err := s.Subscribe(t.Context(), valid); err == nil {
		t.Fatal("generic REQ accepted a tag-only filter")
	}
	if err := s.CatchUp(t.Context(), valid, Capabilities{}, nil, nil, nil); err == nil {
		t.Fatal("generic catch-up accepted a tag-only filter")
	}
	invalid := nostr.Filter{Tags: nostr.TagMap{"q": {"not-an-id-or-address"}}}
	if _, err := s.SubscribeReferences(t.Context(), invalid); err == nil {
		t.Fatal("mailbox REQ accepted a malformed reference")
	}
}

func TestLatestReplaceableConfirmsMissingAuthors(t *testing.T) {
	t.Run("multiple revisions occupy slots", func(t *testing.T) { checkLatestMissingAuthor(t, false) })
	t.Run("silent batch limit", func(t *testing.T) { checkLatestMissingAuthor(t, true) })
}

func checkLatestMissingAuthor(t *testing.T, clamped bool) {
	t.Helper()
	a, b := nostr.Generate(), nostr.Generate()
	list := func(sk nostr.SecretKey, ts nostr.Timestamp) nostr.Event {
		ev := nostr.Event{Kind: 10002, CreatedAt: ts}
		if err := ev.Sign(sk); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	latestA, olderA, latestB := list(a, 3), list(a, 2), list(b, 1)
	ctx, session, _, _ := testConnect(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			_, raw, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var parts []json.RawMessage
			var f nostr.Filter
			var id string
			if json.Unmarshal(raw, &parts) != nil || len(parts) < 2 || json.Unmarshal(parts[1], &id) != nil {
				t.Error("malformed relay frame")
				return
			}
			if string(parts[0]) == `"CLOSE"` {
				continue
			}
			if string(parts[0]) != `"REQ"` || len(parts) != 3 || json.Unmarshal(parts[2], &f) != nil || !slices.Equal(f.Kinds, []nostr.Kind{10002}) {
				t.Error("unexpected identity request")
				return
			}
			var events []nostr.Event
			switch {
			case f.Limit == 2 && slices.Equal(f.Authors, []nostr.PubKey{a.Public(), b.Public()}):
				events = []nostr.Event{latestA}
				if !clamped {
					events = append(events, olderA)
				}
			case f.Limit == 1 && slices.Equal(f.Authors, []nostr.PubKey{b.Public()}):
				events = []nostr.Event{latestB}
			default:
				t.Errorf("unexpected identity filter: %s", f)
				return
			}
			for _, ev := range events {
				if writeTestFrame(r.Context(), ws, "EVENT", id, ev) != nil {
					return
				}
			}
			if writeTestFrame(r.Context(), ws, "EOSE", id) != nil {
				return
			}
		}
	}), nil)
	var got []nostr.ID
	filter := nostr.Filter{Kinds: []nostr.Kind{10002}, Authors: []nostr.PubKey{a.Public(), b.Public()}}
	err := session.LatestReplaceable(ctx, filter, Capabilities{}, func(_ context.Context, ev nostr.Event) error {
		got = append(got, ev.ID)
		return nil
	})
	want := []nostr.ID{latestA.ID}
	if !clamped {
		want = append(want, olderA.ID)
	}
	want = append(want, latestB.ID)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("lookup failed to fill both slots: %v (%v)", got, err)
	}
}
