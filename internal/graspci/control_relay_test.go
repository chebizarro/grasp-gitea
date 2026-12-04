package graspci

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestCIControlWatcherOverlapsLiveAndRetained(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	key, owner := nostr.Generate(), nostr.Generate()
	coord := "30617:" + owner.Public().Hex() + ":repo"
	signed := func(kind nostr.Kind) nostr.Event {
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", coord}, {"p", key.Public().Hex()}}}
		if err := ev.Sign(owner); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	retained, live := signed(wire.ServiceRequest), signed(wire.ServiceStop)
	finish := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			w.Write([]byte(`{"supported_nips":[45],"limitation":{"max_limit":1}}`))
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		send := func(args ...any) {
			raw, _ := json.Marshal(args)
			if err := ws.Write(r.Context(), websocket.MessageText, raw); err != nil {
				t.Error(err)
			}
		}
		var liveID string
		firstPage := true
		for {
			_, raw, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			var frame []json.RawMessage
			if json.Unmarshal(raw, &frame) != nil || len(frame) < 2 {
				return
			}
			if string(frame[0]) == `"CLOSE"` {
				continue
			}
			var id string
			var f nostr.Filter
			if len(frame) != 3 || json.Unmarshal(frame[1], &id) != nil || json.Unmarshal(frame[2], &f) != nil ||
				len(f.Tags["a"]) != 1 || f.Tags["a"][0] != coord || len(f.Tags["p"]) != 1 || f.Tags["p"][0] != key.Public().Hex() {
				t.Error("wrong CI control filter")
				return
			}
			matched := f.Matches(retained)
			if string(frame[0]) == `"COUNT"` {
				count := 0
				if matched {
					count = 1
				}
				send("COUNT", id, map[string]int{"count": count})
				continue
			}
			if f.LimitZero {
				liveID = id
				send("EOSE", id)
				continue
			}
			if liveID == "" {
				t.Error("history opened before live EOSE")
				return
			}
			if matched {
				send("EVENT", id, retained)
			}
			if firstPage {
				firstPage = false
				send("EVENT", liveID, live)
				select {
				case <-finish:
				case <-ctx.Done():
					return
				}
			}
			send("EOSE", id)
		}
	}))
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http")
	client, err := relay.NewClientForEndpoint(endpoint, http.DefaultTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan nostr.ID, 8)
	ready := make(chan bool, 2)
	done := make(chan error, 1)
	go func() {
		done <- watchControls(ctx, client, endpoint, coord, key.Public(), func(_ context.Context, ev nostr.Event, _ string) error { seen <- ev.ID; return nil }, func(v bool) { ready <- v })
	}()
	got := map[nostr.ID]bool{}
	for range 2 {
		select {
		case id := <-seen:
			got[id] = true
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if !got[live.ID] || !got[retained.ID] {
		t.Fatal("retained or live control lost")
	}
	select {
	case <-ready:
		t.Fatal("control readiness before retained EOSE")
	default:
	}
	close(finish)
	select {
	case v := <-ready:
		if !v {
			t.Fatal("control watcher not ready")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	cancel()
	<-done
	if v := <-ready; v {
		t.Fatal("control watcher remained ready after disconnect")
	}
}
