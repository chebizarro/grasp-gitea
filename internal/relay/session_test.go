package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"github.com/coder/websocket"
)

func testEvent(t *testing.T, sk nostr.SecretKey, ts nostr.Timestamp, i int) nostr.Event {
	t.Helper()
	ev := nostr.Event{Kind: nostr.KindTextNote, CreatedAt: ts, Content: fmt.Sprint(i), Tags: nostr.Tags{}}
	if err := ev.Sign(sk); err != nil {
		t.Fatal(err)
	}
	return ev
}

func testConnect(t *testing.T, handler http.Handler, sign AuthSigner) (context.Context, *Session, *Client, string) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	endpoint := "wss" + strings.TrimPrefix(srv.URL, "https")
	client := &Client{http: srv.Client(), sign: sign, now: func() time.Time { return time.Unix(201, 0) }}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	s, err := client.Connect(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return ctx, s, client, endpoint
}

func writeTestFrame(ctx context.Context, ws *websocket.Conn, args ...any) error {
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageText, raw)
}

func TestSessionAuthAndPublishOK(t *testing.T) {
	key := nostr.Generate()
	ev := testEvent(t, key, 200, 1)
	var requests, publishes atomic.Int32
	endpointSeen := make(chan string, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ctx := r.Context()
		write := func(args ...any) bool { return writeTestFrame(ctx, ws, args...) == nil }
		for {
			_, msg, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var fields []json.RawMessage
			if json.Unmarshal(msg, &fields) != nil || len(fields) < 2 {
				return
			}
			var label, id string
			_ = json.Unmarshal(fields[0], &label)
			_ = json.Unmarshal(fields[1], &id)
			switch label {
			case "REQ":
				if requests.Add(1) == 1 {
					if !write("CLOSED", id, "auth-required: sign") || !write("AUTH", "nonce") {
						return
					}
				} else if !write("EVENT", id, ev) || !write("EOSE", id) {
					return
				}
			case "AUTH":
				var auth nostr.Event
				if json.Unmarshal(fields[1], &auth) != nil || !auth.CheckID() || !auth.VerifySignature() || auth.PubKey != key.Public() || auth.CreatedAt != 201 || auth.Kind != nostr.KindClientAuthentication || len(auth.Tags) != 2 || !slices.Equal(auth.Tags[1], nostr.Tag{"challenge", "nonce"}) {
					t.Error("bad authentication")
					return
				}
				endpointSeen <- auth.Tags[0][1]
				if !write("OK", auth.ID.Hex(), true, "") {
					return
				}
			case "EVENT":
				var received nostr.Event
				if json.Unmarshal(fields[1], &received) != nil || received.ID != ev.ID {
					t.Error("wrong publish")
					return
				}
				if !write("OK", nostr.ID{}.Hex(), true, "") {
					return
				} // unrelated ACK is not success
				if publishes.Add(1) == 1 {
					if !write("OK", ev.ID.Hex(), false, "rate-limited: slow down") {
						return
					}
				} else if !write("OK", ev.ID.Hex(), true, "") {
					return
				}
			}
		}
	})
	ctx, s, _, endpoint := testConnect(t, handler, func(ev *nostr.Event) error { return ev.Sign(key) })
	f := nostr.Filter{Kinds: []nostr.Kind{ev.Kind}, Authors: []nostr.PubKey{ev.PubKey}}
	sub, err := s.Subscribe(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	closed, err := sub.Next(ctx)
	if err != nil || closed.Type != "CLOSED" {
		t.Fatalf("CLOSED: %+v %v", closed, err)
	}
	if err = sub.RetryAuth(ctx, closed.Reason); err != nil {
		t.Fatal(err)
	}
	if got := <-endpointSeen; got != endpoint+"/" {
		t.Fatalf("AUTH relay tag = %s", got)
	}
	if challenge := <-s.Challenges(); challenge != "nonce" {
		t.Fatalf("AUTH challenge %q", challenge)
	}
	got, err := sub.Next(ctx)
	if err != nil || got.Type != "EVENT" || got.Event.ID != ev.ID {
		t.Fatalf("EVENT: %+v %v", got, err)
	}
	got, err = sub.Next(ctx)
	if err != nil || got.Type != "EOSE" {
		t.Fatalf("EOSE: %+v %v", got, err)
	}
	ack, err := s.Publish(ctx, ev)
	if !RateLimited(err) || ack.OK {
		t.Fatalf("negative OK: %+v %v", ack, err)
	}
	ack, err = s.Publish(ctx, ev)
	if err != nil || !ack.OK {
		t.Fatalf("positive OK: %+v %v", ack, err)
	}
	if requests.Load() != 2 {
		t.Fatal("did not retry exactly once")
	}
}

func TestSessionKhatruNegentropyAndFallback(t *testing.T) {
	for _, mode := range []string{"negentropy", "rejected-negentropy", "saturation", "widen"} {
		t.Run(mode, func(t *testing.T) {
			key := nostr.Generate()
			older := testEvent(t, key, 100, 0)
			local := testEvent(t, key, 200, 1)
			remote := testEvent(t, key, 201, 2)
			events := []nostr.Event{remote, local, older}
			if mode == "saturation" || mode == "widen" {
				for i := 0; i < 65; i++ {
					events = append(events, testEvent(t, key, 201, 10+i))
				}
			}
			slices.SortStableFunc(events, func(a, b nostr.Event) int { return int(b.CreatedAt - a.CreatedAt) })
			r := khatru.NewRelay()
			r.Negentropy = true
			var negCount, exactCount atomic.Int32
			r.OnRequest = func(ctx context.Context, f nostr.Filter) (bool, string) {
				if khatru.IsNegentropySession(ctx) {
					negCount.Add(1)
					if mode == "rejected-negentropy" {
						return true, "unsupported: test fallback"
					}
				}
				if len(f.IDs) > 0 {
					exactCount.Add(1)
				}
				return false, ""
			}
			r.QueryStored = func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
				return func(yield func(nostr.Event) bool) {
					if f.LimitZero {
						return
					}
					n := 0
					for _, ev := range events {
						if f.Matches(ev) {
							n++
							if !yield(ev) || f.Limit > 0 && n >= f.Limit {
								return
							}
						}
					}
				}
			}
			ctx, s, client, endpoint := testConnect(t, r, nil)
			caps, err := client.Probe(ctx, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			caps.Limitation.MaxLimit = 64
			if mode == "negentropy" || mode == "rejected-negentropy" {
				caps.NIPs = append(caps.NIPs, 77)
			} else {
				caps.NIPs = nil
			}
			if mode == "widen" {
				caps.Limitation.MaxLimit = 128
			}
			filter := nostr.Filter{Kinds: []nostr.Kind{remote.Kind}, Authors: []nostr.PubKey{remote.PubKey}}
			live := filter.Clone()
			live.LimitZero = true
			sub, err := s.Subscribe(ctx, live)
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Close()
			eose, err := sub.Next(ctx)
			if err != nil || eose.Type != "EOSE" {
				t.Fatalf("live boundary %v %v", eose, err)
			}
			received := map[nostr.ID]bool{local.ID: true}
			var saved Frontier
			err = s.CatchUp(ctx, filter, 201, caps, Frontier{}, func(_ context.Context, f nostr.Filter, yield func(nostr.Event) bool) error {
				if f.Matches(local) {
					yield(local)
				}
				return nil
			}, func(_ context.Context, e nostr.Event) error { received[e.ID] = true; return nil }, func(_ context.Context, f Frontier) error { saved = f; return nil })
			if mode == "saturation" {
				if !errors.Is(err, ErrHistoryIncomplete) || saved.HistoryComplete || saved.Since != 201 || saved.Until == nil || *saved.Until != 201 || len(saved.BoundaryIDs) != 64 || received[older.ID] {
					t.Fatalf("skipped saturated second: %+v, %v", saved, err)
				}
			} else if err != nil || !saved.HistoryComplete || saved.Since != 201 || len(received) != len(events) {
				t.Fatalf("catch-up: %v frontier=%+v have=%d need=%d", err, saved, len(received), len(events))
			}
			if mode == "negentropy" && (negCount.Load() != 1 || exactCount.Load() == 0) {
				t.Fatalf("NIP-77=%d exact REQ=%d", negCount.Load(), exactCount.Load())
			}
			if mode == "rejected-negentropy" && (negCount.Load() != 1 || exactCount.Load() != 0) {
				t.Fatal("did not fall back to scoped REQ")
			}
		})
	}
}

func TestSessionReconnectReissuesRetainedOverlap(t *testing.T) {
	key := nostr.Generate()
	old := testEvent(t, key, 80, 0)
	tie := testEvent(t, key, 190, 1)
	late := testEvent(t, key, 195, 2)
	var reconnect atomic.Bool
	r := khatru.NewRelay()
	r.QueryStored = func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if f.LimitZero {
				return
			}
			if reconnect.Load() && f.Matches(late) && !yield(late) {
				return
			}
			for _, ev := range []nostr.Event{tie, old} {
				if f.Matches(ev) && !yield(ev) {
					return
				}
			}
		}
	}
	ctx, first, client, endpoint := testConnect(t, r, nil)
	f := nostr.Filter{Kinds: []nostr.Kind{old.Kind}, Authors: []nostr.PubKey{old.PubKey}}
	var saved Frontier
	syncHistory := func(s *Session, cut nostr.Timestamp) []nostr.ID {
		t.Helper()
		live := f.Clone()
		live.LimitZero = true
		sub, err := s.Subscribe(ctx, live)
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		frame, err := sub.Next(ctx)
		if err != nil || frame.Type != "EOSE" {
			t.Fatalf("live EOSE: %v / %v", frame, err)
		}
		var ids []nostr.ID
		err = s.CatchUp(ctx, f, cut, Capabilities{}, saved, nil, func(_ context.Context, ev nostr.Event) error { ids = append(ids, ev.ID); return nil }, func(_ context.Context, v Frontier) error { saved = v; return nil })
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if ids := syncHistory(first, 200); !slices.Equal(ids, []nostr.ID{tie.ID, old.ID}) {
		t.Fatalf("initial history %v", ids)
	}
	first.Close()
	reconnect.Store(true)
	second, err := client.Connect(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if ids := syncHistory(second, 220); !slices.Equal(ids, []nostr.ID{late.ID, tie.ID}) || saved.Since != 220 || !saved.HistoryComplete {
		t.Fatalf("resume %v, frontier %+v", ids, saved)
	}
}

func TestSessionGuardRejectsLoopback(t *testing.T) {
	var called atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true) }))
	defer srv.Close()
	endpoint := "wss" + strings.TrimPrefix(srv.URL, "https")
	c := NewClient(nil)
	if s, err := c.Connect(t.Context(), endpoint); err == nil {
		s.Close()
		t.Fatal("loopback dial accepted")
	}
	if _, err := c.Probe(t.Context(), endpoint); err == nil {
		t.Fatal("loopback NIP-11 accepted")
	}
	if called.Load() {
		t.Fatal("request reached loopback listener")
	}
}
