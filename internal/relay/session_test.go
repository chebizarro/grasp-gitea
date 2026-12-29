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

func TestSessionPublishSignedJSONRetriesExactBytes(t *testing.T) {
	ev := testEvent(t, nostr.Generate(), 200, 1)
	canonical, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	// Noncanonical, valid JSON ensures a parse/marshal roundtrip won't pass.
	raw := append([]byte("{\n  "), canonical[1:]...)
	wantFrame := `["EVENT",` + string(raw) + `]`
	var deliveries atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for attempt := 0; attempt < 2; attempt++ {
			_, msg, err := ws.Read(r.Context())
			if err != nil {
				return
			}
			if string(msg) != wantFrame {
				t.Error("publication reserialized the signed JSON")
			}
			deliveries.Add(1)
			if err := writeTestFrame(r.Context(), ws, "OK", ev.ID.Hex(), attempt == 1, ""); err != nil {
				return
			}
		}
	})
	ctx, s, _, _ := testConnect(t, handler, nil)
	if f, err := s.PublishSignedJSON(ctx, raw); err == nil || f.OK {
		t.Fatalf("negative relay OK accepted: %+v, %v", f, err)
	}
	if f, err := s.PublishSignedJSON(ctx, raw); err != nil || !f.OK {
		t.Fatalf("positive relay OK not accepted: %+v, %v", f, err)
	}
	if deliveries.Load() != 2 {
		t.Fatalf("got %d relay deliveries, want two", deliveries.Load())
	}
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
			r.Count = func(_ context.Context, f nostr.Filter) (uint32, error) {
				var n uint32
				for _, e := range events {
					if f.Matches(e) {
						n++
					}
				}
				return n, nil
			}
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
			caps.NIPs = []int{45}
			caps.Limitation.MaxLimit = 64
			if mode == "negentropy" || mode == "rejected-negentropy" {
				caps.NIPs = append(caps.NIPs, 77)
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
			err = s.CatchUp(ctx, filter, caps, func(_ context.Context, f nostr.Filter, yield func(nostr.Event) bool) error {
				if f.Matches(local) {
					yield(local)
				}
				return nil
			}, func(_ context.Context, e nostr.Event) error { received[e.ID] = true; return nil }, func(_ context.Context, f Frontier) error { saved = f; return nil })
			if mode == "saturation" {
				if !errors.Is(err, ErrHistoryIncomplete) || saved.HistoryComplete || saved.Since != 0 || saved.Until == nil || *saved.Until != 201 || len(saved.BoundaryIDs) != 64 || received[older.ID] {
					t.Fatalf("skipped saturated second: %+v, %v", saved, err)
				}
			} else if err != nil || !saved.HistoryComplete || saved.Since != 0 || len(received) != len(events) {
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

func TestSessionNegentropyBlockedWithTrailingField(t *testing.T) {
	for _, tc := range []struct {
		name, verb string
		trailing   any
	}{
		{"numeric", "NEG-ERR", 100},
		{"non-numeric", "NEG-ERR", "ignored"},
		{"alias", "NEG-ERROR", 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := nostr.Generate()
			history := testEvent(t, key, 200, 1)
			live := testEvent(t, key, 201, 2)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := websocket.Accept(w, r, nil)
				if err != nil {
					return
				}
				defer ws.CloseNow()
				ctx := r.Context()
				var liveID string
				for _, want := range []string{"REQ", "NEG-OPEN", "NEG-CLOSE", "REQ"} {
					_, raw, err := ws.Read(ctx)
					if err != nil {
						return
					}
					var msg []json.RawMessage
					var verb, id string
					if json.Unmarshal(raw, &msg) != nil || len(msg) < 2 || json.Unmarshal(msg[0], &verb) != nil || json.Unmarshal(msg[1], &id) != nil || verb != want {
						t.Errorf("expected %s, got %s", want, raw)
						return
					}
					switch {
					case verb == "NEG-OPEN":
						err = writeTestFrame(ctx, ws, tc.verb, id, "blocked: too many records", tc.trailing)
					case verb == "REQ" && liveID == "":
						liveID = id
						err = writeTestFrame(ctx, ws, "EOSE", id)
					case verb == "REQ":
						var f nostr.Filter
						if len(msg) != 3 || json.Unmarshal(msg[2], &f) != nil || f.Limit != 64 || !slices.Equal(f.IDs, []nostr.ID{history.ID}) {
							t.Errorf("expected scoped paged REQ, got %s", raw)
							return
						}
						if err = writeTestFrame(ctx, ws, "EVENT", id, history); err == nil {
							err = writeTestFrame(ctx, ws, "EOSE", id)
						}
						if err == nil {
							err = writeTestFrame(ctx, ws, "EVENT", liveID, live)
						}
					}
					if err != nil {
						return
					}
				}
				for {
					if _, _, err := ws.Read(ctx); err != nil {
						return
					}
				}
			})
			ctx, s, _, _ := testConnect(t, handler, nil)
			sub, err := s.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{live.Kind}, Authors: []nostr.PubKey{live.PubKey}, LimitZero: true})
			if err != nil {
				t.Fatal(err)
			}
			defer sub.Close()
			if f, err := sub.Next(ctx); err != nil || f.Type != "EOSE" {
				t.Fatalf("live boundary: %+v, %v", f, err)
			}
			var received []nostr.ID
			var saved Frontier
			err = s.CatchUp(ctx, nostr.Filter{IDs: []nostr.ID{history.ID}}, Capabilities{NIPs: []int{77}},
				func(context.Context, nostr.Filter, func(nostr.Event) bool) error { return nil },
				func(_ context.Context, e nostr.Event) error { received = append(received, e.ID); return nil },
				func(_ context.Context, f Frontier) error { saved = f; return nil })
			if err != nil || !saved.HistoryComplete || !slices.Equal(received, []nostr.ID{history.ID}) {
				t.Fatalf("expected paged REQ fallback: got %v, frontier %+v, error %v", received, saved, err)
			}
			if f, err := sub.Next(ctx); err != nil || f.Type != "EVENT" || f.Event.ID != live.ID {
				t.Fatalf("live subscription after refusal: %+v, %v", f, err)
			}
			if err := s.Err(); err != nil {
				t.Fatalf("session canceled: %v", err)
			}
		})
	}
}

func TestSessionRejectsMalformedRefusal(t *testing.T) {
	for _, raw := range []string{
		`["NEG-ERR","sub"]`,
		`["NEG-ERR",1,"blocked: too many records"]`,
		`["NEG-ERR",null,"blocked: too many records"]`,
		`["NEG-ERR","sub",null]`,
		`["CLOSED","sub","blocked: too many records",100]`,
	} {
		var s Session
		if err := s.route([]byte(raw)); err == nil || err.Error() != "malformed relay refusal" {
			t.Errorf("route(%s) = %v; want malformed relay refusal", raw, err)
		}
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

func TestSessionRouteBudget(t *testing.T) {
	s := &Session{ctx: t.Context(), routes: make(map[string]chan Frame)}
	var release []func()
	for range MaxSessionRoutes {
		_, _, remove, err := s.register("req", "", 1)
		if err != nil {
			t.Fatal(err)
		}
		release = append(release, remove)
	}
	if _, _, _, err := s.register("req", "", 1); !errors.Is(err, ErrRouteCapacity) {
		t.Fatalf("route cap: %v", err)
	}
	release[0]()
	if _, _, remove, err := s.register("req", "", 1); err != nil {
		t.Fatal(err)
	} else {
		remove()
	}
}

func TestAuthResultVisibleBeforeReaderCancellation(t *testing.T) {
	s := &Session{ctx: t.Context(), authID: "auth-event", auth: &authExchange{done: make(chan struct{})}}
	const ack = `["OK","auth-event",false,"rate-limited: wait"]`
	if err := s.route([]byte(ack)); !RateLimited(err) {
		t.Fatalf("reader result %v", err)
	}
	// Deliberately do not cancel the reader: awaitAuth has to be correct as
	// soon as authDone closes, independent of cancellation scheduling.
	var refusal *Refusal
	if err := s.awaitAuth(t.Context()); !RateLimited(err) || !errors.As(err, &refusal) || refusal.Reason != "rate-limited: wait" {
		t.Fatalf("waiter lost exact AUTH result: %v", err)
	}
}

func TestFencedSignedPublicationReleasesFenceBeforeOK(t *testing.T) {
	ev := testEvent(t, nostr.Generate(), 200, 1)
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	ctx, s, _, _ := testConnect(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		if _, _, err = ws.Read(r.Context()); err != nil {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-released:
		}
		_ = writeTestFrame(r.Context(), ws, "OK", ev.ID.Hex(), true, "")
	}), nil)
	f, err := s.PublishSignedJSONFenced(ctx, raw, func(_ context.Context, write func() error) error {
		defer close(released)
		return write()
	})
	if err != nil || !f.OK {
		t.Fatalf("ACK was not delivered outside the write fence: %v", err)
	}
}

// A relay may answer and close at once. The answer was delivered, so the
// session must return it rather than the close.
func TestSessionReturnsAReplyDeliveredBeforeTheSessionEnded(t *testing.T) {
	ended := errors.New("relay closed")
	for i := 0; i < 500; i++ {
		s := &Session{}
		s.ctx, s.cancel = context.WithCancelCause(context.Background())
		ch := make(chan Frame, 1)
		ch <- Frame{Type: "OK", OK: true}
		s.cancel(ended)
		if f, err := s.next(context.Background(), ch); err != nil || !f.OK {
			t.Fatalf("round %d: next = %+v, %v; want the delivered reply", i, f, err)
		}
		if _, err := s.next(context.Background(), ch); !errors.Is(err, ended) {
			t.Fatalf("round %d: next after the reply = %v; want the session's end", i, err)
		}
	}
}
