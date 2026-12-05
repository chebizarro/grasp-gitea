package graspprivate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/negserver"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

// In private mode NEG-OPEN needs NIP-42 authentication exactly like REQ, and
// authenticated NIP-77 traffic is answered by the gate, never forwarded.
func TestGateNegentropyRequiresAuthentication(t *testing.T) {
	member := nostr.Generate()
	endpoint := "wss://service.example/"
	members := NewMembers([]string{member.Public().Hex()})
	stored := nostr.Event{ID: nostr.ID{1}, CreatedAt: 10, Kind: 1}
	var snapshots atomic.Int32
	neg := negserver.New(negserver.DefaultLimits(), func(_ context.Context, _ nostr.Filter, _ int, visit func(nostr.Event) bool) error {
		snapshots.Add(1)
		visit(stored)
		return nil
	}, nil)
	forwarded := make(chan string, 8)
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			forwarded <- string(raw)
			_ = writeFrame(r.Context(), ws, "EOSE", "live")
		}
	})
	srv := httptest.NewServer(Gate{Members: members, Endpoint: endpoint, Lifetime: t.Context(), Relay: downstream, Negentropy: neg})
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	read := func() []any {
		t.Helper()
		_, raw, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var frame []any
		if err := json.Unmarshal(raw, &frame); err != nil {
			t.Fatal(err)
		}
		return frame
	}
	send := func(fields ...any) {
		t.Helper()
		if err := writeFrame(ctx, ws, fields...); err != nil {
			t.Fatal(err)
		}
	}
	challenge := read()[1].(string)
	empty := vector.New()
	empty.Seal()
	start := negentropy.New(empty, 0, false, false).Start()

	send("NEG-OPEN", "early", map[string]any{"kinds": []int{1}}, start)
	if got := read(); got[0] != "NEG-ERR" || got[1] != "early" || !strings.HasPrefix(got[2].(string), "auth-required:") {
		t.Fatalf("unauthenticated NEG-OPEN: %v", got)
	}
	if snapshots.Load() != 0 {
		t.Fatal("an unauthenticated NEG-OPEN read the store")
	}

	auth := nostr.Event{CreatedAt: nostr.Now(), Kind: 22242, Tags: nostr.Tags{{"challenge", challenge}, {"relay", endpoint}}}
	if err := auth.Sign(member); err != nil {
		t.Fatal(err)
	}
	send("AUTH", auth)
	if got := read(); got[2] != true {
		t.Fatal(got)
	}
	send("NEG-OPEN", "sync", map[string]any{"kinds": []int{1}}, start)
	got := read()
	if got[0] != "NEG-MSG" || got[1] != "sync" || !strings.Contains(got[2].(string), stored.ID.Hex()) {
		t.Fatalf("authenticated NEG-OPEN: %v", got)
	}
	send("NEG-MSG", "sync", "6100")
	if got := read(); got[0] != "NEG-ERR" || !strings.HasPrefix(got[2].(string), "invalid:") {
		t.Fatalf("malformed NEG-MSG: %v", got)
	}
	// Ordinary traffic still flows to the relay, and NIP-77 never did.
	send("REQ", "live", map[string]any{})
	if got := read(); got[0] != "EOSE" {
		t.Fatal(got)
	}
	if frame := <-forwarded; !strings.HasPrefix(frame, `["REQ"`) {
		t.Fatalf("relay received %s", frame)
	}
	if snapshots.Load() != 1 {
		t.Fatalf("snapshots %d", snapshots.Load())
	}
}

type privateNeg struct {
	t        *testing.T
	ctx      context.Context
	srv      *httptest.Server
	endpoint string
}

func (p privateNeg) connect(key nostr.SecretKey) (*websocket.Conn, func(...any) []any) {
	p.t.Helper()
	ws, _, err := websocket.Dial(p.ctx, "ws"+strings.TrimPrefix(p.srv.URL, "http"), nil)
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(func() { ws.CloseNow() })
	read := func() []any {
		_, raw, err := ws.Read(p.ctx)
		if err != nil {
			p.t.Fatal(err)
		}
		var f []any
		_ = json.Unmarshal(raw, &f)
		return f
	}
	exchange := func(frame ...any) []any {
		if err := writeFrame(p.ctx, ws, frame...); err != nil {
			p.t.Fatal(err)
		}
		return read()
	}
	challenge := read()[1].(string)
	auth := nostr.Event{CreatedAt: nostr.Now(), Kind: 22242, Tags: nostr.Tags{{"challenge", challenge}, {"relay", p.endpoint}}}
	if err := auth.Sign(key); err != nil {
		p.t.Fatal(err)
	}
	if got := exchange("AUTH", auth); got[2] != true {
		p.t.Fatal(got)
	}
	return ws, exchange
}

func newPrivateNeg(t *testing.T, members *Members, neg *negserver.Server, policy negserver.Authorize) privateNeg {
	endpoint := "wss://service.example/"
	relay := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err == nil {
			defer ws.CloseNow()
			<-ws.CloseRead(r.Context()).Done()
		}
	})
	srv := httptest.NewServer(Gate{Members: members, Endpoint: endpoint, Lifetime: t.Context(), Relay: relay, Negentropy: neg, NegentropyPolicy: policy})
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(cancel)
	return privateNeg{t: t, ctx: ctx, srv: srv, endpoint: endpoint}
}

func startMsg() string {
	v := vector.New()
	v.Seal()
	return negentropy.New(v, 0, false, false).Start()
}

// Finding 4: the relay request policy applies to private NEG-OPEN, and
// finding 1: sessions are capped per member across connections.
func TestGateNegentropyPolicyAndMemberCap(t *testing.T) {
	member := nostr.Generate()
	limits := negserver.DefaultLimits()
	limits.MaxSessionsPerConn, limits.MaxSessionsPerClient = 1, 1
	neg := negserver.New(limits, func(context.Context, nostr.Filter, int, func(nostr.Event) bool) error { return nil }, nil)
	policy := func(_ context.Context, f nostr.Filter) (string, bool) {
		return "restricted: kind 9 is private to its authors", !slices.Contains(f.Kinds, 9)
	}
	p := newPrivateNeg(t, NewMembers([]string{member.Public().Hex()}), neg, policy)
	_, first := p.connect(member)
	if got := first("NEG-OPEN", "p", map[string]any{"kinds": []int{9}}, startMsg()); got[0] != "NEG-ERR" || got[2] != "restricted: kind 9 is private to its authors" {
		t.Fatalf("policy not applied: %v", got)
	}
	if got := first("NEG-OPEN", "a", map[string]any{"kinds": []int{1}}, startMsg()); got[0] != "NEG-MSG" {
		t.Fatal(got)
	}
	_, second := p.connect(member)
	if got := second("NEG-OPEN", "a", map[string]any{"kinds": []int{1}}, startMsg()); got[0] != "NEG-ERR" || !strings.Contains(got[2].(string), "per client") {
		t.Fatalf("member cap: %v", got)
	}
}

// Revoking membership closes the member's socket and its open negentropy
// session, releasing the session's lease before the client sees the close.
func TestGateRevocationClosesNegentropySession(t *testing.T) {
	owner, peer := nostr.Generate(), nostr.Generate()
	members := NewMembers([]string{owner.Public().Hex()})
	other := "wss://private.example/"
	members.SetReferences(map[string]int{other: 1})
	members.Observe(other, relay.Capabilities{PubKey: peer.Public().Hex(), Profiles: []string{"GRASP-08"}})
	neg := negserver.New(negserver.DefaultLimits(), func(_ context.Context, _ nostr.Filter, _ int, visit func(nostr.Event) bool) error {
		visit(nostr.Event{ID: nostr.ID{9}, CreatedAt: 5})
		return nil
	}, nil)
	p := newPrivateNeg(t, members, neg, nil)
	ws, exchange := p.connect(peer)
	if got := exchange("NEG-OPEN", "s", map[string]any{"kinds": []int{1}}, startMsg()); got[0] != "NEG-MSG" {
		t.Fatal(got)
	}
	if neg.Sessions() != 1 {
		t.Fatalf("sessions %d", neg.Sessions())
	}
	members.SetReferences(nil)
	if _, _, err := ws.Read(p.ctx); err == nil || p.ctx.Err() != nil {
		t.Fatalf("revoked socket did not close: %v", err)
	}
	if neg.Sessions() != 0 {
		t.Fatalf("revoked member still holds %d negentropy sessions", neg.Sessions())
	}
}
