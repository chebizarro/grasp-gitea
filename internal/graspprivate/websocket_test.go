package graspprivate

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
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestGateAuthenticationAndRevocation(t *testing.T) {
	owner := nostr.Generate()
	peer := nostr.Generate()
	members := NewMembers([]string{owner.Public().Hex()})
	other := "wss://private.example/"
	members.SetReferences(map[string]int{other: 2})
	members.Observe(other, relay.Capabilities{PubKey: peer.Public().Hex(), Profiles: []string{"GRASP-08"}})
	endpoint := "wss://service.example/"
	joined := make(chan nostr.PubKey, 8)
	downstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		joined <- Identity(r)
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		if _, _, err := ws.Read(r.Context()); err == nil {
			_ = writeFrame(r.Context(), ws, "EOSE", "live")
		}
		<-ws.CloseRead(r.Context()).Done()
	})
	g := Gate{Members: members, Endpoint: endpoint, Lifetime: t.Context(), Relay: downstream}
	srv := httptest.NewServer(g)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	dial := func() *websocket.Conn {
		t.Helper()
		ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ws.CloseNow() })
		return ws
	}
	read := func(ws *websocket.Conn) []any {
		t.Helper()
		_, raw, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var cmd []any
		if err := json.Unmarshal(raw, &cmd); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	send := func(ws *websocket.Conn, fields ...any) {
		t.Helper()
		if err := writeFrame(ctx, ws, fields...); err != nil {
			t.Fatal(err)
		}
	}
	auth := func(ws *websocket.Conn, key nostr.SecretKey, challenge, target string) {
		t.Helper()
		ev := nostr.Event{CreatedAt: nostr.Now(), Kind: 22242, Tags: nostr.Tags{{"challenge", challenge}, {"relay", target}}}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		send(ws, "AUTH", ev)
	}
	ws := dial()
	challenge := read(ws)[1].(string)
	for _, request := range [][]any{{"REQ", "x", map[string]any{}}, {"COUNT", "x", map[string]any{}}, {"NEG-OPEN", "x", map[string]any{}, "00"}, {"EVENT", map[string]string{"id": "x"}}} {
		send(ws, request...)
		frame := read(ws)
		if frame[1] != "x" || !strings.HasPrefix(frame[len(frame)-1].(string), "auth-required:") {
			t.Fatalf("unguarded %v: %v", request[0], frame)
		}
	}
	select {
	case <-joined:
		t.Fatal("anonymous client reached relay")
	default:
	}
	auth(ws, peer, challenge, endpoint)
	if got := read(ws); got[2] != true {
		t.Fatal(got)
	}
	send(ws, "REQ", "live", map[string]any{})
	if got := read(ws); got[0] != "EOSE" {
		t.Fatal(got)
	}
	if pk := <-joined; pk != peer.Public() {
		t.Fatalf("wrong transport identity: %s", pk.Hex())
	}
	members.SetReferences(map[string]int{other: 1})
	if !members.Contains(peer.Public()) {
		t.Fatal("one reference still exists")
	}
	members.SetReferences(nil)
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("revoked socket did not close: %v", err)
	}
	outsider := dial()
	auth(outsider, peer, read(outsider)[1].(string), endpoint)
	if got := read(outsider); got[2] != false || !strings.HasPrefix(got[3].(string), "restricted:") {
		t.Fatal(got)
	}
	if _, _, err := outsider.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("non-member socket did not close: %v", err)
	}
	invalid := dial()
	c := read(invalid)[1].(string)
	for range 3 {
		auth(invalid, owner, c, "wss://wrong.example/")
		if got := read(invalid); got[2] != false || !strings.HasPrefix(got[3].(string), "invalid:") {
			t.Fatal(got)
		}
	}
	if _, _, err := invalid.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("socket survived three invalid attempts: %v", err)
	}
}
