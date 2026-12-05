package graspprivate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/negserver"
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
	})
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
