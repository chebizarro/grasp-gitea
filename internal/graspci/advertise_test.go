package graspci

import (
	"context"
	"encoding/json"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIWithdrawalDestinationPolicy(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	ledger, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	p := Publisher{PublicKey: key.Public(), Queue: ledger, Sign: func(ev *nostr.Event) error { return ev.Sign(key) }}
	now := time.Unix(1000, 0)
	coord := "30617:" + nostr.Generate().Public().Hex() + ":repo"
	own, peer := "wss://local.example/", "wss://peer.example/"
	for _, active := range []bool{false, true} {
		ev, err := p.WithdrawRepository(ctx, now, coord, "", own, active, []string{own, peer})
		if err != nil {
			t.Fatal(err)
		}
		due, err := ledger.DueRelayDeliveries(ctx, 8)
		if err != nil {
			t.Fatal(err)
		}
		want := 1
		if active {
			want = 2
		}
		if len(due) != want {
			t.Fatalf("lifecycle=%t: got %d deliveries, want %d", active, len(due), want)
		}
		for _, d := range due {
			if !active && d.Destination != peer {
				t.Fatal("withdrawal must not depend on non-enforcing local relay")
			}
			var received nostr.Event
			if err := json.Unmarshal(d.Payload, &received); err != nil || received.ID != ev.ID || !received.CheckID() || !received.VerifySignature() || received.Kind != 5 || len(received.Tags[0]) != 2 || received.Tags[0][1] != "39844:"+key.Public().Hex()+":"+coord {
				t.Fatalf("invalid signed withdrawal: %+v %v", received, err)
			}
			if ok, err := ledger.AckRelayDelivery(ctx, d); err != nil || !ok {
				t.Fatalf("record ACK: %v %v", ok, err)
			}
		}
		now = now.Add(time.Second)
	}
}

func TestCIRepositoryStatusWaitsForEOSE(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key, owner := nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}.String()
	ctrl := nostr.Event{Kind: 9843, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", coord}, {"p", key.Public().Hex()}}}
	if err := ctrl.Sign(owner); err != nil {
		t.Fatal(err)
	}
	req := make(chan struct{}, 1)
	eose := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_, raw, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var f []json.RawMessage
		if json.Unmarshal(raw, &f) != nil || len(f) != 3 || string(f[0]) != `"REQ"` {
			t.Error("missing scoped REQ")
			return
		}
		var sub string
		if json.Unmarshal(f[1], &sub) != nil {
			return
		}
		send := func(elements ...any) error {
			raw, err := json.Marshal(elements)
			if err != nil {
				return err
			}
			return conn.Write(r.Context(), websocket.MessageText, raw)
		}
		if err := send("EVENT", sub, ctrl); err != nil {
			t.Error(err)
			return
		}
		req <- struct{}{}
		select {
		case <-eose:
		case <-ctx.Done():
			return
		}
		if err := send("EOSE", sub); err != nil {
			t.Error(err)
			return
		}
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
	}))
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http")
	client, err := relay.NewClientForEndpoint(endpoint, http.DefaultTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	session, err := client.Connect(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	c := &Coordinator{PublicKey: key.Public(), Ledger: ledger, ResolveScope: func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error) {
		return Scope{Eligible: true}, nil
	}}
	p := Publisher{PublicKey: key.Public(), Queue: ledger, Sign: func(ev *nostr.Event) error { return ev.Sign(key) }}
	result := make(chan error, 1)
	go func() {
		_, err := p.AdvertiseRepository(ctx, c, session, time.Now(), coord, endpoint, nil, nil, []string{endpoint})
		result <- err
	}()
	select {
	case <-req:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if due, err := ledger.DueRelayDeliveries(ctx, 8); err != nil || len(due) != 0 {
		t.Fatalf("status queued before EOSE: %d %v", len(due), err)
	}
	close(eose)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if due, err := ledger.DueRelayDeliveries(ctx, 8); err != nil || len(due) != 1 {
		t.Fatalf("status missing after EOSE: %d %v", len(due), err)
	}
	if got, ok, err := StandingRequest(ctx, ledger, coord, map[string]bool{owner.Public().Hex(): true}, nil); err != nil || !ok || got.EventID != ctrl.ID.Hex() {
		t.Fatalf("retained control missing: %t %v", ok, err)
	}
}
