package graspci

import (
	"context"
	"encoding/json"
	"path/filepath"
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
