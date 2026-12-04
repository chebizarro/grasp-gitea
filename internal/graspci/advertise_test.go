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

func TestCIActingStatusRequiresReadinessAndWithdraws(t *testing.T) {
	ctx := t.Context()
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
	c := &Coordinator{PublicKey: key.Public()}
	acting := &RepositoryStatusController{Publisher: Publisher{PublicKey: key.Public(), Queue: ledger, Sign: func(ev *nostr.Event) error { return ev.Sign(key) }}, Coordinator: c}
	coord := "30617:" + key.Public().Hex() + ":repo"
	endpoint := "wss://repo.example/"
	start := func() error { return acting.StartActing(ctx, time.Now(), coord, nil, nil, []string{endpoint}) }
	if err := start(); err == nil {
		t.Fatal("acting status published before control EOSE")
	}
	var lost error
	c.ReadinessChanged = func(coordinate string, ready bool) {
		if !ready {
			lost = acting.StopActing(ctx, time.Now(), coordinate)
		}
	}
	c.RepositoryRelayReady(coord, endpoint, true)
	if err := start(); err != nil {
		t.Fatal(err)
	}
	c.RepositoryRelayReady(coord, endpoint, false)
	if lost != nil {
		t.Fatal(lost)
	}
	due, err := ledger.DueRelayDeliveries(ctx, 8)
	if err != nil || len(due) != 2 {
		t.Fatalf("acting and withdrawal delivery count: %d %v", len(due), err)
	}
	var deletion, status nostr.Event
	for _, d := range due {
		var ev nostr.Event
		if err := json.Unmarshal(d.Payload, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Kind == 5 {
			deletion = ev
		} else {
			status = ev
		}
	}
	if deletion.Kind != 5 || status.Kind != 39844 || deletion.Tags.Find("e")[1] != status.ID.Hex() {
		t.Fatal("readiness loss did not withdraw last status")
	}
}
