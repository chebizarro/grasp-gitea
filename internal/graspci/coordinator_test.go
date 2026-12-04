package graspci

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIControlCancellationPreservesOwner(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coordinator, maintainer, outsider := nostr.Generate(), nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(coordinator.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	repo := nostrauthz.RepositoryCoordinate{OwnerPubkey: maintainer.Public().Hex(), RepoID: "repo"}
	run := strings.Repeat("a", 64)
	if _, err := ledger.Queue(ctx, store.ParityCIRun{RunID: run, ClaimKey: "test", Coordinate: repo.String(), Binding: `{"schema_version":1}`}, nil); err != nil {
		t.Fatal(err)
	}
	lease, ok, err := ledger.Claim(ctx, run, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	c := Coordinator{PublicKey: coordinator.Public(), Ledger: ledger, ResolveScope: func(_ context.Context, coord nostrauthz.RepositoryCoordinate) (Scope, error) {
		return Scope{Eligible: coord == repo, Maintainers: map[string]bool{maintainer.Public().Hex(): true}}, nil
	}}
	send := func(key nostr.SecretKey, kind nostr.Kind, ts nostr.Timestamp) {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: ts, Tags: nostr.Tags{{"a", repo.String()}, {"p", coordinator.Public().Hex()}, {"r", run}}}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		if err := c.HandleControl(ctx, ev, "wss://repo.example/"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int, revision int64) {
		t.Helper()
		current, state, binding, ok, err := ledger.RefreshLease(ctx, lease)
		if err != nil || !ok || current.Revision != revision || current.Fence != lease.Fence {
			t.Fatalf("owner refresh: %+v %s %t %v", current, state, ok, err)
		}
		var doc struct {
			Kind int `json:"cancel_kind"`
		}
		if json.Unmarshal([]byte(binding), &doc) != nil || doc.Kind != want {
			t.Fatalf("cancel mode %d, want %d", doc.Kind, want)
		}
		lease = current
	}
	send(outsider, wire.WorkflowForce, 1)
	check(0, 1)
	send(maintainer, wire.WorkflowCancel, 2)
	check(9846, 2)
	send(maintainer, wire.WorkflowForce, 3)
	check(9848, 3)
	send(maintainer, wire.WorkflowCancel, 4)
	check(9848, 3)
	if updated, err := ledger.Conclude(ctx, lease, "cancelled", nil); err != nil || !updated {
		t.Fatalf("conclude after cleanup: %v %v", updated, err)
	}
}
