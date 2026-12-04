package graspci

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type testBackend func(context.Context, store.ParityCIRunSnapshot, store.ParityCILease) (ExecutionResult, error)

func (f testBackend) Execute(ctx context.Context, r store.ParityCIRunSnapshot, l store.ParityCILease) (ExecutionResult, error) {
	return f(ctx, r, l)
}

func TestCITestBackendLaunchOnce(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	a, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	b, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	run := store.ParityCIRun{RunID: strings.Repeat("a", 64), ClaimKey: "test"}
	if _, err := a.Queue(ctx, run, nil); err != nil {
		t.Fatal(err)
	}
	ev := nostr.Event{Kind: 9842, CreatedAt: nostr.Now(), Tags: nostr.Tags{
		{"a", "30617:" + key.Public().Hex() + ":repo"}, {"c", strings.Repeat("b", 40)}, {"w", "workflow.yml", strings.Repeat("c", 64)}, {"o", "push"}, {"r", "refs/heads/main"}, {"r", run.RunID}, {"conclusion", "success"},
	}}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	var launched atomic.Int32
	backend := testBackend(func(context.Context, store.ParityCIRunSnapshot, store.ParityCILease) (ExecutionResult, error) {
		launched.Add(1)
		return ExecutionResult{Conclusion: "success", Signed: []store.ParityCIPublish{{EventID: ev.ID.Hex(), Destination: "wss://repo.example/", Payload: raw}}}, nil
	})
	errs := make(chan error, 2)
	for _, ledger := range []*store.ParityCILedger{a, b} {
		go func() {
			_, err := DriveQueued(ctx, ledger, run.RunID, "ci", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, backend)
			errs <- err
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	got, found, err := a.Run(ctx, run.RunID)
	if err != nil || !found || got.State != "concluded" || launched.Load() != 1 {
		t.Fatalf("run %s launch count %d error %v", got.State, launched.Load(), err)
	}
}
