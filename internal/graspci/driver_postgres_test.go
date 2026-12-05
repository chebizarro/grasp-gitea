package graspci

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// TestCITwoCoordinatorPostgres races the real coordinator intake and test
// backend boundary using independent database handles to the shared ledger.
func TestCITwoCoordinatorPostgres(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	ctx := t.Context()
	schema := fmt.Sprintf("ci_intake_%d_%d", os.Getpid(), time.Now().UnixNano())
	first, err := store.OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer first.Close()
		if err := first.DropSchema(context.Background(), schema); err != nil {
			t.Error(err)
		}
	})
	second, err := store.OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	key, owner := nostr.Generate(), nostr.Generate()
	a, err := first.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "test"}
	commit := strings.Repeat("a", 40)
	workflow, digest := ".grasp/act/workflows/test.yml", strings.Repeat("b", 64)
	trigger := nostr.Event{Kind: 30618, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", coord.RepoID}, {"refs/heads/main", commit}}}
	if err := trigger.Sign(owner); err != nil {
		t.Fatal(err)
	}
	common := nostr.Tags{{"a", coord.String()}, {"c", commit}, {"w", workflow, digest}, {"o", "push"}, {"r", "refs/heads/main"}}
	ids := make(chan string, 2)
	errs := make(chan error, 2)
	start := make(chan struct{})
	for _, l := range []*store.ParityCILedger{a, b} {
		coordinator := Coordinator{PublicKey: key.Public(), Ledger: l, ResolveScope: func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error) {
			return Scope{Eligible: true, Maintainers: map[string]bool{owner.Public().Hex(): true}}, nil
		}, Plan: func(context.Context, Trigger) ([]WorkflowIntent, error) {
			return []WorkflowIntent{{Commit: commit, Path: workflow, SHA256: digest, Family: "act", Backend: "test", Binding: json.RawMessage(`{"schema_version":1}`), Plan: json.RawMessage(`{"schema_version":1}`)}}, nil
		}, PrepareQueued: func(_ context.Context, _ Trigger, _ WorkflowIntent, id string) ([]store.ParityCIPublish, error) {
			ids <- id
			ev := nostr.Event{Kind: wire.WorkflowProgress, CreatedAt: trigger.CreatedAt, Tags: append(append(nostr.Tags(nil), common...), nostr.Tag{"d", id}, nostr.Tag{"status", "queued"}, expires(trigger.CreatedAt.Time(), 30*time.Minute))}
			if err := ev.Sign(key); err != nil {
				return nil, err
			}
			if _, err := wire.ParseWorkflow(&ev, ev.CreatedAt); err != nil {
				return nil, err
			}
			raw, err := json.Marshal(ev)
			return []store.ParityCIPublish{{EventID: ev.ID.Hex(), Destination: "wss://repo.example/", Payload: raw}}, err
		}}
		go func() {
			<-start
			errs <- coordinator.HandleAccepted(ctx, trigger, coord, Provenance{Relay: "wss://repo.example/"})
		}()
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	id := <-ids
	if other := <-ids; other != id {
		t.Fatalf("coordinators admitted different run IDs: %s %s", id, other)
	}
	var launched atomic.Int32
	backend := testBackend(func(context.Context, store.ParityCIRunSnapshot, store.ParityCILease) (ExecutionResult, error) {
		launched.Add(1)
		ev := nostr.Event{Kind: wire.WorkflowResult, CreatedAt: nostr.Now(), Tags: append(append(nostr.Tags(nil), common...), nostr.Tag{"r", id}, nostr.Tag{"conclusion", "success"})}
		if err := ev.Sign(key); err != nil {
			return ExecutionResult{}, err
		}
		if _, err := wire.ParseWorkflow(&ev, ev.CreatedAt); err != nil {
			return ExecutionResult{}, err
		}
		raw, err := json.Marshal(ev)
		return ExecutionResult{Conclusion: "success", Signed: []store.ParityCIPublish{{EventID: ev.ID.Hex(), Destination: "wss://repo.example/", Payload: raw}}}, err
	})
	start = make(chan struct{})
	for _, l := range []*store.ParityCILedger{a, b} {
		go func() {
			<-start
			_, err := DriveQueued(ctx, l, id, "ci", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, backend)
			errs <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if launched.Load() != 1 {
		t.Fatalf("shared ledger launched %d executions", launched.Load())
	}
	r, ok, err := b.Run(ctx, id)
	if err != nil || !ok || r.State != "concluded" {
		t.Fatalf("terminal run: %s %t %v", r.State, ok, err)
	}
	dues, err := b.DueCIStatuses(ctx, 8)
	if err != nil || len(dues) != 2 {
		t.Fatalf("transactional status intents: %d %v", len(dues), err)
	}
	recorder := new(statusRecorder)
	for _, d := range dues {
		if err := deliverGiteaStatus(ctx, b, recorder, func(context.Context, string) (string, string, error) { return "owner", "repo", nil }, d); err != nil {
			t.Fatal(err)
		}
	}
	if len(recorder.sent) != 1 || recorder.sent[0].State != "success" {
		t.Fatalf("Gitea projection: %+v", recorder.sent)
	}

}
