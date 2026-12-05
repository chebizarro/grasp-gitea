package graspci

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestActWorkerPersistsSignedJobAtCompletion(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coord, actor := nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(coord.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	const raw = `on: push
jobs:
  build:
    runs-on: linux
    steps:
      - run: exit 0
  test:
    runs-on: linux
    needs: build
    steps:
      - run: exit 0
`
	const relay = "wss://repo.example/"
	r := store.ParityCIRun{RunID: strings.Repeat("a", 64), ClaimKey: "claim", Coordinate: "30617:" + coord.Public().Hex() + ":repo", TriggerID: strings.Repeat("b", 64), Commit: strings.Repeat("a", 40), WorkflowPath: ".grasp/act/workflows/test.yml", WorkflowSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Family: "act", Backend: "act-local"}
	common := nostr.Tags{{"a", r.Coordinate}, {"c", r.Commit}, {"w", r.WorkflowPath, r.WorkflowSHA256}, {"o", "push"}, {"r", "refs/heads/main"}}
	bind, err := json.Marshal(NixPlanBinding{Version: 1, Common: common, ResultRelays: []string{relay}})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(ActPlanDocument{SchemaVersion: 1, Source: []byte(raw), Event: "push"})
	if err != nil {
		t.Fatal(err)
	}
	r.Binding, r.Plan = string(bind), string(spec)
	w := &ActWorker{Ledger: ledger, Publisher: NixWorkflowPublisher{Key: coord.Public(), Sign: func(e *nostr.Event) error { return e.Sign(coord) }}, ActKey: actor.Public(), SignAct: func(e *nostr.Event) error { return e.Sign(actor) }, Lane: func(string) (config.ActExecutorLane, bool) {
		return config.ActExecutorLane{Isolation: "container", Resources: config.ActExecutorResources{ScratchMiB: 32}}, true
	}, Source: func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error) {
		return []byte("fixture archive"), nil
	}, Authorize: func(context.Context, NixPlanBinding) (ActAuthorization, error) {
		return ActAuthorization{Allowed: true, ConfirmedMaintainer: true}, nil
	}}
	w.Run = func(ctx context.Context, _ config.ActExecutorLane, id, event string, cell workflow.ActCell, _ []byte) (ActInvocationEvidence, error) {
		receipts, err := ledger.ActJobReceipts(ctx, r.RunID)
		if err != nil {
			t.Fatal(err)
		}
		if id == "test" && (len(receipts) != 1 || receipts[0].Job != "build") {
			t.Fatalf("dependent launched before prerequisite receipt: %+v", receipts)
		}
		return ActInvocationEvidence{Job: id, Matrix: cell.Matrix, Conclusion: "success"}, nil
	}
	queued, err := w.PrepareQueued(t.Context(), Trigger{}, WorkflowIntent{Backend: r.Backend, Binding: bind}, r.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if won, err := ledger.QueueActWithGraph(t.Context(), r, queued, nil, []string{"build", "test"}, []store.CIPlanEdge{{Job: "test", Name: "build", PrerequisiteJob: "build"}}); err != nil || !won {
		t.Fatalf("queue: %t %v", won, err)
	}
	if won, err := DriveQueued(t.Context(), ledger, r.RunID, "fixture", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, w); err != nil || !won {
		t.Fatalf("execute: %t %v", won, err)
	}
	receipts, err := ledger.ActJobReceipts(t.Context(), r.RunID)
	if err != nil || len(receipts) != 2 {
		t.Fatalf("terminal receipts: %+v %v", receipts, err)
	}
	for _, receipt := range receipts {
		var ev nostr.Event
		if err := json.Unmarshal(receipt.Raw, &ev); err != nil {
			t.Fatal(err)
		}
		b, err := wire.ParseJobBinding(&ev, nil, nostr.Now())
		if err != nil || ev.PubKey != actor.Public() || b.WorkflowSHA256 != r.WorkflowSHA256 || b.AllocID != "" || b.RunID != r.RunID {
			t.Fatalf("job binding: %+v %v", b, err)
		}
	}
	if end, ok, err := ledger.Run(t.Context(), r.RunID); err != nil || !ok || end.State != "concluded" {
		t.Fatalf("run not concluded: %+v %t %v", end, ok, err)
	}
}
