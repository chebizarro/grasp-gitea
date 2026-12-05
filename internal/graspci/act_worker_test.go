package graspci

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestActHandoffRechecksIsolationAndFrozenRequest(t *testing.T) {
	frozen := ActAuthorization{Allowed: true, ConfirmedMaintainer: true, Request: &store.ParityCIControl{EventID: "frozen"}}
	current := ActAuthorization{Allowed: true, ConfirmedMaintainer: false, Request: frozen.Request}
	container := config.ActExecutorLane{Isolation: "container"}
	hardware := config.ActExecutorLane{Isolation: "hardware-vm"}
	if actHandoffAllowed(true, false, container, frozen, current) {
		t.Fatal("lost maintainer confirmation still permitted PR in container lane")
	}
	if !actHandoffAllowed(true, false, hardware, frozen, current) {
		t.Fatal("ordinary PR was not eligible on hardware lane")
	}
	replay := frozen
	replay.ContributorPR = true
	if actHandoffAllowed(true, false, container, frozen, replay) {
		t.Fatal("maintainer replay elevated a contributor PR")
	}
	if actHandoffAllowed(true, true, hardware, frozen, frozen) {
		t.Fatal("PR released secrets")
	}
	current = frozen
	current.Request = &store.ParityCIControl{EventID: "replacement"}
	if actHandoffAllowed(false, false, container, frozen, current) {
		t.Fatal("replacement request authorized an earlier frozen handoff")
	}
}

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
	var tick atomic.Int64
	tick.Store(int64(nostr.Now() - 30))
	w := &ActWorker{Ledger: ledger, Publisher: NixWorkflowPublisher{Key: coord.Public(), Sign: func(e *nostr.Event) error { return e.Sign(coord) }, Now: func() nostr.Timestamp { return nostr.Timestamp(tick.Add(1)) }}, ActKey: actor.Public(), SignAct: func(e *nostr.Event) error { return e.Sign(actor) }, Lane: func(string) (config.ActExecutorLane, bool) {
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
		if id == "test" {
			if len(receipts) != 1 || receipts[0].Job != "build" {
				t.Fatalf("dependent launched before prerequisite receipt: %+v", receipts)
			}
			data, err := ledger.DueRelayDeliveries(ctx, 16)
			if err != nil {
				t.Fatal(err)
			}
			quoted := false
			for _, delivery := range data {
				var ev nostr.Event
				if json.Unmarshal(delivery.Payload, &ev) != nil || ev.Kind != wire.WorkflowProgress {
					continue
				}
				for _, tag := range ev.Tags {
					if len(tag) > 4 && tag[0] == "q" && tag[1] == receipts[0].EventID && tag[4] == "build" {
						quoted = true
					}
				}
			}
			if !quoted {
				t.Fatal("job receipt missing from live workflow progress")
			}
		}
		return ActInvocationEvidence{Job: id, Matrix: cell.Matrix, Conclusion: "success"}, nil
	}
	queued, err := w.PrepareQueued(t.Context(), Trigger{}, WorkflowIntent{Backend: r.Backend, Binding: bind, Plan: spec}, r.RunID)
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

	t.Run("signed-not-started-restart-refusal", func(t *testing.T) {
		ctx := t.Context()
		due, err := ledger.DueRelayDeliveries(ctx, 16)
		if err != nil {
			t.Fatal(err)
		}
		var source nostr.Event
		for _, delivery := range due {
			var ev nostr.Event
			if json.Unmarshal(delivery.Payload, &ev) == nil && ev.Kind == wire.WorkflowResult {
				source = ev
			}
		}
		if source.ID == (nostr.ID{}) {
			t.Fatal("source workflow result not retained")
		}
		manual := nostr.Event{Kind: wire.ManualTrigger, CreatedAt: nostr.Now()}
		if err := manual.Sign(coord); err != nil {
			t.Fatal(err)
		}
		manualCommon := slices.Clone(common)
		manualCommon[3] = nostr.Tag{"o", "manual"}
		b := NixPlanBinding{Version: 1, Common: manualCommon, ResultRelays: []string{relay}, Trigger: Trigger{Event: manual, Provenance: Provenance{Relay: relay}, Manual: &wire.Control{RestartJob: "test", RestartResult: source.ID.Hex()}}}
		binding, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		refusal, err := json.Marshal(ActPlanDocument{SchemaVersion: 1, Source: []byte(raw), Event: "push", RefusedRestart: true})
		if err != nil {
			t.Fatal(err)
		}
		r.RunID, r.ClaimKey, r.Binding, r.Plan = strings.Repeat("d", 64), "restart-refusal", string(binding), string(refusal)
		pub, err := w.PrepareQueued(ctx, b.Trigger, WorkflowIntent{Backend: r.Backend, Binding: binding, Plan: refusal}, r.RunID)
		if err != nil || len(pub) != 0 {
			t.Fatalf("refusal queued an execution: %v %v", pub, err)
		}
		if ok, err := ledger.QueueActWithGraph(ctx, r, pub, nil, []string{"test"}, nil); err != nil || !ok {
			t.Fatalf("queue diagnostic: %t %v", ok, err)
		}
		w.Source = func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error) {
			t.Fatal("restart refusal materialized source")
			return nil, nil
		}
		w.Run = func(context.Context, config.ActExecutorLane, string, string, workflow.ActCell, []byte) (ActInvocationEvidence, error) {
			t.Fatal("restart refusal launched a job")
			return ActInvocationEvidence{}, nil
		}
		if ok, err := DriveQueued(ctx, ledger, r.RunID, "fixture", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, w); err != nil || !ok {
			t.Fatalf("publish refusal: %t %v", ok, err)
		}
		receipts, err := ledger.ActJobReceipts(ctx, r.RunID)
		if err != nil || len(receipts) != 1 || receipts[0].Job != "test" {
			t.Fatalf("refusal receipts: %v %v", receipts, err)
		}
		var diagnostic nostr.Event
		if err := json.Unmarshal(receipts[0].Raw, &diagnostic); err != nil {
			t.Fatal(err)
		}
		bindingJob, err := wire.ParseJobBinding(&diagnostic, nil, nostr.Now())
		if err != nil || bindingJob.Conclusion != "startup_failure" || bindingJob.AllocID != "" || diagnostic.PubKey != coord.Public() || diagnostic.Content == "" || !slices.ContainsFunc(diagnostic.Tags, func(tag nostr.Tag) bool { return slices.Equal(tag, nostr.Tag{"exec-termination", "not_started"}) }) {
			t.Fatalf("invalid signed restart diagnostic: %+v %v", diagnostic, err)
		}
		due, err = ledger.DueRelayDeliveries(ctx, 16)
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, delivery := range due {
			var ev nostr.Event
			if json.Unmarshal(delivery.Payload, &ev) != nil || ev.Kind != wire.WorkflowResult {
				continue
			}
			result, err := wire.ParseWorkflow(&ev, nostr.Now())
			if err != nil || result.RunID != r.RunID {
				continue
			}
			found = result.Conclusion == "startup_failure" && slices.ContainsFunc(ev.Tags, func(tag nostr.Tag) bool { return slices.Equal(tag, nostr.Tag{"U", source.ID.Hex(), "test"}) }) && slices.ContainsFunc(ev.Tags, func(tag nostr.Tag) bool { return len(tag) == 6 && tag[0] == "q" && tag[1] == diagnostic.ID.Hex() })
		}
		if !found {
			t.Fatal("signed refusal aggregate lacked restart/source and diagnostic references")
		}
		for _, state := range []string{"", "startup_failure"} {
			intent, err := statusIntent(store.ParityCIRunSnapshot{ParityCIRun: r}, "fixture", state)
			if err != nil || intent != nil {
				t.Fatalf("refusal must not replace source Gitea status: %v %+v", err, intent)
			}
		}
	})
}
