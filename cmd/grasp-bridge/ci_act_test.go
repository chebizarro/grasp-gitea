package main

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestLoomParityOwnership(t *testing.T) {
	ctx := t.Context()
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASPCIEnabled: true, GRASPCIActExecutorFile: "/operator/manifest.json", GRASPCIActExecutor: &config.ActExecutorManifest{}, GRASPCIActSelectors: []string{"act:lab"}}}
	cfg.LoomEnabled = true
	for _, mode := range []string{"remote", "both"} {
		cfg.LoomDispatchMode = mode
		if err := validateParityBoot(&cfg); !errors.Is(err, errActRemoteUnsupported) {
			t.Fatalf("parity %s must refuse before dispatch: %v", mode, err)
		}
		if start, err := openCIAct(cfg, nil, nil, nil, nil, nil, nil, "", nil); start != nil || !errors.Is(err, errActRemoteUnsupported) {
			t.Fatalf("parity %s did not fail closed: %v", mode, err)
		}
		legacy := cfg
		legacy.GRASPCIEnabled = false
		if err := validateActDispatchMode(legacy); err != nil || parityActOwnsTriggers(legacy) {
			t.Fatalf("legacy %s routing changed: %v", mode, err)
		}
	}
	cfg.LoomDispatchMode = "local"
	if err := validateActDispatchMode(cfg); err != nil || !parityActOwnsTriggers(cfg) {
		t.Fatalf("parity local should own new triggers: %v", err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now().UTC().Truncate(time.Second)
	prior := store.LoomJob{DispatchKey: "legacy-old", WorkflowRunID: "old", JobRequestID: "old-request", PublisherPub: "bridge", WorkerPub: "worker", Owner: "owner", RepoName: "repo", RepoID: "repo", CommitSHA: "previous-commit", WorkflowPath: ".github/workflows/ci.yml", WorkflowRunEvent: "exact signed workflow bytes", JobRequestEvent: "exact signed job bytes"}
	pending := store.LoomStatusUpdate{State: store.LoomStatusPending, Context: "ci", Source: store.LoomSourceLocal, ProtocolEventID: "old:pending"}
	_, won, err := db.ClaimLoomOutbound(ctx, prior, pending, now, 0, 0)
	if err != nil || !won {
		t.Fatalf("legacy fixture claim: %t %v", won, err)
	}
	spend := store.LoomCashuSpend{DispatchKey: prior.DispatchKey, WorkerPub: prior.WorkerPub, WorkerAdID: "ad", MintURL: "https://mint.example/", Amount: 5, PricePerSecond: 1, DurationSeconds: 5}
	if _, won, err := db.ReserveLoomCashuSpend(ctx, spend, now); err != nil || !won {
		t.Fatalf("legacy reservation: %t %v", won, err)
	}
	_, err = db.CompleteLoomCashuSpend(ctx, spend.DispatchKey, "quote", "fixture-token", now)
	if err != nil {
		t.Fatal(err)
	}
	old, err := db.GetLoomJobByDispatchKey(ctx, prior.DispatchKey)
	if err != nil {
		t.Fatal(err)
	}
	cashu, err := db.GetLoomCashuSpend(ctx, spend.DispatchKey)
	if err != nil {
		t.Fatal(err)
	}
	legacyStatus, err := db.ListDueLoomStatusDeliveries(ctx, now, 8)
	if err != nil || len(legacyStatus) != 1 {
		t.Fatalf("legacy status fixture: %v", err)
	}
	ledger, err := db.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	r := store.ParityCIRun{RunID: "new", ClaimKey: "new-claim", Coordinate: "repo-coordinate", TriggerID: "same-trigger", Commit: "new-commit", WorkflowPath: prior.WorkflowPath, WorkflowSHA256: "sha", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	var parityCalls, legacyCalls int
	onParity := func(ctx context.Context) error {
		parityCalls++
		won, err := ledger.QueueActWithGraph(ctx, r, nil, &store.CIStatusIntent{Destination: `["gitea","repo-coordinate","new-commit","ci"]`, Payload: []byte(`{"state":"pending","context":"ci"}`)}, []string{"build"}, nil)
		if err != nil {
			return err
		}
		if parityCalls == 1 && !won {
			return errors.New("missing parity claim")
		}
		if parityCalls > 1 && won {
			return errors.New("duplicate parity claim")
		}
		return nil
	}
	onLegacy := func(context.Context) error { legacyCalls++; return nil }
	for range 2 {
		if err := runActTrigger(ctx, parityActOwnsTriggers(cfg), onParity, onLegacy); err != nil {
			t.Fatal(err)
		}
	}
	if parityCalls != 2 || legacyCalls != 0 {
		t.Fatalf("the same act trigger reached both owners: parity=%d legacy=%d", parityCalls, legacyCalls)
	}
	due, err := ledger.DueCIStatuses(ctx, 8)
	if err != nil || len(due) != 1 {
		t.Fatalf("parity did not retain exactly one initial status: %v %+v", err, due)
	}
	gotOld, err := db.GetLoomJobByDispatchKey(ctx, prior.DispatchKey)
	if err != nil || !reflect.DeepEqual(old, gotOld) {
		t.Fatalf("parity changed legacy dispatch/events: %v %+v", err, gotOld)
	}
	gotSpend, err := db.GetLoomCashuSpend(ctx, spend.DispatchKey)
	if err != nil || !reflect.DeepEqual(cashu, gotSpend) {
		t.Fatalf("parity changed legacy settlement: %v", err)
	}
	gotStatuses, err := db.ListDueLoomStatusDeliveries(ctx, now, 8)
	if err != nil || !reflect.DeepEqual(legacyStatus, gotStatuses) {
		t.Fatalf("parity changed legacy Gitea deliveries: %v", err)
	}
	cfg.GRASPCIEnabled = false
	for _, mode := range []string{"local", "remote", "both"} {
		cfg.LoomDispatchMode = mode
		if err := runActTrigger(ctx, parityActOwnsTriggers(cfg), onParity, onLegacy); err != nil {
			t.Fatal(err)
		}
	}
	if parityCalls != 2 || legacyCalls != 3 {
		t.Fatalf("parity-off left legacy routing inactive: parity=%d legacy=%d", parityCalls, legacyCalls)
	}
}

func TestActStartupDisabledWithoutGateOrManifest(t *testing.T) {
	for _, cfg := range []config.ParityConfig{
		{GRASPCIEnabled: false, GRASPCIActExecutorFile: "/nonexistent", GRASPCIActExecutor: &config.ActExecutorManifest{}, GRASPCIActSelectors: []string{"act:lab"}},
		{GRASPCIEnabled: true, GRASPCIActSelectors: []string{"act:lab"}},
	} {
		intake := new(graspci.Coordinator)
		publisher := new(graspci.Publisher)
		run, err := openCIAct(config.Config{ParityConfig: cfg}, nil, nil, intake, nil, publisher, nil, "", func(error) { t.Error("disabled act performed work") })
		if err != nil || run != nil || intake.Plan != nil || intake.PlanRestart != nil || intake.WakeBackend != nil || intake.PrepareQueued != nil || publisher.Capabilities != nil || publisher.CapabilityChanges != nil {
			t.Fatalf("disabled act changed bridge startup: %v", err)
		}
	}
}
