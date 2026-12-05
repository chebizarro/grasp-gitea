package graspci

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Opt-in acceptance against a dedicated engine; never uses Docker's default
// context. The test manifest and pinned image are operator/test-harness inputs.
func TestActProductionLauncher(t *testing.T) {
	path := os.Getenv("W11_TEST_EXECUTOR_FILE")
	if path == "" {
		t.Skip("dedicated production-launcher runtime not configured: set W11_TEST_EXECUTOR_FILE")
	}
	manifest, err := config.LoadActExecutorManifest(path)
	if err != nil {
		t.Fatal(err)
	}
	var selectors []string
	for selector := range manifest.Lanes {
		selectors = append(selectors, selector)
	}
	sort.Strings(selectors)
	if len(selectors) != 1 || selectors[0] != "act:lab" {
		t.Fatal("expected one disposable act:lab lane")
	}
	lane := manifest.Lanes[selectors[0]]
	if lane.Isolation == "hardware-vm" {
		t.Log("operator declares hardware isolation; a successful probe verifies runtime invocation, not the underlying VM boundary")
	}
	x, err := NewActExecutor()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := x.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if err := x.Ready(ctx, lane); err != nil {
		t.Fatal(err)
	}
	t.Setenv("W11_HOST_CANARY", "do-not-inherit")
	var buf bytes.Buffer
	if err := tar.NewWriter(&buf).Close(); err != nil {
		t.Fatal(err)
	}
	plan, err := workflow.ParseAct([]byte(`on: push
jobs:
  matrix-job:
    runs-on: lab
    continue-on-error: true
    strategy:
      fail-fast: false
      matrix:
        cell: [bad, good]
    steps:
      - env:
          TEST_ONLY_SECRET: ${{ secrets.CANARY }}
        run: |
          test "$TEST_ONLY_SECRET" = isolated-canary
          test -z "$W11_HOST_CANARY"
          test ! -S /var/run/docker.sock
          test "$GITHUB_SHA" = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
          test "$GITHUB_REF" = refs/heads/verified
          grep -q 'refs/heads/verified' "$GITHUB_EVENT_PATH"
          test "$(id -u)" = 65534
          test ! -w /proc/1/fd/1
          test ! -w "$GITHUB_ENV"
          printf '%s\n' '{"jobResult":"success","jobID":"matrix-job","matrix":{"cell":"bad"},"dryrun":false,"level":"info"}'
          test "${{ matrix.cell }}" = good
  condition-skip:
    runs-on: lab
    if: false
    steps:
      - run: exit 99
`))
	if err != nil {
		t.Fatal(err)
	}
	guarded := 0
	values := map[string][]byte{"CANARY": []byte("isolated-canary")}
	results, out, err := ExecuteActPlan(ctx, plan, func(ctx context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		return x.RunGuardedUnit(ctx, lane, id, "push", cell, buf.Bytes(), values, ActLaunch{Execution: ActExecutionContext{SHA: strings.Repeat("a", 40), Ref: "refs/heads/verified"}, Start: func(_ context.Context, start func() error) error { guarded++; return start() }})
	})
	if err != nil || guarded != 2 || out != "success" || len(results) != 2 || len(results[0].Cells) != 2 || results[0].Cells[0].Conclusion != "failure" || results[0].Cells[1].Conclusion != "success" || results[1].Conclusion != "skipped" {
		t.Fatalf("production execution: %v %s %+v", err, out, results)
	}
	t.Run("reconcile-ambiguous-create", func(t *testing.T) { testActProductionReap(t, x, lane) })
	t.Run("coordinator-cancellation", func(t *testing.T) { testActProductionCancellation(t, x, lane, buf.Bytes()) })
	buf.Reset()
	archive := tar.NewWriter(&buf)
	data := []byte("--dryrun\n")
	if err := archive.WriteHeader(&tar.Header{Name: ".actrc", Mode: 0644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := x.RunGuardedUnit(ctx, lane, "matrix-job", "push", plan.Jobs[0].Cells[1], buf.Bytes(), values, ActLaunch{}); err == nil {
		t.Fatal("repository .actrc was allowed to influence invocation")
	}
}

func testActProductionReap(t *testing.T, x *ActExecutor, lane config.ActExecutorLane) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	engine, err := x.engineID(ctx, lane)
	if err != nil {
		t.Fatal(err)
	}
	receipt := store.ActSandbox{Endpoint: lane.RuntimeEndpoint, Name: "grasp-act-reap-" + strings.ToLower(rand.Text()), Ledger: "own-ledger", RunID: "crashed-run", Engine: engine}
	if err := x.ReapSandbox(ctx, receipt); err == nil {
		t.Fatal("ambiguous create forgotten after a negative inspect")
	}
	if err := x.docker(ctx, lane, "create", "--name", receipt.Name, "--network=none", "--label", "org.grasp.act-ledger="+receipt.Ledger, "--label", "org.grasp.act-run="+receipt.RunID, "--entrypoint=/bin/false", lane.Image).Run(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = x.docker(ctx, lane, "rm", "-f", "-v", receipt.Name).Run() }()
	wrong := receipt
	wrong.Engine = "other-engine"
	if x.ReapSandbox(ctx, wrong) == nil {
		t.Fatal("orphan could be reaped through a replacement engine")
	}
	wrong = receipt
	wrong.Ledger = "other-ledger"
	if x.ReapSandbox(ctx, wrong) == nil {
		t.Fatal("orphan from a different ledger could be reaped")
	}
	if err := x.ReapSandbox(ctx, receipt); err != nil {
		t.Fatal(err)
	}
	receipt.Prepared = true // verified present and removed above
	if err := x.ReapSandbox(ctx, receipt); err != nil {
		t.Fatal(err)
	}
}

func testActProductionCancellation(t *testing.T, x *ActExecutor, lane config.ActExecutorLane, archive []byte) {
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coordinator, actor := nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(coordinator.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("on: push\njobs:\n  cancel-me:\n    runs-on: lab\n    steps:\n      - run: sleep 120\n")
	r := store.ParityCIRun{RunID: strings.Repeat("a", 64), ClaimKey: "cancel-claim", Coordinate: "30617:" + coordinator.Public().Hex() + ":repo", TriggerID: strings.Repeat("b", 64), Commit: strings.Repeat("a", 40), WorkflowPath: ".grasp/act/workflows/cancel.yml", WorkflowSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Family: "act", Backend: "act-local"}
	const ref = "refs/heads/verified"
	const relay = "wss://repo.example/"
	b, err := json.Marshal(NixPlanBinding{Version: 1, Common: nostr.Tags{{"a", r.Coordinate}, {"c", r.Commit}, {"w", r.WorkflowPath, r.WorkflowSHA256}, {"o", "push"}, {"r", ref}}, ResultRelays: []string{relay}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := json.Marshal(ActPlanDocument{SchemaVersion: 1, Source: raw, Event: "push", Ref: ref})
	if err != nil {
		t.Fatal(err)
	}
	r.Binding, r.Plan = string(b), string(p)
	var receipt store.ActSandbox
	if ok, err := ledger.QueueActWithGraph(ctx, r, nil, nil, []string{"cancel-me"}, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	signed := 0
	w := &ActWorker{Ledger: ledger, ActKey: actor.Public(), Publisher: NixWorkflowPublisher{Key: coordinator.Public(), Sign: func(e *nostr.Event) error { return e.Sign(coordinator) }},
		Authorize: func(context.Context, NixPlanBinding) (ActAuthorization, error) {
			return ActAuthorization{Allowed: true, ConfirmedMaintainer: true}, nil
		},
		Lane:   func(string) (config.ActExecutorLane, bool) { return lane, true },
		Source: func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error) { return archive, nil },
		SignAct: func(e *nostr.Event) error {
			signed++
			cmd := x.docker(ctx, lane, "container", "ls", "-a", "--filter", "name="+receipt.Name, "--format", "{{.Names}}")
			rows, err := cmd.Output()
			if err != nil || len(rows) != 0 {
				return fmt.Errorf("sandbox remains at job-signing boundary: %s %w", rows, err)
			}
			return e.Sign(actor)
		},
	}
	w.RunGuarded = func(ctx context.Context, l config.ActExecutorLane, id, event string, cell workflow.ActCell, src []byte, secrets map[string][]byte, launch ActLaunch) (ActInvocationEvidence, error) {
		stage := launch.Stage
		launch.Stage = func(ctx context.Context, s store.ActSandbox) error { receipt = s; return stage(ctx, s) }
		start := launch.Start
		launch.Start = func(c context.Context, f func() error) error {
			if err := start(c, f); err != nil {
				return err
			}
			status, err := x.docker(c, l, "inspect", "--format", "{{.State.Running}}", receipt.Name).Output()
			if err != nil || strings.TrimSpace(string(status)) != "true" {
				return errors.New("expected observed sandbox start before cancellation")
			}
			ev := nostr.Event{Kind: wire.WorkflowForce, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", r.Coordinate}, {"p", coordinator.Public().Hex()}, {"r", r.RunID}}}
			if err := ev.Sign(coordinator); err != nil {
				return err
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			snap, found, err := ledger.Run(c, r.RunID)
			if err != nil || !found {
				return errors.New("missing active run")
			}
			ok, err := ledger.CancelRun(c, r.RunID, snap.Revision, store.ParityCIControl{EventID: ev.ID.Hex(), Coordinate: r.Coordinate, Author: ev.PubKey.Hex(), Kind: int(ev.Kind), CreatedAt: ev.CreatedAt.Time().UnixMilli(), SourceRelay: relay, RawEvent: raw})
			if !ok || err != nil {
				return fmt.Errorf("accept cancellation: %v %w", ok, err)
			}
			return nil
		}
		return x.RunGuardedUnit(ctx, l, id, event, cell, src, secrets, launch)
	}
	if ok, err := DriveQueued(ctx, ledger, r.RunID, "test", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, w); err != nil || !ok {
		t.Fatalf("cancel worker: %v %v", ok, err)
	}
	receipts, err := ledger.ActJobReceipts(ctx, r.RunID)
	if err != nil || signed != 1 || len(receipts) != 1 {
		t.Fatalf("cancel receipts: %v %d %+v", err, signed, receipts)
	}
	var ev nostr.Event
	if err := json.Unmarshal(receipts[0].Raw, &ev); err != nil || !ev.VerifySignature() || ev.PubKey != actor.Public() || receipts[0].State != "cancelled" {
		t.Fatalf("wrong cancellation evidence: %v %+v", err, ev)
	}
}
