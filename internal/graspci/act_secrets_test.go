package graspci

import (
	"bytes"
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
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestActRunOwnedSealedSecrets(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		refuse, bindBetween, override, pr bool
		launches, unwraps                 int32
	}{
		{name: "three-jobs-one-unwrap", launches: 3, unwraps: 1},
		{name: "refusing-bunker-no-launch", refuse: true, unwraps: 1},
		{name: "binding-between-release-and-launch", bindBetween: true},
		{name: "bound-operator-override-refused", override: true},
		{name: "pull-request-no-release", pr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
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
			bunker, client := newTestBunker(t)
			ring, err := NewSecretKeyring("fixture", map[string][32]byte{"fixture": {1}})
			if err != nil {
				t.Fatal(err)
			}
			frontier := SecretFrontier{Keys: ring, Bunker: client, Store: ledger}
			coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: coordinator.Public().Hex(), RepoID: "project"}
			receipt := bunkerReceipt(1)
			receipt.Coordinate = coordinate.String()
			const token = "scoped-fixture-token"
			values := map[string]string{"TOKEN": token}
			if !tc.bindBetween {
				values[bunkerSecret] = bunker.url()
			}
			if n, err := frontier.Apply(ctx, receipt, wire.SecretOperations{Set: values}); err != nil || n != len(values) {
				t.Fatalf("configure scope: %d %v", n, err)
			}
			if tc.refuse {
				bunker.mode.Store(1)
			}
			initialUnwraps := bunker.decrypts.Load()
			const raw = `on: push
jobs:
  first:
    runs-on: lab
    steps:
      - env: {TOKEN: '${{ secrets.TOKEN }}'}
        run: test -n "$TOKEN"
  second:
    runs-on: lab
    needs: first
    steps:
      - env: {TOKEN: '${{ secrets.TOKEN }}'}
        run: test -n "$TOKEN"
  third:
    runs-on: lab
    needs: second
    steps:
      - env: {TOKEN: '${{ secrets.TOKEN }}'}
        run: test -n "$TOKEN"
`
			const endpoint = "wss://repo.example/"
			r := store.ParityCIRun{RunID: strings.Repeat("a", 64), ClaimKey: "fixture", Coordinate: coordinate.String(), TriggerID: strings.Repeat("b", 64), Commit: strings.Repeat("c", 40), WorkflowPath: ".grasp/act/workflows/build.yml", WorkflowSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(raw))), Family: "act", Backend: "act-local"}
			common := nostr.Tags{{"a", r.Coordinate}, {"c", r.Commit}, {"w", r.WorkflowPath, r.WorkflowSHA256}, {"o", "push"}, {"r", "refs/heads/main"}}
			b := NixPlanBinding{Version: 1, Common: common, ResultRelays: []string{endpoint}, Trigger: Trigger{Coordinate: coordinate}, PRBound: tc.pr}
			bind, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := json.Marshal(ActPlanDocument{SchemaVersion: 1, Source: []byte(raw), Event: "push"})
			if err != nil {
				t.Fatal(err)
			}
			r.Binding, r.Plan = string(bind), string(plan)
			w := &ActWorker{Ledger: ledger, Publisher: NixWorkflowPublisher{Key: coordinator.Public(), Sign: func(e *nostr.Event) error { return e.Sign(coordinator) }}, ActKey: actor.Public(), SignAct: func(e *nostr.Event) error { return e.Sign(actor) },
				Lane: func(string) (config.ActExecutorLane, bool) {
					return config.ActExecutorLane{Isolation: "hardware-vm", Resources: config.ActExecutorResources{ScratchMiB: 32}}, true
				},
				Source: func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error) { return nil, nil },
				Authorize: func(context.Context, NixPlanBinding) (ActAuthorization, error) {
					return ActAuthorization{Allowed: true, ConfirmedMaintainer: true}, nil
				}}
			var released *RunSecretKeys
			var held *runScopeKey
			var secrets [][]byte
			var releases, launches int32
			w.Release = func(ctx context.Context, b NixPlanBinding, k *RunSecretKeys, names []string) (map[string][]byte, error) {
				releases++
				if released != nil && released != k {
					t.Fatal("worker replaced run secret lifetime")
				}
				released = k
				var operator map[string][]byte
				if tc.override {
					operator = map[string][]byte{"TOKEN": []byte("override")}
				}
				result, err := frontier.ReleaseForRun(ctx, k, b.Trigger, []string{r.Coordinate}, names, operator, func(context.Context, Trigger, string) (bool, error) { return true, nil })
				if key := k.scopes[r.Coordinate]; key != nil {
					held = key
				}
				if value := result["TOKEN"]; value != nil {
					secrets = append(secrets, value)
				}
				return result, err
			}
			w.RunGuarded = func(ctx context.Context, _ config.ActExecutorLane, id, event string, cell workflow.ActCell, _ []byte, values map[string][]byte, launch ActLaunch) (ActInvocationEvidence, error) {
				if tc.bindBetween {
					changed := receipt
					changed.CreatedAt++
					changed.EventID = "scope-binding-race"
					if n, err := frontier.Apply(ctx, changed, wire.SecretOperations{Set: map[string]string{bunkerSecret: bunker.url()}}); err != nil || n != 1 {
						t.Fatalf("commit binding before launch: %d %v", n, err)
					}
				}
				err := launch.Start(ctx, func() error {
					launches++
					if !bytes.Equal(values["TOKEN"], []byte(token)) {
						t.Fatal("launcher got incorrect secret")
					}
					return nil
				})
				return ActInvocationEvidence{Job: id, Matrix: cell.Matrix, Conclusion: "success"}, err
			}
			if ok, err := ledger.QueueActWithGraph(ctx, r, nil, nil, []string{"first", "second", "third"}, []store.CIPlanEdge{{Job: "second", Name: "first", PrerequisiteJob: "first"}, {Job: "third", Name: "second", PrerequisiteJob: "second"}}); err != nil || !ok {
				t.Fatalf("queue: %t %v", ok, err)
			}
			if ok, err := DriveQueued(ctx, ledger, r.RunID, "test", func(context.Context, store.ParityCIRunSnapshot) error { return nil }, w); err != nil || !ok {
				t.Fatalf("execute: %t %v", ok, err)
			}
			if got := bunker.decrypts.Load() - initialUnwraps; got != tc.unwraps || launches != tc.launches {
				t.Fatalf("unwraps=%d launches=%d", got, launches)
			}
			if tc.pr && releases != 0 {
				t.Fatal("PR called release")
			}
			if tc.launches == 3 && releases != 4 {
				t.Fatalf("expected one preflight and three handoffs, got %d releases", releases)
			}
			if released != nil && (!released.closed || len(released.scopes) > 0 || len(released.revisions) > 0) {
				t.Fatal("run kept its secret lifetime after conclusion")
			}
			if held != nil && held.secret != (nostr.SecretKey{}) {
				t.Fatal("scope key survived conclusion")
			}
			for _, value := range secrets {
				for _, b := range value {
					if b != 0 {
						t.Fatal("plaintext survived job/preflight")
					}
				}
			}
			due, err := ledger.DueRelayDeliveries(ctx, 16)
			if err != nil {
				t.Fatal(err)
			}
			want := "startup_failure"
			if tc.launches == 3 {
				want = "success"
			}
			var terminal bool
			for _, delivery := range due {
				if bytes.Contains(delivery.Payload, []byte(token)) {
					t.Fatal("plaintext entered relay outbox")
				}
				var ev nostr.Event
				if json.Unmarshal(delivery.Payload, &ev) != nil || ev.Kind != wire.WorkflowResult {
					continue
				}
				result, err := wire.ParseWorkflow(&ev, nostr.Now())
				if err != nil || result.RunID != r.RunID || result.Conclusion != want {
					t.Fatalf("unexpected terminal result: %+v %v", result, err)
				}
				terminal = true
			}
			if !terminal {
				t.Fatal("missing workflow result")
			}
		})
	}
}
