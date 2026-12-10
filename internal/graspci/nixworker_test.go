package graspci

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestNixRenewalDetectsRemoteForcedCancellation(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	owner, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	run := store.ParityCIRun{RunID: strings.Repeat("a", 64), ClaimKey: "forced", Coordinate: "30617:" + key.Public().Hex() + ":test", Family: "nix", Backend: "nix", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := owner.Queue(ctx, run, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	lease, ok, err := owner.Claim(ctx, run.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	worker := NixWorker{Ledger: owner}
	if _, changed, err := worker.renewLease(ctx, lease); err != nil || changed {
		t.Fatalf("unchanged renewal: %v %v", changed, err)
	}
	ev := nostr.Event{Kind: wire.WorkflowForce, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", run.Coordinate}, {"p", key.Public().Hex()}, {"r", run.RunID}}}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	ok, err = other.CancelRun(ctx, run.RunID, lease.Revision, store.ParityCIControl{EventID: ev.ID.Hex(), Coordinate: run.Coordinate, Author: key.Public().Hex(), Kind: int(ev.Kind), CreatedAt: ev.CreatedAt.Time().UnixMilli(), SourceRelay: "wss://relay.example/", RawEvent: raw})
	if err != nil || !ok {
		t.Fatalf("force: %v %v", ok, err)
	}
	if current, changed, err := worker.renewLease(ctx, lease); err != nil || !changed || current.Fence != lease.Fence || current.Revision <= lease.Revision {
		t.Fatalf("renewal did not interrupt wait on remote cancellation: %+v %v %v", current, changed, err)
	}
}

func TestNixSchedulerScriptedProvider(t *testing.T) {
	for _, scenario := range []string{"three secret jobs", "lease takeover", "maintainer revoked", "preflight refusal", "binding before send", "retry limit"} {
		t.Run(scenario, func(t *testing.T) { testNixSchedulerScriptedProvider(t, scenario) })
	}
}

func testNixSchedulerScriptedProvider(t *testing.T, scenario string) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	coord, provider, recipient := nostr.Generate(), nostr.Generate(), nostr.Generate()
	repository := nostrauthz.RepositoryCoordinate{OwnerPubkey: coord.Public().Hex(), RepoID: "fixture"}
	var mu sync.Mutex
	type subscriber struct {
		ws     *websocket.Conn
		filter nostr.Filter
		id     string
	}
	readers := map[*websocket.Conn]subscriber{}
	events := make(chan nostr.Event, 8)
	var builds atomic.Int32
	var hold atomic.Bool
	held := make(chan nostr.Event, 1)
	resultSubscriptions := make(chan string, 64)
	watchStarted := make(chan struct{})
	var watchOnce sync.Once
	send := func(ws *websocket.Conn, msg ...any) error {
		raw, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		return ws.Write(ctx, websocket.MessageText, raw)
	}
	broadcast := func(event nostr.Event) {
		mu.Lock()
		defer mu.Unlock()
		for _, sub := range readers {
			if sub.filter.Matches(event) {
				_ = send(sub.ws, "EVENT", sub.id, event)
			}
		}
	}
	var endpoint string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			_, _ = w.Write([]byte(`{"supported_nips":[1]}`))
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		defer func() { mu.Lock(); delete(readers, ws); mu.Unlock() }()
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var frame []json.RawMessage
			if json.Unmarshal(raw, &frame) != nil || len(frame) < 2 {
				return
			}
			switch string(frame[0]) {
			case `"REQ"`:
				var sub subscriber
				sub.ws = ws
				if len(frame) != 3 || json.Unmarshal(frame[1], &sub.id) != nil || json.Unmarshal(frame[2], &sub.filter) != nil {
					return
				}
				mu.Lock()
				readers[ws] = sub
				err = send(ws, "EOSE", sub.id)
				mu.Unlock()
				if err != nil {
					return
				}
				for _, id := range sub.filter.Tags["q"] {
					select {
					case resultSubscriptions <- id:
					case <-ctx.Done():
						return
					}
				}
			case `"EVENT"`:
				var a nostr.Event
				if json.Unmarshal(frame[1], &a) != nil || a.Kind != wire.Allocation {
					return
				}
				if err := send(ws, "OK", a.ID.Hex(), true, ""); err != nil {
					return
				}
				select {
				case events <- a:
				case <-ctx.Done():
					return
				}
				var tags nostr.Tags
				for _, tag := range a.Tags {
					switch tag[0] {
					case "a", "c", "w", "o", "r", "job", "E", "K", "P", "e", "k":
						tags = append(tags, tag)
					case "p":
						if len(tag) < 4 || tag[3] != "job-provider" {
							tags = append(tags, tag)
						}
					case "q":
						if strings.HasPrefix(tag[1], "39842:") {
							tags = append(tags, tag)
						}
					}
				}
				conclusion := "success"
				if tagValue(a, "job") == "build" && (builds.Add(1) == 1 || scenario == "retry limit") && scenario != "binding before send" {
					conclusion = "failure"
				}
				tags = append(tags, nostr.Tag{"q", a.ID.Hex(), endpoint, coord.Public().Hex(), "job-allocation"}, nostr.Tag{"conclusion", conclusion}, nostr.Tag{"started_at", fmt.Sprint(a.CreatedAt)})
				if tagValue(a, "job") == "test" {
					tags = append(tags, nostr.Tag{"step", "unit", "Unit", "0", "10", "success", "artifacts-ready"}, nostr.Tag{"artifact", "https://blob.example/" + strings.Repeat("a", 64), "report.txt", "report", "unit"}, nostr.Tag{"output", "status", "passed"})
				}
				result := nostr.Event{Kind: wire.JobResult, CreatedAt: nostr.Now(), Tags: tags}
				if err := result.Sign(provider); err != nil {
					t.Error(err)
					return
				}
				if tagValue(a, "job") == "watch" {
					watchOnce.Do(func() { close(watchStarted) })
				}
				if tagValue(a, "job") == "test" && (scenario == "three secret jobs" || scenario == "lease takeover") {
					var pt nostr.Tags
					for _, tag := range result.Tags {
						if tag[0] != "conclusion" && tag[0] != "output" {
							pt = append(pt, tag)
						}
					}
					at := nostr.Now()
					progress := nostr.Event{Kind: wire.JobProgress, CreatedAt: at, Tags: append(pt, nostr.Tag{"d", a.ID.Hex()}, nostr.Tag{"expiration", fmt.Sprint(at + 1800)})}
					if err := progress.Sign(provider); err != nil {
						t.Error(err)
						return
					}
					broadcast(progress)
					if scenario == "three secret jobs" {
						select {
						case <-ctx.Done():
							return
						case <-watchStarted:
						}
					}
				}
				if scenario != "three secret jobs" && tagValue(a, "job") == "test" {
					select {
					case held <- result:
					case <-ctx.Done():
						return
					}
					continue
				}
				if hold.CompareAndSwap(true, false) {
					select {
					case held <- result:
					case <-ctx.Done():
						return
					}
					continue
				}
				forged := result
				forged.Tags = append(nostr.Tags{}, result.Tags...)
				for i, tag := range forged.Tags {
					if tag[0] == "job" {
						forged.Tags[i] = nostr.Tag{"job", "wrong-job"}
					}
				}
				if err := forged.Sign(provider); err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				for _, sub := range readers {
					if sub.filter.Matches(result) {
						_ = send(sub.ws, "EVENT", sub.id, forged)
						_ = send(sub.ws, "EVENT", sub.id, result)
					}
				}
				mu.Unlock()
			case `"CLOSE"`:
				return
			}
		}
	}))
	defer server.Close()
	endpoint = "ws" + strings.TrimPrefix(server.URL, "http") + "/"
	client, err := relay.NewClientForEndpoint(endpoint, server.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger, err := db.ParityCILedger(coord.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := nixprovider.NewCatalog([]nostr.PubKey{provider.Public()}, []nostr.PubKey{provider.Public()})
	if err != nil {
		t.Fatal(err)
	}
	now := nostr.Now()
	ad := nostr.Event{Kind: wire.ProviderOffering, CreatedAt: now - 1, Tags: nostr.Tags{{"d", "vm"}, {"W", "nix"}, {"S", "nix:x86_64-linux"}, {"allocation-key", "nip44-v2", recipient.Public().Hex(), endpoint}, {"isolation", "hardware-vm"}, {"capacity", "2", "2"}, {"expiration", fmt.Sprint(now + 1799)}}}
	if err := ad.Sign(provider); err != nil {
		t.Fatal(err)
	}
	if changed, err := catalog.Observe(ctx, ad, endpoint, now); err != nil || !changed {
		t.Fatalf("initial ad: %v %v", changed, err)
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		b, e := cmd.CombinedOutput()
		if e != nil {
			t.Fatalf("git %v: %s: %v", args, b, e)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-q")
	git("config", "user.name", "fixture")
	git("config", "user.email", "fixture@example.test")
	rel := ".grasp/nix/workflows/ci.yaml"
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0700); err != nil {
		t.Fatal(err)
	}
	data := `version: 1
system: x86_64-linux
on: push
jobs:
  build: {build: packages.x86_64-linux.default}
  test:
    needs: [build]
    steps:
      - unit: {artifacts: {report: report.txt}}
    public-outputs: {status: status.txt}
    secrets: [TOKEN]
  watch:
    needs: [test#unit]
    secrets: [TOKEN]
    inputs: {test#unit: {artifacts: {report: required}}}
  finish:
    secrets: [TOKEN]
    concurrency: {group: finishing}
    needs: [test, test#unit]
    inputs:
      test: {outputs: {status: required}}
      test#unit: {artifacts: {report: required}}
`
	for name, content := range map[string]string{rel: data, ".grasp/nix/workflows/pr.yaml": "version: 1\non: pull_request\njobs:\n  contributor: {build: packages.x86_64-linux.default}\n", "flake.nix": "{}\n", "flake.lock": "{}\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "--all")
	git("-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
	commit := git("rev-parse", "HEAD")
	p := NixPlanner{Coordinator: coord.Public(), Ledger: ledger, Resolve: func(_ context.Context, t Trigger) ([]NixSource, error) {
		kind := workflow.Push
		var thread nostr.Tags
		activity := ""
		if t.Manual != nil {
			kind = workflow.Manual
		}
		if t.Event.Kind == 1618 {
			kind = workflow.PullRequest
			activity = "opened"
			thread = nostr.Tags{{"E", t.Event.ID.Hex()}, {"K", "1618"}, {"P", t.Event.PubKey.Hex()}, {"e", t.Event.ID.Hex()}, {"k", "1618"}, {"p", t.Event.PubKey.Hex()}}
		}
		return []NixSource{{GitDir: filepath.Join(dir, ".git"), Commit: commit, Trigger: workflow.Trigger{Kind: kind, Ref: "refs/heads/main", Activity: activity}, Thread: thread, Clones: []string{"https://git.example/repo.git"}, ResultRelays: []string{endpoint}}}, nil
	}}
	signer := NixWorkflowPublisher{Key: coord.Public(), Sign: func(ev *nostr.Event) error { return ev.Sign(coord) }}
	bunker, bunkerClient := newTestBunker(t)
	ring, err := NewSecretKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	frontier := SecretFrontier{Keys: ring, Bunker: bunkerClient, Store: ledger}
	receipt := bunkerReceipt(1)
	receipt.Coordinate = repository.String()
	values := map[string]string{"TOKEN": "scheduler-fixture-secret"}
	if scenario != "binding before send" {
		values[bunkerSecret] = bunker.url()
	}
	if n, err := frontier.Apply(ctx, receipt, wire.SecretOperations{Set: values}); n != len(values) || err != nil {
		t.Fatalf("bind preflight fixture: %d %v", n, err)
	}
	if scenario == "preflight refusal" {
		bunker.mode.Store(1)
	}
	var maintainer atomic.Bool
	maintainer.Store(true)
	var lastRunKey atomic.Pointer[runScopeKey]
	var bindOnce sync.Once
	var bindErr error
	bound := make(chan struct{})
	var fixtureRunID string
	checked := make(chan struct{}, 1)
	worker := &NixWorker{Ledger: ledger, Catalog: catalog, Dialer: client, Publisher: signer, Prefix: "test", renewEvery: 100 * time.Millisecond, Authorize: func(ctx context.Context, b NixPlanBinding) (NixAuthorization, error) {
		if b.Trigger.Manual != nil {
			return NixAuthorization{Allowed: true, Secrets: maintainer.Load()}, nil
		}
		req, found, err := StandingRequest(ctx, ledger, repository.String(), map[string]bool{coord.Public().Hex(): true}, nil)
		if !found {
			select {
			case checked <- struct{}{}:
			default:
			}
			return NixAuthorization{}, err
		}
		if scenario == "binding before send" {
			rows, e := ledger.NixAllocations(ctx, fixtureRunID)
			if e != nil {
				return NixAuthorization{}, e
			}
			if slices.ContainsFunc(rows, func(a store.CINixAllocation) bool { return a.JobID == "test" }) {
				bindOnce.Do(func() {
					bunker.mode.Store(1)
					r := receipt
					r.CreatedAt, r.EventID = 2, "pre-publish-binding"
					_, bindErr = frontier.Apply(ctx, r, wire.SecretOperations{Set: map[string]string{bunkerSecret: bunker.url()}})
					close(bound)
				})
				if bindErr != nil {
					return NixAuthorization{}, bindErr
				}
			}
		}
		return NixAuthorization{Allowed: true, CacheWrite: maintainer.Load(), Secrets: maintainer.Load(), Request: &req}, err
	}, Secrets: func(ctx context.Context, b NixPlanBinding, keys *RunSecretKeys, names []string) (map[string][]byte, error) {
		values, err := frontier.ReleaseForRun(ctx, keys, b.Trigger, []string{repository.String()}, names, nil,
			func(context.Context, Trigger, string) (bool, error) { return maintainer.Load(), nil })
		lastRunKey.Store(keys.scopes[repository.String()])
		return values, err
	}, Report: func(err error) { t.Log(err) }}
	intake := Coordinator{PublicKey: coord.Public(), Ledger: ledger, Plan: p.Plan, PlanRestart: p.PlanRestart, PrepareQueued: signer.PrepareQueued, WakeBackend: worker.Wake, StatusPrefix: "test", ResolveScope: func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error) {
		return Scope{Eligible: true, Maintainers: map[string]bool{coord.Public().Hex(): true}}, nil
	}}
	trigger := nostr.Event{Kind: 30618, CreatedAt: now, Tags: nostr.Tags{{"d", "fixture"}, {"refs/heads/main", commit}}}
	if err := trigger.Sign(coord); err != nil {
		t.Fatal(err)
	}
	source := Trigger{Event: trigger, Coordinate: repository}
	plans, err := p.Plan(ctx, source)
	if err != nil || len(plans) != 1 {
		t.Fatalf("plan: %v %v", len(plans), err)
	}
	run := WorkflowRunID(coord.Public(), source, plans[0])
	fixtureRunID = run
	if err := intake.HandleAccepted(ctx, trigger, repository, Provenance{}); err != nil {
		t.Fatal(err)
	}
	control := func(kind nostr.Kind, when nostr.Timestamp) nostr.Event {
		event := nostr.Event{Kind: kind, CreatedAt: when, Tags: nostr.Tags{{"a", repository.String()}, {"p", coord.Public().Hex()}}}
		if err := event.Sign(coord); err != nil {
			t.Fatal(err)
		}
		if err := intake.HandleControl(ctx, event, endpoint); err != nil {
			t.Fatal(err)
		}
		return event
	}
	control(wire.ServiceRequest, now-2)
	control(wire.ServiceStop, now-1)
	workerCtx, stopWorker := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() { finished <- worker.Run(workerCtx) }()
	defer func() {
		stopWorker()
		if finished != nil {
			<-finished
		}
	}()
	select {
	case <-checked:
	case <-ctx.Done():
		t.Fatal("scheduler did not evaluate stopped request")
	}
	select {
	case event := <-events:
		t.Fatalf("stopped service dispatched allocation %v", event.ID)
	default:
	}
	request := control(wire.ServiceRequest, now)
	if scenario == "preflight refusal" || scenario == "binding before send" {
		if scenario == "binding before send" {
			select {
			case <-bound:
				if bindErr != nil {
					t.Fatal(bindErr)
				}
			case <-ctx.Done():
				t.Fatal("test did not bind its reserved grant")
			}
		}
		for {
			wake := worker.changedChannel()
			r, _, err := ledger.Run(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			if r.State == "concluded" {
				break
			}
			select {
			case <-wake:
			case allocation := <-events:
				if scenario != "binding before send" || tagValue(allocation, "job") != "build" {
					t.Fatal("stale secret grant escaped")
				}
			case <-ctx.Done():
				t.Fatal("bunker refusal did not fail run")
			}
		}
		out, err := ledger.DueRelayDeliveries(ctx, 128)
		if err != nil || !slices.ContainsFunc(out, func(d store.RelayDelivery) bool {
			var event nostr.Event
			return json.Unmarshal(d.Payload, &event) == nil && event.Kind == wire.WorkflowResult && tagValue(event, "conclusion") == "startup_failure"
		}) {
			t.Fatal("bunker failure did not conclude the workflow startup_failure")
		}
		allocations, err := ledger.NixAllocations(ctx, run)
		wantAllocations := 0
		if scenario == "binding before send" {
			wantAllocations = 1
		}
		if err != nil || len(allocations) != wantAllocations || bunker.decrypts.Load() != 1 {
			t.Fatal("refusal did not stop every allocation")
		}
		jobs, err := ledger.NixJobs(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			if scenario == "binding before send" && j.ID == "build" {
				continue
			}
			proof, err := ledger.NixProof(ctx, j.ResultID)
			var ev nostr.Event
			if err != nil || json.Unmarshal(proof.Raw, &ev) != nil || tagValue(ev, "conclusion") != "startup_failure" {
				t.Fatalf("unexpected job result %s", j.ID)
			}
		}
		return
	}
	expected := []string{"build", "build", "test"}
	if scenario == "retry limit" {
		expected[2] = "build"
	}
	if scenario == "three secret jobs" {
		expected = append(expected, "watch", "finish")
	}
	senders := map[string]bool{}
	var firstSecretAllocation string
	for index, expect := range expected {
		select {
		case <-ctx.Done():
			t.Fatalf("did not dispatch %s", expect)
		case a := <-events:
			if tagValue(a, "job") != expect {
				t.Fatalf("expected %s, got %s", expect, tagValue(a, "job"))
			}
			if index == 0 || (scenario == "retry limit" && index == 1) {
				rotated := ad
				rotated.CreatedAt = now
				if index == 1 {
					rotated.Tags = slices.Clone(ad.Tags)
					rotated.Tags[0] = nostr.Tag{"d", "vm-third-attempt"}
				}
				if err := rotated.Sign(provider); err != nil {
					t.Fatal(err)
				}
				if changed, err := catalog.Observe(ctx, rotated, endpoint, nostr.Now()); err != nil || !changed {
					t.Fatalf("rotate: %v %v", changed, err)
				}
				ad = rotated
			}
			if expect != "build" {
				sender := tagValue(a, "sender")
				if sender == "" || senders[sender] || a.Content == "" || strings.Contains(a.Content, "scheduler-fixture-secret") || tagValue(a, "recipient") != recipient.Public().Hex() {
					t.Fatal("secret-bearing allocation did not use a unique sender and approved recipient")
				}
				senders[sender] = true
				if firstSecretAllocation == "" {
					firstSecretAllocation = a.ID.Hex()
				}
			}
			if expect == "watch" {
				found := false
				for _, tag := range a.Tags {
					if len(tag) >= 6 && tag[0] == "input" && strings.HasPrefix(tag[1], "39846:") {
						found = true
					}
				}
				if !found {
					t.Fatal("step-gated job was not released by exact progress evidence")
				}
			}
			if expect == "finish" {
				inputs := 0
				for _, tag := range a.Tags {
					if tag[0] == "input" {
						inputs++
					}
				}
				if inputs != 2 {
					t.Fatalf("not all frozen input references were dispatched: %v", a.Tags)
				}
			}
		}
	}
	if scenario == "retry limit" {
		for {
			wake := worker.changedChannel()
			r, _, err := ledger.Run(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			if r.State == "concluded" {
				break
			}
			select {
			case <-wake:
			case <-ctx.Done():
				t.Fatal("retry limit did not conclude the run")
			}
		}
		rows, err := ledger.NixAllocations(ctx, run)
		if err != nil || len(rows) != 3 {
			t.Fatalf("wanted exactly three executions: %d, %v", len(rows), err)
		}
		for _, row := range rows {
			proof, err := ledger.NixProof(ctx, row.AcceptedResult)
			var ev nostr.Event
			if err != nil || json.Unmarshal(proof.Raw, &ev) != nil || row.JobID != "build" || tagValue(ev, "conclusion") != "failure" {
				t.Fatalf("expected accepted build failure for attempt %s: %v", row.ID, err)
			}
		}
		return
	}

	if scenario != "three secret jobs" {
		var result nostr.Event
		select {
		case result = <-held:
		case <-ctx.Done():
			t.Fatal("did not reach first secret allocation")
		}
		var secretAllocation store.CINixAllocation
		for {
			wake := worker.changedChannel()
			rows, err := ledger.NixAllocations(ctx, run)
			if err != nil {
				t.Fatal(err)
			}
			if i := slices.IndexFunc(rows, func(a store.CINixAllocation) bool { return a.JobID == "test" && a.Acknowledged }); i >= 0 {
				secretAllocation = rows[i]
				break
			}
			select {
			case <-wake:
			case <-ctx.Done():
				t.Fatal("secret allocation ACK not persisted")
			}
		}

		if scenario == "lease takeover" {
			job := &workflow.Job{System: "x86_64-linux", Secrets: []string{"TOKEN"}}
			if allowed, err := worker.authorizeAllocation(ctx, NixPlanBinding{}, job, secretAllocation); err != nil || !allowed {
				t.Fatalf("initial owner did not authorize the current secret provider: %v %v", allowed, err)
			}
			for {
				wake := worker.changedChannel()
				raw, _, err := ledger.LatestNixProgress(ctx, run, secretAllocation.ID)
				if err != nil {
					t.Fatal(err)
				}
				if len(raw) != 0 {
					break
				}
				select {
				case <-wake:
				case <-ctx.Done():
					t.Fatal("provider progress was not retained")
				}
			}
			// A signed terminal result cannot rewrite the retained start time.
			bad := result
			bad.Tags = slices.DeleteFunc(slices.Clone(result.Tags), func(tag nostr.Tag) bool {
				return tag[0] == "started_at"
			})
			if err := bad.Sign(provider); err != nil {
				t.Fatal(err)
			}
			owner := store.CINixLateOwner{RunID: run, AllocationID: secretAllocation.ID}
			if err := worker.acceptLate(ctx, owner, bad, endpoint); err == nil || err.Error() != "nonmonotonic provider revision" {
				t.Fatalf("late ingress did not enforce retained progress: %v", err)
			}

			stopWorker()
			<-finished
			finished = nil
			runnable, err := ledger.NixRunnable(ctx, 32)
			if err != nil || !slices.Contains(runnable, run) {
				t.Fatalf("shutdown did not release the cancelled worker's lease: %v, %v", runnable, err)
			}
			if key := lastRunKey.Load(); key == nil || key.secret != (nostr.SecretKey{}) {
				t.Fatal("old owner retained its scope key across lease release")
			}
			for len(resultSubscriptions) > 0 {
				<-resultSubscriptions
			}
			newLedger, err := db.ParityCILedger(coord.Public().Hex())
			if err != nil {
				t.Fatal(err)
			}
			worker.Ledger = newLedger
			// This owner may observe existing allocations, but the provider
			// is no longer secret-approved in its configuration.
			stricter, err := nixprovider.NewCatalog([]nostr.PubKey{provider.Public()}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if changed, err := stricter.Observe(ctx, ad, endpoint, nostr.Now()); err != nil || !changed {
				t.Fatalf("seed recovery provider catalog: %v %v", changed, err)
			}
			worker.Catalog = stricter
			if allowed, err := worker.authorizeAllocation(ctx, NixPlanBinding{}, job, secretAllocation); err != nil || allowed {
				t.Fatalf("recovery authorized resend to revoked secret provider: %v %v", allowed, err)
			}
			workerCtx, stopWorker = context.WithCancel(ctx)
			defer stopWorker()
			finished = make(chan error, 1)
			go func() { finished <- worker.Run(workerCtx) }()
			for ready := false; !ready; {
				select {
				case id := <-resultSubscriptions:
					ready = id == firstSecretAllocation
				case <-ctx.Done():
					t.Fatal("new bridge did not subscribe to existing secret allocation")
				}
			}
		} else {
			maintainer.Store(false)
			worker.Wake()
		}
		broadcast(result)
	}
	for {
		wake := worker.changedChannel()
		r, ok, err := ledger.Run(ctx, run)
		if err != nil || !ok {
			t.Fatalf("run missing: %v", err)
		}
		if r.State == "concluded" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("run did not finalize")
		case <-wake:
		}
	}
	if bunker.decrypts.Load() != 1 {
		t.Fatalf("expected exactly one bunker unwrap, got %d", bunker.decrypts.Load())
	}
	if scenario != "three secret jobs" {
		allocations, err := ledger.NixAllocations(ctx, run)
		if err != nil || len(allocations) != 3 {
			t.Fatal("pending secret jobs were allocated after revocation or takeover")
		}
		jobs, err := ledger.NixJobs(ctx, run)
		if err != nil {
			t.Fatal(err)
		}
		for _, job := range jobs {
			if job.ID != "watch" && job.ID != "finish" {
				continue
			}
			proof, err := ledger.NixProof(ctx, job.ResultID)
			var ev nostr.Event
			if err != nil || json.Unmarshal(proof.Raw, &ev) != nil || tagValue(ev, "conclusion") != "startup_failure" {
				t.Fatalf("pending job %s did not fail closed: %v", job.ID, err)
			}
		}
		return
	}
	out, err := ledger.DueRelayDeliveries(ctx, 128)
	if err != nil {
		t.Fatal(err)
	}
	var aggregate nostr.Event
	var concludedProgress bool
	for _, item := range out {
		var ev nostr.Event
		if json.Unmarshal(item.Payload, &ev) != nil {
			continue
		}
		if ev.Kind == wire.WorkflowProgress && tagValue(ev, "status") == "concluded" && tagValue(ev, "d") == run {
			concludedProgress = true
		}
		if ev.Kind == wire.WorkflowResult {
			r, err := wire.ParseWorkflow(&ev, nostr.Now())
			if err != nil || r.Conclusion != "success" || len(r.Jobs) != 4 || r.ServiceRequestID != request.ID.Hex() {
				t.Fatalf("wrong signed aggregate: %+v %v", r, err)
			}
			aggregate = ev
		}
	}
	if aggregate.ID == (nostr.ID{}) || !concludedProgress {
		t.Fatal("missing durable signed aggregate or concluded progress")
	}
	statusItems, err := ledger.DueCIStatuses(ctx, 128)
	if err != nil {
		t.Fatal(err)
	}
	var projected bool
	for _, item := range statusItems {
		var fields map[string]any
		if item.RunID == run && json.Unmarshal(item.Payload, &fields) == nil && fields["state"] == "success" {
			projected = true
		}
	}
	if !projected {
		t.Fatal("terminal Gitea status intent was not persisted")
	}
	manual := nostr.Event{Kind: wire.ManualTrigger, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", repository.String()}, {"p", coord.Public().Hex()}, {"c", commit}, {"w", plans[0].Path, plans[0].SHA256}, {"r", "refs/heads/main"}, {"U", aggregate.ID.Hex(), "finish"}}}
	if err := manual.Sign(coord); err != nil {
		t.Fatal(err)
	}
	hold.Store(true)
	if err := intake.HandleControl(ctx, manual, endpoint); err != nil {
		t.Fatal(err)
	}
	var restartedID string
	var exactAllocation nostr.ID
	select {
	case <-ctx.Done():
		t.Fatal("bound restart did not dispatch")
	case allocation := <-events:
		exactAllocation = allocation.ID
		if tagValue(allocation, "job") != "finish" || tagValue(allocation, "o") != "manual" {
			t.Fatalf("restart replayed wrong job or context: %v", allocation.Tags)
		}
		for _, tag := range allocation.Tags {
			if len(tag) > 1 && tag[0] == "q" && strings.HasPrefix(tag[1], "39842:") {
				restartedID = strings.TrimPrefix(tag[1], "39842:"+coord.Public().Hex()+":")
			}
		}
	}
	var late nostr.Event
	select {
	case <-ctx.Done():
		t.Fatal("fixture did not reserve the effectful restart")
	case late = <-held:
	}
	for {
		wake := worker.changedChannel()
		rows, err := ledger.NixAllocations(ctx, restartedID)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 && rows[0].ID == exactAllocation.Hex() && rows[0].Acknowledged {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("allocation relay receipt did not persist")
		case <-wake:
		}
	}
	stopWorker()
	<-finished
	finished = nil
	for len(resultSubscriptions) > 0 {
		<-resultSubscriptions
	}
	newLedger, err := db.ParityCILedger(coord.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	worker.Ledger = newLedger
	recoveredCtx, stopRecovered := context.WithCancel(ctx)
	recoveredDone := make(chan error, 1)
	go func() { recoveredDone <- worker.Run(recoveredCtx) }()
	defer func() { stopRecovered(); <-recoveredDone }()
	select {
	case <-ctx.Done():
		t.Fatal("recovered worker did not reattach result filter")
	case id := <-resultSubscriptions:
		if id != exactAllocation.Hex() {
			t.Fatalf("recovery subscribed to %q, wanted %q", id, exactAllocation.Hex())
		}
	}
	select {
	case unexpected := <-events:
		t.Fatalf("recovery minted or resent an acknowledged allocation: %v", unexpected.ID)
	default:
	}
	for _, kind := range []nostr.Kind{wire.WorkflowCancel, wire.WorkflowForce} {
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", repository.String()}, {"p", coord.Public().Hex()}, {"r", restartedID}}}
		if err := ev.Sign(coord); err != nil {
			t.Fatal(err)
		}
		if kind == wire.WorkflowForce {
			// Another bridge writes the shared ledger without a local wake.
			// SQLite has no commit channel: renewal must see the new revision.
			r, ok, err := ledger.Run(ctx, restartedID)
			if err != nil || !ok {
				t.Fatalf("read force target: %v", err)
			}
			raw, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			changed, err := ledger.CancelRun(ctx, restartedID, r.Revision, store.ParityCIControl{EventID: ev.ID.Hex(), Coordinate: repository.String(), Author: ev.PubKey.Hex(), Kind: int(ev.Kind), CreatedAt: ev.CreatedAt.Time().UnixMilli(), SourceRelay: endpoint, RawEvent: raw})
			if err != nil || !changed {
				t.Fatalf("force control: %v %v", changed, err)
			}
		} else if err := intake.HandleControl(ctx, ev, endpoint); err != nil {
			t.Fatal(err)
		}
		want := wire.AllocationCancel
		if kind == wire.WorkflowForce {
			want = wire.AllocationForce
		}
		for {
			wake := worker.changedChannel()
			out, err := ledger.DueRelayDeliveries(ctx, 128)
			if err != nil {
				t.Fatal(err)
			}
			signed := false
			for _, item := range out {
				var e nostr.Event
				if json.Unmarshal(item.Payload, &e) == nil && e.Kind == want && e.Content != "" {
					signed = true
					break
				}
			}
			if signed {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatalf("allocation cancellation %v not queued", want)
			case <-wake:
			}
		}
	}
	if r, _, err := ledger.Run(ctx, restartedID); err != nil || r.State != "cancelling" {
		t.Fatalf("cancellation was treated as cleanup: %v %v", r.State, err)
	}
	broadcast(late)
	for {
		wake := worker.changedChannel()
		r, _, err := ledger.Run(ctx, restartedID)
		if err != nil {
			t.Fatal(err)
		}
		if r.State == "concluded" {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("late signed evidence did not settle cancelled run")
		case <-wake:
		}
	}
	pr := nostr.Event{Kind: 1618, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"a", repository.String()}, {"c", commit}}}
	if err := pr.Sign(nostr.Generate()); err != nil {
		t.Fatal(err)
	}
	if err := intake.HandleAccepted(ctx, pr, repository, Provenance{Relay: endpoint}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("contributor PR did not dispatch")
	case a := <-events:
		if tagValue(a, "job") != "contributor" || tagValue(a, "o") != "pull_request" || a.Content != "" || tagValue(a, "cache-write") != "none" || tagValue(a, "secret") != "" {
			t.Fatalf("invalid PR allocation policy: %v", a.Tags)
		}
	}
}
