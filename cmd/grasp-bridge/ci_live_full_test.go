//go:build full

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	relaypkg "github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type ciObservedRelayOutbox struct {
	*store.ParityCILedger
	ack chan store.RelayDelivery
}

func (o *ciObservedRelayOutbox) AckRelayDelivery(ctx context.Context, delivery store.RelayDelivery) (bool, error) {
	changed, err := o.ParityCILedger.AckRelayDelivery(ctx, delivery)
	if err == nil && changed {
		select {
		case o.ack <- delivery:
		case <-ctx.Done():
		}
	}
	return changed, err
}

func TestCILiveOnlyAndEarlyJobAttribution(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sqlite")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := backend.Init(); err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	owner, actor, coordinator := nostr.Generate(), nostr.Generate(), nostr.Generate()
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner.Public()), Pubkey: owner.Public().Hex(), RepoID: "repo", Owner: "owner", RepoName: "repo", GiteaRepoID: 1, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	repoPath := filepath.Join(dir, "owner", "repo.git")
	if err := os.MkdirAll(filepath.Dir(repoPath), 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", append([]string{"--git-dir", repoPath}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "--bare")
	for path, content := range map[string]string{
		".grasp/act/workflows/ci.yaml": "on: [push, pull_request]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
		".grasp/nix/workflows/ci.yaml": "version: 1\nsystem: x86_64-linux\non:\n  push: {branches: [main]}\n  pull_request: {types: [synchronize]}\njobs:\n  smoke: {build: packages.x86_64-linux.fixture}\n",
		"flake.nix":                    "{}\n", "flake.lock": "{}\n",
	} {
		blob := filepath.Join(dir, "blob")
		if err := os.WriteFile(blob, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		git("update-index", "--add", "--cacheinfo", "100644,"+git("hash-object", "-w", blob)+","+path)
	}
	tree := git("write-tree")
	commit := git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit-tree", tree, "-m", "fixture")
	git("update-ref", "refs/heads/main", commit)
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASPCIEnabled: true, GRASPLifecycleEnabled: true}, FullProxyEnabled: true, ProfileSyncInterval: 10 * time.Minute, ProfileSyncWorkers: 4, HiveCIJobTimeoutMinutes: 15, CITriggerRepos: []string{"owner/repo"}}
	rules := repoadmission.Rules{RepositoriesDir: dir, Ledger: db, Config: cfg.ParityConfig, Listed: func(nostr.Event) bool { return true }, ResolveState: func(ctx context.Context, _ *nostr.Event) (store.Mapping, error) {
		return db.GetMapping(ctx, nip19.EncodeNpub(owner.Public()), coord.RepoID)
	}}
	var admission *repoadmission.Service
	rules.Query = func(ctx context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] {
		return admission.Query(ctx, f, n)
	}
	rules.CoordinateOf = func(ctx context.Context, ev nostr.Event) (string, bool, error) { return admission.Visible(ctx, ev) }
	now := time.Now()
	lifecycle, err := repolifecycle.New("ws://local.example", false, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	admission = repoadmission.New(db, backend, rules.Evaluate, nil, repoadmission.WithClock(func() time.Time { return now }), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "staging")), repoadmission.WithLifecycle(lifecycle, 90*24*time.Hour))
	relay := khatru.NewRelay()
	wireEmbeddedAdmission(ctx, relay, admission, "ws://local.example", cfg.GRASPCIEnabled)
	add := func(key nostr.SecretKey, kind nostr.Kind, tags nostr.Tags) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(now.Unix()), Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		if _, err := relay.AddEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	control := func(kind nostr.Kind, offset time.Duration) nostr.Event {
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(now.Add(offset).Unix()), Tags: nostr.Tags{{"a", coord.String()}, {"p", coordinator.Public().Hex()}}}
		if err := ev.Sign(owner); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	request, stopRequest := control(wire.ServiceRequest, -time.Second), control(wire.ServiceStop, 0)
	peer := khatru.NewRelay()
	peer.Info.AddSupportedNIP("45")
	peer.Count = func(_ context.Context, f nostr.Filter) (uint32, error) {
		if f.Matches(request) {
			return 1, nil
		}
		return 0, nil
	}
	peer.QueryStored = func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if !f.LimitZero && f.Matches(request) {
				yield(request)
			}
		}
	}
	gitPlannerREQ := make(chan struct{}, 1)
	peer.OnRequest = func(_ context.Context, f nostr.Filter) (bool, string) {
		if len(f.Tags["d"]) > 0 && len(f.Kinds) > 0 && f.Kinds[0] == 30617 {
			select {
			case gitPlannerREQ <- struct{}{}:
			default:
			}
		}
		return false, ""
	}
	server := httptest.NewServer(peer)
	defer server.Close()
	endpoint, err := relaypkg.NormalizeEndpoint("ws" + strings.TrimPrefix(server.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	add(owner, 30617, nostr.Tags{{"d", "repo"}, {"relays", endpoint}})
	t.Run("stock_client_discovery", func(t *testing.T) {
		root := add(actor, 1618, nostr.Tags{{"a", coord.String()}, {"c", commit}})
		update := add(actor, 1619, nostr.Tags{{"a", coord.String()}, {"c", commit}, {"E", root.ID.Hex()}, {"P", actor.Public().Hex()}})
		thread, got, _, err := ciNixPRThread(ctx, admission, coord.String(), root.ID.Hex(), update.ID.Hex())
		if err != nil || got != commit {
			t.Fatalf("resolve PR context: %v %s", err, got)
		}
		server := httptest.NewServer(relay)
		defer server.Close()
		cfg.GraspRelayURL = "wss://grasp.example.invalid/"
		dialer, err := openCIOutboxDialer(cfg, "ws"+strings.TrimPrefix(server.URL, "http"), relaypkg.NewClient(nil))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dialer.Probe(ctx, cfg.GraspRelayURL); err != nil {
			t.Fatalf("public alias probe: %v", err)
		}
		privateCfg := cfg
		privateCfg.GRASP08Enabled = true
		privateDialer, err := openCIOutboxDialer(privateCfg, dialer.localEndpoint, relaypkg.NewClient(nil))
		if err != nil {
			t.Fatal(err)
		}
		viaMembership := errors.New("verified private transport test sentinel")
		privateDialer.privateRemote = func(_ context.Context, endpoint string) (*relaypkg.Session, error) {
			if endpoint != cfg.GraspRelayURL {
				t.Fatalf("private route changed destination to %s", endpoint)
			}
			return nil, viaMembership
		}
		if s, err := privateDialer.Connect(ctx, cfg.GraspRelayURL); !errors.Is(err, viaMembership) {
			if s != nil {
				s.Close()
			}
			t.Fatalf("private alias bypassed membership: %v", err)
		}
		// The destination is the public name. Only the owned listener is
		// reachable; a network attempt against the public name cannot pass.
		session, err := dialer.Connect(ctx, cfg.GraspRelayURL)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		gold, err := os.ReadFile("../../internal/conformance/testdata/ngit-ci-discovery.json")
		if err != nil {
			t.Fatal(err)
		}
		ledger, err := db.ParityCILedger(coordinator.Public().Hex())
		if err != nil {
			t.Fatal(err)
		}
		outbox := &ciObservedRelayOutbox{ParityCILedger: ledger, ack: make(chan store.RelayDelivery, 16)}
		wakeOutbox := make(chan struct{}, 1)
		outboxCtx, stopOutbox := context.WithCancel(ctx)
		outboxDone := make(chan error, 1)
		go func() { outboxDone <- graspci.RunRelayOutbox(outboxCtx, outbox, dialer, wakeOutbox) }()
		defer func() {
			stopOutbox()
			if err := <-outboxDone; !errors.Is(err, context.Canceled) {
				t.Errorf("relay outbox: %v", err)
			}
		}()
		for i, trigger := range []string{"push", "pull_request"} {
			for j, family := range []string{"nix", "act"} {
				filter := nostr.TagMap{"c": {commit}}
				event := nostr.Event{}
				source := graspci.NixSource{GitDir: repoPath, Commit: commit, Commits: []string{commit}, Trusted: true, Trigger: workflow.Trigger{Kind: trigger, Ref: "refs/heads/main"}, ResultRelays: []string{cfg.GraspRelayURL}, Clones: []string{"https://example.invalid/repo.git"}}
				if trigger == "pull_request" {
					event = update
					source.Trusted, source.PRBound, source.Thread, source.Trigger.Activity = false, true, thread, "synchronize"
					filter = nostr.TagMap{"E": {root.ID.Hex()}}
				}
				resolve := func(context.Context, graspci.Trigger) ([]graspci.NixSource, error) {
					return []graspci.NixSource{source}, nil
				}
				plan := graspci.NixPlanner{Coordinator: coordinator.Public(), Resolve: resolve}.Plan
				if family == "act" {
					plan = graspci.ActPlanner{Resolve: resolve}.Plan
				}
				intents, err := plan(ctx, graspci.Trigger{Event: event, Coordinate: coord})
				if err != nil || len(intents) != 1 {
					t.Fatalf("%s/%s planned %d: %v", family, trigger, len(intents), err)
				}
				var b graspci.NixPlanBinding
				if err := json.Unmarshal(intents[0].Binding, &b); err != nil {
					t.Fatal(err)
				}
				common := b.Common
				var expected map[string]nostr.Tags
				text := strings.NewReplacer("@repo", coord.String(), "@commit", commit, "@workflow", intents[0].Path, "@digest", intents[0].SHA256, "@root", root.ID.Hex(), "@parent_kind", "1619", "@parent", update.ID.Hex(), "@author", actor.Public().Hex()).Replace(string(gold))
				if err := json.Unmarshal([]byte(text), &expected); err != nil {
					t.Fatal(err)
				}
				expected[trigger][0] = append(expected[trigger][0], cfg.GraspRelayURL)
				if !reflect.DeepEqual(expected[trigger], common) {
					t.Fatalf("%s/%s common tags: %v %v", family, trigger, common, err)
				}
				runID := strings.Repeat(strconv.Itoa(i*2+j+1), 64)
				publish := graspci.NixWorkflowPublisher{Key: coordinator.Public(), Sign: func(ev *nostr.Event) error { return ev.Sign(coordinator) }, Now: func() nostr.Timestamp { return nostr.Timestamp(now.Unix()) }}
				result, err := publish.Terminal(b, runID, "failure", nil, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				ids := map[nostr.ID]bool{}
				for _, publication := range result.Signed {
					var ev nostr.Event
					if err := json.Unmarshal(publication.Payload, &ev); err != nil {
						t.Fatal(err)
					}
					ids[ev.ID] = true
				}
				if family == "act" {
					job, err := graspci.SignActJobResult(common, coordinator.Public(), actor.Public(), runID, cfg.GraspRelayURL, graspci.ActJobEvidence{Job: "smoke", Conclusion: "success", Cells: []graspci.ActInvocationEvidence{{Job: "smoke", Conclusion: "success"}}}, nostr.Timestamp(now.Unix()), func(ev *nostr.Event) error { return ev.Sign(actor) })
					if err != nil {
						t.Fatal(err)
					}
					payload, err := json.Marshal(job)
					if err != nil {
						t.Fatal(err)
					}
					result.Signed = append(result.Signed, store.ParityCIPublish{EventID: job.ID.Hex(), Destination: cfg.GraspRelayURL, Payload: payload})
					ids[job.ID] = true
				}
				if err := ledger.QueueRelayPublications(ctx, result.Signed); err != nil {
					t.Fatal(err)
				}
				wakeOutbox <- struct{}{}
				for range result.Signed {
					select {
					case receipt := <-outbox.ack:
						id, err := nostr.IDFromHex(receipt.EventID)
						if err != nil || !ids[id] || receipt.Destination != cfg.GraspRelayURL {
							t.Fatalf("unexpected acknowledged receipt %+v", receipt)
						}
					case <-ctx.Done():
						t.Fatal("missing durable outbox ACK")
					}
				}
				sub, err := session.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{9841, 9842, 39842, 39846}, Tags: filter})
				if err != nil {
					t.Fatal(err)
				}
				for {
					frame, err := sub.Next(ctx)
					if err != nil || frame.Type == "CLOSED" {
						t.Fatalf("stock filter: %v %s", err, frame.Reason)
					}
					if frame.Type == "EOSE" {
						break
					}
					delete(ids, frame.Event.ID)
				}
				sub.Close()
				if len(ids) != 0 {
					t.Fatalf("%s/%s filter missed %v", family, trigger, ids)
				}
			}
		}
	})
	live := 0
	admission.SetLiveSecretHandler(func(_ context.Context, ev nostr.Event, _ string) error {
		if ev.Kind == wire.SecretUpdate {
			live++
			return graspci.ErrInvalidSecretUpdate // this coordinator is not an advertised inbox
		}
		return nil
	})
	seq, err := db.AdmissionFeedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secret := add(owner, wire.SecretUpdate, nostr.Tags{{"a", coord.String()}, {"p", coordinator.Public().Hex()}})
	if live != 1 {
		t.Fatalf("live receipts %d", live)
	}
	if _, err := db.Admission(ctx, secret.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("live secret in journal: %v", err)
	}
	for range admission.Query(ctx, nostr.Filter{Kinds: []nostr.Kind{wire.SecretUpdate}}, 20) {
		t.Fatal("live secret in retained queries")
	}
	if err := admission.IngestSync(ctx, secret, "wss://sync.example/"); err == nil {
		t.Fatal("sync accepted live secret")
	}
	if after, err := db.AdmissionFeedHead(ctx); err != nil || after != seq {
		t.Fatalf("live secret changed feed: %d %v", after, err)
	}
	ledger, err := db.ParityCILedger(coordinator.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	workflow := graspci.WorkflowIntent{Commit: commit, Path: "workflows/ci.yml", SHA256: strings.Repeat("b", 64), Family: "act", Backend: "test", Jobs: []string{"build"}, Binding: []byte(`{"schema_version":1}`), Plan: []byte(`{"schema_version":1}`)}
	trigger := add(owner, 30618, nostr.Tags{{"d", coord.RepoID}, {"refs/heads/main", commit}})
	runID := graspci.WorkflowRunID(coordinator.Public(), graspci.Trigger{Event: trigger, Coordinate: coord}, workflow)
	common := nostr.Tags{{"a", coord.String()}, {"c", workflow.Commit}, {"w", workflow.Path, workflow.SHA256}, {"o", "push"}, {"r", "refs/heads/main"}}
	job := add(actor, wire.JobResult, append(append(nostr.Tags(nil), common...), nostr.Tag{"q", "39842:" + coordinator.Public().Hex() + ":" + runID, "wss://repo.example/"}, nostr.Tag{"job", "build"}, nostr.Tag{"conclusion", "success"}))
	if _, visible, err := admission.Visible(ctx, job); err != nil || !visible {
		t.Fatalf("early job not admitted: %t %v", visible, err)
	}
	intake := graspci.Coordinator{PublicKey: coordinator.Public(), Ledger: ledger, Observe: ciJobObserver(ledger, coordinator.Public(), actor.Public()),
		ResolveScope: func(context.Context, nostrauthz.RepositoryCoordinate) (graspci.Scope, error) {
			return graspci.Scope{Eligible: true, Maintainers: map[string]bool{owner.Public().Hex(): true}}, nil
		}, Plan: func(context.Context, graspci.Trigger) ([]graspci.WorkflowIntent, error) {
			return []graspci.WorkflowIntent{workflow}, nil
		}}
	feedCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	sink := make(chan error, 1)
	go func() {
		defer close(done)
		admission.RunConsumer(feedCtx, "test-ci-early", slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			if item.EventID != job.ID.Hex() {
				return nil
			}
			select {
			case sink <- handleAcceptedParityCI(ctx, &intake, item):
			default:
			}
			return nil
		})
	}()
	select {
	case err := <-sink:
		if err != nil {
			t.Fatal(err)
		}
	case <-feedCtx.Done():
		t.Fatal(feedCtx.Err())
	}
	stop()
	<-done
	if ids, err := ledger.ObservedJobIDs(t.Context(), runID); err != nil || len(ids) > 0 {
		t.Fatal("early job attributed before run exists")
	}
	add(coordinator, wire.WorkflowProgress, append(append(nostr.Tags(nil), common...), nostr.Tag{"d", runID}, nostr.Tag{"status", "queued"}, nostr.Tag{"expiration", strconv.FormatInt(now.Add(time.Minute).Unix(), 10)}))
	if err := intake.HandleAccepted(t.Context(), trigger, coord, graspci.Provenance{}); err != nil {
		t.Fatal(err)
	}
	if ids, err := ledger.ObservedJobIDs(t.Context(), runID); err != nil || len(ids) != 1 || ids[0] != job.ID.Hex() {
		t.Fatalf("early attribution: %v %v", ids, err)
	}
	// The same trusted act actor cannot bind an allocation-free result to a Nix run.
	nix := workflow
	nix.Family = "nix"
	nixID := graspci.WorkflowRunID(coordinator.Public(), graspci.Trigger{Event: trigger, Coordinate: coord}, nix)
	nixCandidate := add(actor, wire.JobResult, append(append(nostr.Tags(nil), common...), nostr.Tag{"q", "39842:" + coordinator.Public().Hex() + ":" + nixID, "wss://repo.example/"}, nostr.Tag{"job", "build"}, nostr.Tag{"conclusion", "success"}))
	if err := intake.HandleAccepted(t.Context(), nixCandidate, coord, graspci.Provenance{}); err != nil {
		t.Fatal(err)
	}
	intake.Plan = func(context.Context, graspci.Trigger) ([]graspci.WorkflowIntent, error) {
		return []graspci.WorkflowIntent{nix}, nil
	}
	if err := intake.HandleAccepted(t.Context(), trigger, coord, graspci.Provenance{}); err != nil {
		t.Fatal(err)
	}
	if ids, err := ledger.ObservedJobIDs(t.Context(), nixID); err != nil || len(ids) > 0 {
		t.Fatalf("act candidate attributed to Nix: %v %v", ids, err)
	}
	status := func() nostr.Event {
		return add(coordinator, wire.RepositoryStatus, nostr.Tags{{"a", coord.String()}, {"d", coord.String()}, {"s", "acting"}, {"expiration", strconv.FormatInt(now.Add(time.Minute).Unix(), 10)}})
	}
	checkVisible := func(ev nostr.Event, want bool) {
		t.Helper()
		_, visible, err := admission.Visible(t.Context(), ev)
		if err != nil || visible != want {
			t.Fatalf("status visibility=%t want %t: %v", visible, want, err)
		}
	}
	old := status()
	checkVisible(old, true)
	now = now.Add(time.Minute)
	checkVisible(old, false) // Status expires via NIP-40 without a withdrawal.
	current := status()
	checkVisible(current, true)
	publisher := graspci.Publisher{PublicKey: coordinator.Public(), Queue: ledger, Sign: func(ev *nostr.Event) error { return ev.Sign(coordinator) }}
	deletion, err := publisher.WithdrawRepository(t.Context(), now, coord.String(), current.ID.Hex(), "ws://local.example", true, []string{"ws://local.example"})
	if err != nil {
		t.Fatal(err)
	}
	if deletion.Kind != 5 || deletion.PubKey != current.PubKey || !deletion.CheckID() || !deletion.VerifySignature() ||
		deletion.Tags.Find("e")[1] != current.ID.Hex() || deletion.Tags.Find("a")[1] != "39844:"+current.PubKey.Hex()+":"+coord.String() {
		t.Fatal("invalid lifecycle deletion intent")
	}
	if _, err := relay.AddEvent(t.Context(), deletion); err != nil {
		t.Fatal(err)
	}
	checkVisible(current, false)

	client, err := relaypkg.NewClientForEndpoint(endpoint, server.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RelayURLs = []string{endpoint}
	cfg.HookRelayURL = endpoint
	policies, err := policy.Open(filepath.Join(dir, "policy.json"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	syncService := proactivesync.New(dir, nil, slog.Default())
	both, stopBoth := context.WithCancel(ctx)
	var running sync.WaitGroup
	defer func() { stopBoth(); running.Wait() }()
	controlFeed := make(chan repoadmission.FeedItem, 2)
	running.Go(func() {
		admission.RunConsumer(both, "test-combined-ci", slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			if item.EventID != request.ID.Hex() && item.EventID != stopRequest.ID.Hex() {
				return nil
			}
			if err := handleAcceptedParityCI(ctx, &intake, item); err != nil {
				return err
			}
			select {
			case controlFeed <- item:
			case <-ctx.Done():
			}
			return nil
		})
	})
	running.Go(func() {
		runCIControlSubscriptions(both, slog.Default(), admission, client, &intake, policies, "ws://local.example")
	})
	running.Go(func() {
		if err := syncService.RunSubscriptions(both, client, admission, db, "ws://local.example"); err != nil && both.Err() == nil {
			t.Errorf("Git planner: %v", err)
		}
	})
	await := func(event nostr.Event) {
		t.Helper()
		select {
		case item := <-controlFeed:
			if item.EventID != event.ID.Hex() || item.Coordinate != coord || item.SourceRelay != endpoint {
				t.Fatalf("unexpected CI feed item %s %s %s", item.EventID, item.Coordinate, item.SourceRelay)
			}
		case <-both.Done():
			t.Fatalf("missing CI feed item %s", event.ID)
		}
	}
	await(request)
	peer.BroadcastEvent(stopRequest)
	await(stopRequest)
	select {
	case <-gitPlannerREQ:
	case <-both.Done():
		t.Fatal("W2 planner did not connect alongside CI")
	}

	// Drive the exact Git feed operation used by the hourly repair and the
	// parity reaper while CI still owns its independent feed and sessions.
	pr := add(owner, nostr.KindGitPullRequest, nostr.Tags{{"a", coord.String()}, {"c", commit}})
	for _, ev := range []nostr.Event{pr, trigger} {
		if ev.ID == trigger.ID {
			git("update-ref", "-d", "refs/heads/main")
		}
		if err := syncService.ApplyGitFeed(ctx, admission, repoadmission.FeedItem{EventID: ev.ID.Hex(), Event: ev, Coordinate: coord, Visible: true}); err != nil {
			t.Fatal(err)
		}
	}
	stale := strings.Repeat("f", 64)
	git("update-ref", "refs/nostr/"+stale, commit)
	if err := db.TrackParityRef(ctx, store.PendingNostrRef{EventID: stale, TipSHA: commit, GiteaRepoID: 1, Owner: "owner", RepoName: "repo", FirstSeenAt: now.Add(-21 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if err := admission.ReapParityRefs(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if refs := git("for-each-ref", "--format=%(refname)", "refs/nostr"); refs != "refs/nostr/"+pr.ID.Hex() {
		t.Fatalf("unexpected surviving Git PR refs: %s", refs)
	}
	if git("rev-parse", "refs/heads/main") != commit {
		t.Fatal("Git repair lost signed state commit")
	}
	for _, ev := range []nostr.Event{trigger, job, pr, request, stopRequest} {
		checkVisible(ev, true)
	}
	if ids, err := ledger.ObservedJobIDs(ctx, runID); err != nil || len(ids) != 1 || ids[0] != job.ID.Hex() {
		t.Fatalf("Git maintenance changed CI evidence: %v %v", ids, err)
	}
	var standing []string
	if err := ledger.StandingControls(ctx, coord.String(), func(c store.ParityCIControl) bool { standing = append(standing, c.EventID); return true }); err != nil {
		t.Fatal(err)
	}
	if len(standing) != 2 {
		t.Fatalf("missing or duplicate control records: %v", standing)
	}
}
