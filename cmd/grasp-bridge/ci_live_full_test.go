//go:build full

package main

import (
	"context"
	"database/sql"
	"errors"
	"iter"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCILiveOnlyAndEarlyJobAttribution(t *testing.T) {
	ctx := t.Context()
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
	rules := repoadmission.Rules{RepositoriesDir: dir, Ledger: db, Config: config.ParityConfig{GRASPCIEnabled: true}, Listed: func(nostr.Event) bool { return true }}
	var admission *repoadmission.Service
	rules.Query = func(ctx context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] {
		return admission.Query(ctx, f, n)
	}
	rules.CoordinateOf = func(ctx context.Context, ev nostr.Event) (string, bool, error) { return admission.Visible(ctx, ev) }
	now := time.Now()
	admission = repoadmission.New(db, backend, rules.Evaluate, nil, repoadmission.WithClock(func() time.Time { return now }))
	relay := khatru.NewRelay()
	wireEmbeddedAdmission(ctx, relay, admission, "ws://local.example")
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
	add(owner, 30617, nostr.Tags{{"d", "repo"}})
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
	workflow := graspci.WorkflowIntent{Commit: strings.Repeat("a", 40), Path: "workflows/ci.yml", SHA256: strings.Repeat("b", 64), Family: "act", Backend: "test", Jobs: []string{"build"}, Binding: []byte(`{"schema_version":1}`), Plan: []byte(`{"schema_version":1}`)}
	trigger := nostr.Event{Kind: 30618, CreatedAt: nostr.Timestamp(now.Unix()), Tags: nostr.Tags{{"d", coord.RepoID}}}
	if err := trigger.Sign(owner); err != nil {
		t.Fatal(err)
	}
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
			case sink <- intake.HandleAccepted(ctx, item.Event, item.Coordinate, graspci.Provenance{Relay: item.SourceRelay}):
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
	checkVisible(old, false) // lifecycle off uses NIP-40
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
	if err := admission.ApplyCIStatusWithdrawal(t.Context(), deletion); err != nil {
		t.Fatal(err)
	}
	checkVisible(current, false)

}
