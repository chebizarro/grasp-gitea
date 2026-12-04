//go:build full

package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/hiveci"
	"github.com/sharegap/grasp-gitea/internal/loom"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type acceptedCIRecorder struct{ statuses []loom.Status }

func (s *acceptedCIRecorder) Claim(_ context.Context, status loom.Status) (bool, error) {
	s.statuses = append(s.statuses, status)
	return true, nil
}
func (s *acceptedCIRecorder) Set(_ context.Context, status loom.Status) error {
	s.statuses = append(s.statuses, status)
	return nil
}

type acceptedCIAuthorizer func(context.Context, store.Mapping, string) (bool, error)

func (fn acceptedCIAuthorizer) IsWorkflowAuthorAuthorized(ctx context.Context, m store.Mapping, author string) (bool, error) {
	return fn(ctx, m, author)
}

func TestGRASP01AcceptedHiveCIClaimsAdmissionResolvedTenant(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const identifier = "same"
	const workflow = ".gitea/workflows/ci.yml"
	owner, maintainer := nostr.SecretKey{31: 1}, nostr.SecretKey{31: 2}
	pubA, pubB := owner.Public(), maintainer.Public()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "bridge.sqlite")
	ledger, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	source := filepath.Join(dir, "source")
	git("init", "-q", source)
	write(filepath.Join(source, workflow), "name: test\non: [push]\njobs: {}\n", 0600)
	git("-C", source, "add", workflow)
	git("-C", source, "-c", "user.name=W1 test", "-c", "user.email=w1@example.test", "commit", "-qm", "workflow fixture")
	commit := git("-C", source, "rev-parse", "HEAD")
	repos := filepath.Join(dir, "repositories")
	repoA, repoB := filepath.Join(repos, "tenant-a", identifier+".git"), filepath.Join(repos, "tenant-b", identifier+".git")
	git("init", "-q", "--bare", repoA)          // target initially lacks the state commit
	git("clone", "-q", "--bare", source, repoB) // signer owns the same identifier and already has the commit
	for _, m := range []store.Mapping{
		{Npub: nip19.EncodeNpub(pubA), Pubkey: pubA.Hex(), RepoID: identifier, Owner: "tenant-a", RepoName: identifier, TenantHost: "a.example", GiteaRepoID: 1, HookInstalled: true},
		{Npub: nip19.EncodeNpub(pubB), Pubkey: pubB.Hex(), RepoID: identifier, Owner: "tenant-b", RepoName: identifier, TenantHost: "b.example", GiteaRepoID: 2, HookInstalled: true},
	} {
		if err := ledger.UpsertMapping(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var admission *repoadmission.Service
	resolve := makeStateEventResolver(ledger, func(ctx context.Context, id string) ([]nostr.Event, error) {
		var anns []nostr.Event
		for ev := range admission.Query(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": []string{id}}}, 500) {
			anns = append(anns, ev)
		}
		return anns, nil
	}, "", true)
	rules := repoadmission.Rules{RepositoriesDir: repos, Ledger: ledger, ResolveState: resolve}
	admission = repoadmission.New(ledger, raw, rules.Evaluate, nil)
	relay := khatru.NewRelay()
	wireEmbeddedAdmission(ctx, relay, admission, "ws://test.example")
	add := func(key nostr.SecretKey, kind nostr.Kind, tags nostr.Tags, wantHeld bool) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: 100, Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		skip, err := relay.AddEvent(ctx, ev)
		if err != nil || skip != wantHeld {
			t.Fatalf("add kind %s: skip broadcast=%t err=%v", kind, skip, err)
		}
		return ev
	}
	add(owner, nostr.KindRepositoryAnnouncement, nostr.Tags{{"d", identifier}, {"maintainers", pubB.Hex()}}, false)
	add(maintainer, nostr.KindRepositoryAnnouncement, nostr.Tags{{"d", identifier}}, false)
	coordinate := "30617:" + pubA.Hex() + ":" + identifier
	state := add(maintainer, nostr.KindRepositoryState, nostr.Tags{{"d", identifier}, {"a", coordinate}, {"refs/heads/main", commit}}, true)
	filter := nostr.Filter{IDs: []nostr.ID{state.ID}}
	for range relay.QueryStored(ctx, filter) {
		t.Fatal("held state was served")
	}
	if n, err := relay.Count(ctx, filter); n != 0 || err != nil {
		t.Fatalf("held state count: %d, %v", n, err)
	}
	if held, err := ledger.Admission(ctx, state.ID.Hex()); err != nil || held.Phase != "held" || held.Coordinate != coordinate {
		t.Fatalf("wrong durable hold: %+v, %v", held, err)
	}
	git("--git-dir", repoA, "fetch", "-q", source, "HEAD")
	var promoted []nostr.ID
	if err := admission.Promote(ctx, func(ev nostr.Event) { promoted = append(promoted, ev.ID) }); err != nil {
		t.Fatal(err)
	}
	if len(promoted) != 1 || promoted[0] != state.ID {
		t.Fatalf("promoted %v", promoted)
	}
	if n, err := relay.Count(ctx, filter); n != 1 || err != nil {
		t.Fatalf("promoted state count: %d, %v", n, err)
	}

	actPath, launches := filepath.Join(dir, "fake-act"), filepath.Join(dir, "launches")
	t.Setenv("W1_ACT_LAUNCH_LOG", launches)
	write(actPath, "#!/bin/sh\nset -eu\ngit rev-parse --path-format=absolute --git-common-dir >> \"$W1_ACT_LAUNCH_LOG\"\n", 0700)
	runner := hiveci.New(hiveci.Config{Enabled: true, ActPath: actPath, TriggerRepos: []string{"*"}}, ledger, repos, slog.Default())
	runner.SetWorkflowAuthorizer(acceptedCIAuthorizer(func(_ context.Context, m store.Mapping, author string) (bool, error) {
		return m.Pubkey == pubA.Hex() && author == pubB.Hex(), nil
	}))
	sink := &acceptedCIRecorder{}
	runner.SetStatusSink(sink, "hive-ci")
	runner.SetSharedClaims(ledger.CIClaims())
	feedCtx, stopFeed := context.WithCancel(ctx)
	done := make(chan struct{})
	handled := make(chan error, 1)
	go func() {
		defer close(done)
		admission.RunConsumer(feedCtx, "hive-ci", slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			err := handleAcceptedHiveCI(ctx, ledger, runner, item)
			if item.EventID == state.ID.Hex() {
				if err == nil {
					err = handleAcceptedHiveCI(ctx, ledger, runner, item)
				} // a replay must not win the same shared claim
				handled <- err
			}
			return err
		})
	}()
	defer func() { stopFeed(); <-done }()
	select {
	case err := <-handled:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stopFeed()
	<-done
	if len(sink.statuses) != 2 || sink.statuses[0].State != store.LoomStatusPending || sink.statuses[1].State != store.LoomStatusSuccess {
		t.Fatalf("wrong pending/terminal statuses: %+v", sink.statuses)
	}
	for _, status := range sink.statuses {
		if status.Ref.Owner != "tenant-a" || status.Ref.RepoName != identifier || status.Ref.CommitSHA != commit {
			t.Fatalf("status used wrong target: %+v", status)
		}
	}
	log, err := os.ReadFile(launches)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := filepath.EvalSymlinks(strings.TrimSpace(string(log)))
	if err != nil {
		t.Fatalf("expected one act launch in tenant A, got %q: %v", log, err)
	}
	want, err := filepath.EvalSymlinks(repoA)
	if err != nil || actual != want {
		t.Fatalf("act git directory = %s, want %s, err = %v", actual, want, err)
	}
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var claimed, key, backend, conclusion string
	if err := db.QueryRowContext(ctx, `SELECT coordinate,claim_key,backend,conclusion FROM ci_runs WHERE trigger_id=?`, state.ID.Hex()).Scan(&claimed, &key, &backend, &conclusion); err != nil {
		t.Fatal(err)
	}
	short := pubA.Hex() + ":" + identifier
	if claimed != short || key != store.LegacyCIKey(short, state.ID.Hex(), commit, workflow, "push") || backend != "legacy-local" || conclusion != store.LoomStatusSuccess {
		t.Fatalf("wrong shared execution claim: coordinate=%s key=%s backend=%s conclusion=%s", claimed, key, backend, conclusion)
	}
	var wrong int
	if err := db.QueryRowContext(ctx, `SELECT 1 FROM ci_runs WHERE coordinate=?`, pubB.Hex()+":"+identifier).Scan(&wrong); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("tenant B obtained a claim: %v", err)
	}
}
