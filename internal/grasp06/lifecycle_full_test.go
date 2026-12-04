//go:build full

package grasp06

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestGRASP06SubmissionLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	const relay = "wss://relay.example"
	dbPath := filepath.Join(dir, "ledger.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend := &lmdb.LMDBBackend{Path: filepath.Join(dir, "relay")}
	if err := backend.Init(); err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	hosted := filepath.Join(dir, "gitea")
	repo := filepath.Join(hosted, "tenant", "repo.git")
	if err := os.MkdirAll(repo, 0700); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	git := func(cwd string, want bool, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git(repo, true, "init", "--bare", "--object-format=sha1")
	git(work, true, "init", "--object-format=sha1")
	commit := func(msg string) string {
		return git(work, true, "-c", "user.name=Tests", "-c", "user.email=test@example.invalid", "commit-tree", git(work, true, "mktree"), "-m", msg)
	}
	base, tip, otherTip, stagedTip := commit("base"), commit("one"), commit("two"), commit("staged")
	git(work, true, "push", repo, base+":refs/heads/main")
	owner, alice, bob := (nostr.SecretKey{31: 1}), (nostr.SecretKey{31: 2}), (nostr.SecretKey{31: 3})
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}
	mapping := store.Mapping{Npub: nip19.EncodeNpub(owner.Public()), Pubkey: coord.OwnerPubkey, RepoID: coord.RepoID, Owner: "Tenant", RepoName: "Repo", GiteaRepoID: 1, HookInstalled: true}
	if err := db.UpsertMapping(ctx, mapping); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	origin := "http://" + server.Listener.Addr().String()
	s, err := New(filepath.Join(dir, "prs"), origin, 1<<20, 16<<20, 2, db, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	routes := api.New(config.Config{FullProxyEnabled: true, ParityConfig: config.ParityConfig{GRASPLifecycleEnabled: true}}, nil, nil, db, slog.Default())
	routes.SetContributorGit(s)
	server.Config.Handler = routes.Handler()
	server.Start()
	defer server.Close()
	provision := provisioner.New(config.Config{DBPath: dbPath, GiteaRepositoriesDir: hosted}, db, db, nil, nil, hooks.NewInstaller(hosted, "/bin/true", relay), nil, slog.Default())
	placement := func(c nostrauthz.RepositoryCoordinate, fn func() error) error {
		pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		return provision.WithRepositoryPlacement(pk, c.RepoID, fn)
	}
	life, err := repolifecycle.New(relay, false, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var admission *repoadmission.Service
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true, GRASP06Enabled: true, GRASPLifecycleEnabled: true}, Contributor: s.Policy(), Ledger: db, RepositoriesDir: hosted, Listed: func(nostr.Event) bool { return true }, ResolveState: func(ctx context.Context, state *nostr.Event) (store.Mapping, error) {
		for ann := range admission.PolicyQuery(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{state.PubKey}, Tags: nostr.TagMap{"d": {state.Tags.GetD()}}}, 1) {
			if ann.PubKey == owner.Public() {
				return mapping, nil
			}
		}
		return store.Mapping{}, nostrauthz.ErrUnauthorized
	}}
	admission = repoadmission.New(db, backend, rules.Evaluate, placement, repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stage")), repoadmission.WithLifecycle(life, 90*24*time.Hour), repoadmission.WithLifecycleArchive(provision.ArchiveLifecyclePlacement), repoadmission.WithLifecycleRollback(provision.RollbackLifecycleState), repoadmission.WithLifecyclePRRetirement(func(ctx context.Context, target store.LifecycleHeldRecord) error {
		if err := provision.RetireLifecyclePR(ctx, target); err != nil {
			return err
		}
		return s.RetireLifecycleSubmission(ctx, target)
	}))
	s.BindAdmission(admission)
	seq := nostr.Timestamp(1)
	sign := func(key nostr.SecretKey, kind nostr.Kind, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: seq, Tags: tags}
		seq++
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	submit := func(ev nostr.Event, want bool) {
		t.Helper()
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Client}); ok != want || err != nil {
			t.Fatalf("submit kind %d: %v %v", ev.Kind, ok, err)
		}
	}
	clone := func(key nostr.SecretKey) string {
		return origin + "/prs/" + nip19.EncodeNpub(key.Public()) + "/repo.git"
	}
	pr := func(key nostr.SecretKey, oid string) nostr.Event {
		return sign(key, nostr.KindGitPullRequest, nostr.Tag{"a", coord.String()}, nostr.Tag{"clone", clone(key)}, nostr.Tag{"c", oid})
	}
	push := func(key nostr.SecretKey, ev nostr.Event, want bool) {
		t.Helper()
		git(work, want, "push", clone(key), commitOf(ev)+":"+refPrefix+ev.ID.Hex())
	}
	assertRef := func(cwd string, ev nostr.Event, want bool) {
		t.Helper()
		git(cwd, want, "show-ref", "--verify", "--quiet", refPrefix+ev.ID.Hex())
	}
	observed := make(chan repoadmission.FeedItem, 32)
	worker, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	defer func() { stop(); <-stopped }()
	go func() {
		defer close(stopped)
		admission.RunConsumer(worker, "submission-lifecycle", s.logger, func(ctx context.Context, item repoadmission.FeedItem) error {
			if err := s.Mirror(ctx, item, hosted, placement, admission); err != nil {
				return err
			}
			select {
			case observed <- item:
			case <-ctx.Done():
			}
			return nil
		})
	}()
	await := func(ev nostr.Event, requireRevival bool) {
		t.Helper()
		for {
			select {
			case item := <-observed:
				if item.EventID == ev.ID.Hex() && item.Visible && (!requireRevival || strings.HasPrefix(item.TransitionID, "lifecycle-rollback:")) {
					return
				}
			case <-ctx.Done():
				t.Fatalf("missing accepted feed item %s: %v", ev.ID, ctx.Err())
			}
		}
	}
	ann := func() nostr.Event {
		return sign(owner, nostr.KindRepositoryAnnouncement, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://git.example/repo.git"})
	}
	// The contributor may sign for the same tip already present in hosted
	// storage, but a submission that never mirrored must not touch it.
	git(work, true, "push", repo, stagedTip+":refs/heads/temporary")
	git(repo, true, "update-ref", "-d", "refs/heads/temporary", stagedTip)
	unmirrored := pr(alice, stagedTip)
	push(alice, unmirrored, true)
	submit(unmirrored, true)
	await(unmirrored, false)
	assertRef(repo, unmirrored, false)
	git(repo, true, "update-ref", refPrefix+unmirrored.ID.Hex(), base)
	if err := admission.ReapParityRefs(ctx, hosted); err != nil {
		t.Fatal(err)
	}
	assertRef(repo, unmirrored, false)
	// Older builds could already have recorded that mismatched observation.
	if err := admission.TrackPRRef(ctx, coord, unmirrored.ID.Hex(), base); err != nil {
		t.Fatal(err)
	}
	localOnly := sign(alice, repolifecycle.KindDeletion, nostr.Tag{"e", unmirrored.ID.Hex()})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: localOnly}); ok || err == nil {
		t.Fatalf("scratch-only ref cleanup not journaled: %v %v", ok, err)
	}
	if _, visible, writable, err := db.RepositoryAccess(ctx, coord.String()); err != nil || !visible || !writable {
		t.Fatalf("scratch-only receipt affected target: %v %v %v", visible, writable, err)
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	await(localOnly, false)
	git(repo, true, "cat-file", "-e", stagedTip+"^{commit}")

	submit(ann(), true)
	first, second := pr(alice, tip), pr(bob, otherTip)
	push(alice, first, true)
	submit(first, true)
	await(first, false)
	assertRef(repo, first, true)
	park := sign(owner, repolifecycle.KindDeletion, nostr.Tag{"a", coord.String()})
	submit(park, true)
	assertRef(repo, first, false)
	if parked, err := db.IsCoordinateParked(ctx, coord.String()); err != nil || !parked {
		t.Fatalf("parking: %v %v", parked, err)
	}
	if raw := git(work, true, "ls-remote", clone(alice)); raw != "" {
		t.Fatalf("parked clone has refs: %s", raw)
	}
	// No asynchronous timing assumption: even a queued visible item cannot write.
	if err := s.Mirror(ctx, repoadmission.FeedItem{Event: first, Coordinate: coord, Visible: true}, hosted, placement, admission); err != nil {
		t.Fatal(err)
	}
	assertRef(repo, first, false)
	push(bob, second, true)
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: second}); ok || !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatalf("new contribution while target parked: %v %v", ok, err)
	}
	assertRef(repo, second, false)
	if err := admission.ReapParityRefs(ctx, hosted); err != nil {
		t.Fatal(err)
	}
	if kept, err := db.HasContributorMirror(ctx, first.ID.Hex(), mapping.GiteaRepoID); err != nil || !kept {
		t.Fatalf("park lost mirror receipt: %v %v", kept, err)
	}

	submit(ann(), false) // fresh relist is held until complete signed refs
	state := sign(owner, nostr.KindRepositoryState, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", base})
	submit(state, false)
	if err := admission.PromoteGitDemand(ctx, state.ID.Hex()); err != nil {
		t.Fatal(err)
	}
	await(first, true)
	submit(second, true)
	await(second, false)
	assertRef(repo, first, true)
	assertRef(repo, second, true)

	staged := pr(alice, stagedTip)
	push(alice, staged, true)
	stageRow := candidate(scope{alice.Public().Hex(), "repo"}, staged.ID.Hex(), stagedTip)
	if _, err := os.Stat(s.stage(stageRow.Key)); err != nil {
		t.Fatal(err)
	}
	// A foreign request must not retire the owner or Bob's signed binding.
	foreign := sign(alice, repolifecycle.KindDeletion, nostr.Tag{"e", second.ID.Hex()})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: foreign}); ok || !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatalf("foreign deletion: %v %v", ok, err)
	}
	remove := sign(alice, repolifecycle.KindDeletion, nostr.Tag{"e", first.ID.Hex()}, nostr.Tag{"e", staged.ID.Hex()})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: remove}); ok || err == nil {
		t.Fatalf("ref cleanup not journaled: %v %v", ok, err)
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	await(remove, false)
	if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(s.stage(stageRow.Key)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage survived deletion: %v", err)
	}
	if _, err := db.Submission(ctx, first.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("submission quota not returned: %v", err)
	}
	if refs := git(work, true, "ls-remote", clone(alice)); refs != "" {
		t.Fatalf("deleted ref still served: %s", refs)
	}
	assertRef(repo, first, false)
	assertRef(repo, second, true)
	assertRawWantDenied(t, server.Client(), clone(alice), tip)
	push(alice, staged, false)
	fresh, extra := pr(alice, tip), pr(alice, stagedTip)
	push(alice, fresh, true)
	submit(fresh, true)
	await(fresh, false)
	push(alice, extra, true) // both slots are again usable
	vanish := sign(alice, repolifecycle.KindVanish, nostr.Tag{"relay", "ALL_RELAYS"})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: vanish}); ok || err == nil {
		t.Fatalf("vanish cleanup not journaled: %v %v", ok, err)
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	await(vanish, false)
	if err := s.sweep(ctx, admission.PromoteContributor); err != nil {
		t.Fatal(err)
	}
	if candidates, err := db.SubmissionCandidates(ctx, alice.Public().Hex(), "repo"); err != nil || len(candidates) != 0 {
		t.Fatalf("vanish left stages: %v %v", candidates, err)
	}
	if bindings, err := db.Submissions(ctx, alice.Public().Hex(), "repo"); err != nil || len(bindings) != 0 {
		t.Fatalf("vanish left bindings: %v %v", bindings, err)
	}
	assertRef(repo, fresh, false)
	assertRef(repo, second, true)
	if _, visible, writable, err := db.RepositoryAccess(ctx, coord.String()); err != nil || !visible || !writable {
		t.Fatalf("contributor action affected target: %v %v %v", visible, writable, err)
	}
	if _, err := admission.Submit(ctx, repoadmission.Input{Event: extra}); !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatalf("vanished contributor replay: %v", err)
	}
	push(alice, extra, false)
}
