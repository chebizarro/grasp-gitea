//go:build full

package repoadmission

import (
	"context"
	"database/sql"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestRepositoryLifecycleRecovery(t *testing.T) {
	t.Run("direct journal boundaries", testLifecycleDirectAdmissionRecoversAtJournalBoundaries)
	t.Run("request retention", testLifecyclePreemptiveGateUsesRelayClock)
	t.Run("surviving maintainer path", testLifecycleMultiMaintainer)
	t.Run("archive failure isolates repository", testLifecycleArchiveIsolation)
	t.Run("rollback leaves foreign wire incumbent", testLifecycleForeignIncumbent)
	t.Run("vanish and disrespector", testLifecycleVanishModes)
	t.Run("retained state rollback", func(t *testing.T) { testLifecycleStateRollback(t, false, "") })
	t.Run("park then hydrate", func(t *testing.T) { testLifecycleStateRollback(t, true, "") })
	for _, phase := range []string{"lifecycle-archive", "lifecycle-rollback-git", "lifecycle-rollback-lmdb"} {
		t.Run(phase, func(t *testing.T) { testLifecycleStateRollback(t, false, phase) })
	}
}

func testLifecycleForeignIncumbent(t *testing.T) {
	ctx := t.Context()
	ledger, backend := openAdmission(t, t.TempDir())
	incumbent := signed(t, 30618, 10, 1, nostr.Tag{"d", "repo"})
	other := coordinate((nostr.SecretKey{31: 2}).Public(), "repo")
	s := New(ledger, backend, func(context.Context, Input) (Decision, error) { return Decision{Coordinate: other}, nil }, nil)
	submit(t, s, incumbent, true)
	candidate := signed(t, 30618, 11, 1, nostr.Tag{"d", "repo"})
	parked := coordinate(candidate.PubKey, "repo")
	if err := s.installRetainedState(ctx, "revival", "owner", store.AdmissionRecord{ID: candidate.ID.Hex(), Coordinate: parked.String()}, candidate); !errors.Is(err, ErrRejected) {
		t.Fatalf("cross-placement replacement: %v", err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{incumbent.ID, candidate.ID}}, incumbent.ID)
}

func testLifecycleArchiveIsolation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ledger, backend := openAdmission(t, t.TempDir())
	life, err := repolifecycle.New("wss://relay.example", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	owner := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(owner.PubKey, "repo")
	policy := func(_ context.Context, in Input) (Decision, error) {
		if in.Event.ID == owner.ID {
			return Decision{Coordinate: coord, Disposition: "listed"}, nil
		}
		return Decision{}, nil
	}
	entered, release := make(chan struct{}), make(chan struct{})
	diskErr := errors.New("archive storage unavailable")
	s := New(ledger, backend, policy, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(ctx context.Context, _ store.LifecycleHeldRecord) error {
		close(entered)
		select {
		case <-release:
			return diskErr
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	submit(t, s, owner, true)
	request := signed(t, 5, 2, 1, nostr.Tag{"e", owner.ID.Hex()})
	done := make(chan error, 1)
	go func() { _, err := s.Submit(ctx, Input{Event: request}); done <- err }()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	unrelated := signed(t, 10317, 3, 2)
	if ok, err := s.Submit(ctx, Input{Event: unrelated}); err != nil || !ok {
		t.Fatalf("unrelated admission blocked by archive: %v %v", ok, err)
	}
	close(release)
	if err := <-done; !errors.Is(err, diskErr) {
		t.Fatalf("archive failure: %v", err)
	}
	s = New(ledger, backend, policy, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return diskErr }))
	if err := s.Recover(ctx); err != nil {
		t.Fatalf("archive failure fenced restart: %v", err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{owner.ID, request.ID}})
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{unrelated.ID}}, unrelated.ID)
	if cutoff, err := ledger.LifecycleRevivalCutoff(ctx, coord.String()); err != nil || cutoff.Valid {
		t.Fatalf("incomplete archive permitted revival: %v %v", cutoff, err)
	}
}

func testLifecycleMultiMaintainer(t *testing.T) {
	ledger, backend := openAdmission(t, t.TempDir())
	life, err := repolifecycle.New("wss://relay.example", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	independent := signed(t, 10317, 1, 3)
	a, b := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"q", independent.ID.Hex()}), signed(t, 30617, 1, 2, nostr.Tag{"d", "repo"})
	ca, cb := coordinate(a.PubKey, "repo"), coordinate(b.PubKey, "repo")
	policy := func(_ context.Context, in Input) (Decision, error) {
		switch in.Event.ID {
		case a.ID:
			return Decision{Coordinate: ca, Disposition: "listed"}, nil
		case b.ID:
			return Decision{Coordinate: cb, Disposition: "listed"}, nil
		}
		if in.Event.Kind == 1621 {
			return Decision{Coordinate: ca}, nil
		}
		return Decision{}, nil
	}
	s := New(ledger, backend, policy, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return nil }))
	submit(t, s, independent, true)
	submit(t, s, a, true)
	submit(t, s, b, true)
	both := signed(t, 1621, 3, 3, nostr.Tag{"a", ca.String()}, nostr.Tag{"a", cb.String()})
	orphan := signed(t, 1621, 3, 4, nostr.Tag{"a", ca.String()})
	submit(t, s, both, true)
	submit(t, s, orphan, true)
	request := signed(t, 5, 4, 1, nostr.Tag{"a", ca.String()})
	submit(t, s, request, true)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{a.ID, b.ID, both.ID, orphan.ID}}, b.ID, both.ID)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{independent.ID}}, independent.ID)
	if coord, visible, err := s.Visible(t.Context(), both); err != nil || !visible || coord != cb.String() {
		t.Fatalf("surviving path: %s %v %v", coord, visible, err)
	}
	if parked, err := ledger.IsCoordinateParked(t.Context(), ca.String()); err != nil || !parked {
		t.Fatalf("removed path not parked: %v %v", parked, err)
	}
	if next, err := s.Count(t.Context(), nostr.Filter{IDs: []nostr.ID{a.ID, orphan.ID}}); err != nil || next != 0 {
		t.Fatalf("COUNT leaks orphan: %v %v", next, err)
	}
}

func testLifecycleVanishModes(t *testing.T) {
	for _, tc := range []struct {
		name, scope         string
		disrespect, removed bool
	}{
		{"different relay", "wss://relay.example/other", false, false}, {"global", "ALL_RELAYS", false, true}, {"this relay", "wss://relay.example", false, true}, {"disrespector", "ALL_RELAYS", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ledger, backend := openAdmission(t, t.TempDir())
			life, err := repolifecycle.New("wss://relay.example", tc.disrespect, nil)
			if err != nil {
				t.Fatal(err)
			}
			s := New(ledger, backend, func(context.Context, Input) (Decision, error) { return Decision{}, nil }, nil, WithLifecycle(life, 90*24*time.Hour))
			old, foreign := signed(t, 1, 1, 1), signed(t, 1, 1, 2)
			submit(t, s, old, true)
			submit(t, s, foreign, true)
			request := signed(t, 62, 2, 1, nostr.Tag{"relay", tc.scope})
			submit(t, s, request, true)
			if tc.removed {
				queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{old.ID, foreign.ID}}, foreign.ID)
			} else {
				queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{old.ID}}, old.ID)
			}
			future := signed(t, 1, 3, 1)
			if tc.removed {
				if _, err := s.Submit(t.Context(), Input{Event: future}); !errors.Is(err, ErrRejected) {
					t.Fatalf("future author gate: %v", err)
				}
			} else {
				submit(t, s, future, true)
			}
			queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{request.ID}}, request.ID)
		})
	}
}

func testLifecycleStateRollback(t *testing.T, missing bool, interruptedAt string) {
	ctx := t.Context()
	dir := t.TempDir()
	repository, peer := filepath.Join(dir, "repository.git"), filepath.Join(dir, "peer.git")
	git := func(path string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir", path}, args...)...)
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, raw)
		}
		return strings.TrimSpace(string(raw))
	}
	for _, path := range []string{repository, peer} {
		git(path, "init", "--bare")
		git(path, "config", "user.name", "Test")
		git(path, "config", "user.email", "test@example.invalid")
	}
	newOID := git(repository, "commit-tree", git(repository, "mktree"), "-m", "current")
	oldOID := git(peer, "commit-tree", git(peer, "mktree"), "-m", "retained")
	git(peer, "update-ref", "refs/heads/main", oldOID)
	git(repository, "fetch", "--no-write-fetch-head", peer, "refs/heads/main")
	git(repository, "update-ref", "refs/heads/main", newOID)
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	life, err := repolifecycle.New("wss://relay.example", false, clock)
	if err != nil {
		t.Fatal(err)
	}
	ledger, backend := openAdmission(t, dir)
	owner := signed(t, 30617, 9, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://git.example/repo"})
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.PubKey.Hex(), RepoID: "repo"}
	if err := ledger.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner.PubKey), Pubkey: owner.PubKey.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	var s *Service
	policy := func(ctx context.Context, in Input) (Decision, error) {
		switch in.Event.Kind {
		case 30617:
			return Decision{Coordinate: coord, Disposition: "listed"}, nil
		case 30618:
			for a := range s.PolicyQuery(ctx, nostr.Filter{Kinds: []nostr.Kind{30617}, Authors: []nostr.PubKey{in.Event.PubKey}}, 1) {
				if a.PubKey == owner.PubKey && a.Tags.GetD() == coord.RepoID {
					return Decision{Coordinate: coord, RepoPath: repository}, nil
				}
			}
			return Decision{}, rejected("no owner proof")
		default:
			return Decision{}, nil
		}
	}
	s = New(ledger, backend, policy, nil, WithLifecycle(life, 90*24*time.Hour), WithClock(clock), WithLifecycleArchive(func(ctx context.Context, r store.LifecycleHeldRecord) error {
		return repolifecycle.WriteArchive(ctx, dir, r.ArchivePath, repository)
	}), WithLifecycleArchiveExpiry(func(path string) error { return repolifecycle.RemoveArchive(dir, path) }), WithLifecycleRollback(func(ctx context.Context, _ string, ev nostr.Event, finalize func() error) error {
		if err := repolifecycle.ReconcileParkedRefs(ctx, repository, ev, nil); err != nil {
			return err
		}
		return finalize()
	}))
	submit(t, s, owner, true)
	old := signed(t, 30618, 10, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", oldOID})
	current := signed(t, 30618, 11, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", newOID})
	submit(t, s, old, true)
	submit(t, s, current, true)
	if missing {
		git(repository, "prune", "--expire=now")
		if _, err := exec.CommandContext(ctx, "git", "--git-dir", repository, "cat-file", "-e", oldOID).Output(); err == nil {
			t.Fatal("fixture did not remove the unreferenced old object")
		}
	}
	request := signed(t, 5, 12, 1, nostr.Tag{"e", current.ID.Hex()})
	if interruptedAt == "" {
		submit(t, s, request, true)
	} else {
		stop := errors.New("interrupted repository transition")
		s.checkpoint = func(phase string) error {
			if phase == interruptedAt {
				return stop
			}
			return nil
		}
		if _, err := s.Submit(ctx, Input{Event: request}); !errors.Is(err, stop) {
			t.Fatalf("did not reach %s: %v", interruptedAt, err)
		}
		queryIDs(t, s, nostr.Filter{Kinds: []nostr.Kind{30617, 30618}})
		s.checkpoint = nil
		if err := s.Recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if missing {
		queryIDs(t, s, nostr.Filter{Kinds: []nostr.Kind{30617, 30618}})
		if parked, err := ledger.IsCoordinateParked(ctx, coord.String()); err != nil || !parked {
			t.Fatalf("coordinate not parked: %v %v", parked, err)
		}
		held, err := ledger.Admission(ctx, old.ID.Hex())
		if err != nil {
			t.Fatal(err)
		}
		demand, err := s.CurrentGitDemand(ctx, held)
		if err != nil || !demand.Held || demand.RepoPath != repository {
			t.Fatalf("hydration demand: %+v, %v", demand, err)
		}
		if err := s.WithGitDestination(ctx, demand, func(path string) error {
			git(path, "fetch", "--no-write-fetch-head", peer, "refs/heads/main")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.PromoteGitDemand(ctx, old.ID.Hex()); err != nil {
			t.Fatal(err)
		}
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{current.ID, old.ID}}, old.ID)
	if tip := git(repository, "rev-parse", "refs/heads/main"); tip != oldOID {
		t.Fatalf("old state did not reconcile refs: %s", tip)
	}
	if _, err := s.Submit(ctx, Input{Event: current}); !errors.Is(err, ErrRejected) {
		t.Fatalf("stale active state replay: %v", err)
	}
	if !missing {
		return
	}
	removeOwner := signed(t, 5, 20, 1, nostr.Tag{"e", owner.ID.Hex()})
	submit(t, s, removeOwner, true)
	now = now.Add(400 * 24 * time.Hour)
	if err := s.ExpireLifecycleRequests(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Admission(ctx, removeOwner.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("request did not expire: %v", err)
	}
	if rows, err := ledger.LifecycleHeldForRequest(ctx, removeOwner.ID.Hex()); err != nil || len(rows) != 0 {
		t.Fatalf("holding did not expire: %v %v", rows, err)
	}
	archives, err := filepath.Glob(filepath.Join(dir, ".archive", "*", "*.tar.gz"))
	if err != nil || len(archives) != 0 {
		t.Fatalf("expired archives: %v %v", archives, err)
	}
	if cutoff, err := ledger.LifecycleRevivalCutoff(ctx, coord.String()); err != nil || !cutoff.Valid || cutoff.Int64 != 20 {
		t.Fatalf("cutoff did not survive expiry: %v %v", cutoff, err)
	}
	stale := signed(t, 30617, 19, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://git.example/repo"})
	if _, err := s.Submit(ctx, Input{Event: stale}); !errors.Is(err, ErrRejected) || !strings.Contains(err.Error(), "stale relisting") {
		t.Fatalf("expired request allowed stale relist: %v", err)
	}
	queryIDs(t, s, nostr.Filter{Kinds: []nostr.Kind{30617, 30618}})
	freshOwner := signed(t, 30617, 30, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://git.example/repo"})
	submit(t, s, freshOwner, false)
	queryIDs(t, s, nostr.Filter{Kinds: []nostr.Kind{30617, 30618}})
	freshState := signed(t, 30618, 31, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", newOID})
	submit(t, s, freshState, false)
	if err := s.PromoteGitDemand(ctx, freshState.ID.Hex()); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{freshOwner.ID, freshState.ID}}, freshOwner.ID, freshState.ID)
	if tip := git(repository, "rev-parse", "refs/heads/main"); tip != newOID {
		t.Fatalf("relisting did not apply fresh state: %s", tip)
	}
}

func testLifecycleDirectAdmissionRecoversAtJournalBoundaries(t *testing.T) {
	for _, phase := range []string{"before-intent", "intent", "lifecycle-cleanup", "lmdb", "finalize"} {
		t.Run(phase, func(t *testing.T) {
			dir := t.TempDir()
			now := time.Unix(1_800_000_000, 0)
			life, err := repolifecycle.New("wss://relay.example", false, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			ledger, backend := openAdmission(t, dir)
			loose := func(context.Context, Input) (Decision, error) { return Decision{}, nil }
			s := New(ledger, backend, loose, nil, WithLifecycle(life, 90*24*time.Hour), WithClock(func() time.Time { return now }))
			target := signed(t, 39844, 10, 1, nostr.Tag{"d", "repo"})
			submit(t, s, target, true)
			foreign := signed(t, 5, 20, 2, nostr.Tag{"e", target.ID.Hex()})
			if _, err := s.Submit(t.Context(), Input{Event: foreign}); !errors.Is(err, ErrRejected) {
				t.Fatalf("foreign deletion: %v", err)
			}
			request := signed(t, 5, 20, 1, nostr.Tag{"a", repolifecycle.WireAddress(target)})
			crash := errors.New("simulated interruption")
			s.checkpoint = func(at string) error {
				if at == phase {
					return crash
				}
				return nil
			}
			if _, err := s.Submit(t.Context(), Input{Event: request}); !errors.Is(err, crash) {
				t.Fatalf("request did not reach %s: %v", phase, err)
			}
			if phase != "before-intent" {
				queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{target.ID}})
			}
			s = New(ledger, backend, loose, nil, WithLifecycle(life, 90*24*time.Hour), WithClock(func() time.Time { return now }))
			if err := s.Recover(t.Context()); err != nil {
				t.Fatal(err)
			}
			if phase == "before-intent" {
				submit(t, s, request, true)
			}
			queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{request.ID}}, request.ID)
			if _, err := s.Submit(t.Context(), Input{Event: target}); !errors.Is(err, ErrRejected) {
				t.Fatalf("stale replay: %v", err)
			}
			newer := signed(t, 39844, 21, 1, nostr.Tag{"d", "repo"})
			submit(t, s, newer, true)
			queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{target.ID, newer.ID}}, newer.ID)
		})
	}
}

func testLifecyclePreemptiveGateUsesRelayClock(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	life, err := repolifecycle.New("wss://relay.example", false, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	ledger, backend := openAdmission(t, t.TempDir())
	loose := func(context.Context, Input) (Decision, error) { return Decision{}, nil }
	s := New(ledger, backend, loose, nil, WithLifecycle(life, 90*24*time.Hour), WithClock(func() time.Time { return now }))
	target := signed(t, 1, 10, 1)
	request := signed(t, 5, 20, 1, nostr.Tag{"e", target.ID.Hex()})
	submit(t, s, request, true)
	now = now.Add(30 * 24 * time.Hour)
	if err := s.ExpireLifecycleRequests(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s.hasRaw(request.ID) {
		t.Fatal("unserved request still occupies LMDB")
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{request.ID}})
	if _, err := s.Submit(t.Context(), Input{Event: target}); !errors.Is(err, ErrRejected) {
		t.Fatalf("late target: %v", err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{request.ID}}, request.ID)
	// A distinct request that deleted stored data has an independent hold
	// deadline; expiring its held payload must not remove its live gate.
	stored := signed(t, 1, 11, 2)
	submit(t, s, stored, true)
	deletion := signed(t, 5, 21, 2, nostr.Tag{"e", stored.ID.Hex()})
	submit(t, s, deletion, true)
	now = now.Add(90 * 24 * time.Hour)
	if err := s.ExpireLifecycleRequests(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.Admission(t.Context(), stored.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("holding payload not expired: %v", err)
	}
	if _, err := s.Submit(t.Context(), Input{Event: stored}); !errors.Is(err, ErrRejected) {
		t.Fatalf("holding expiry lost gate: %v", err)
	}
	now = now.Add(360 * 24 * time.Hour)
	if err := s.ExpireLifecycleRequests(t.Context()); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{request.ID, deletion.ID}})
	submit(t, s, request, true)
}
