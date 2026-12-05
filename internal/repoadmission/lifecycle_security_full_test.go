//go:build full

package repoadmission

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestLifecycleMaintainerCannotParkOwnersPlacement(t *testing.T) {
	ledger, backend := openAdmission(t, t.TempDir())
	life, _ := repolifecycle.New("wss://relay.example", false, nil)
	owner := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(owner.PubKey, "repo")
	s := New(ledger, backend, func(_ context.Context, in Input) (Decision, error) {
		if in.Event.Kind == 30617 || in.Event.Kind == 30618 {
			return Decision{Coordinate: coord, Disposition: "listed"}, nil
		}
		return Decision{}, nil
	}, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error {
		return errors.New("must not archive the owner's repository")
	}))
	submit(t, s, owner, true)
	state := signed(t, 30618, 2, 2, nostr.Tag{"d", "repo"})
	submit(t, s, state, true)
	submit(t, s, signed(t, 5, 3, 2, nostr.Tag{"e", state.ID.Hex()}), true)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{owner.ID, state.ID}}, owner.ID)
	if parked, err := ledger.IsCoordinateParked(t.Context(), coord.String()); err != nil || parked {
		t.Fatalf("owner placement parked: %v %v", parked, err)
	}
	if cutoff, err := ledger.LifecycleRevivalCutoff(t.Context(), coord.String()); err != nil || cutoff.Valid {
		t.Fatalf("foreign signer advanced cutoff: %v %v", cutoff, err)
	}
}

func TestLifecycleVanishSuppressesPendingArchiveIntent(t *testing.T) {
	ctx := t.Context()
	ledger, backend := openAdmission(t, t.TempDir())
	life, _ := repolifecycle.New("wss://relay.example", false, nil)
	announcement := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(announcement.PubKey, "repo")
	if err := ledger.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(announcement.PubKey), Pubkey: announcement.PubKey.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo", GiteaRepoID: 101, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	fail := true
	s := New(ledger, backend, func(_ context.Context, in Input) (Decision, error) {
		if in.Event.Kind == 30617 {
			return Decision{Coordinate: coord, Disposition: "archive"}, nil
		}
		return Decision{}, nil
	}, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return nil }), WithArchiveTransition(func(context.Context, store.AdmissionRecord) error {
		if fail {
			return errors.New("native archive transition unavailable")
		}
		return nil
	}))
	if _, err := s.Submit(ctx, Input{Event: announcement}); !errors.Is(err, errArchiveTransitionPending) {
		t.Fatalf("not a pending archive: %v", err)
	}
	submit(t, s, signed(t, 62, 2, 1, nostr.Tag{"relay", "ALL_RELAYS"}), true)
	fail = false
	if err := s.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{announcement.ID}})
	if _, visible, _, err := ledger.RepositoryAccess(ctx, coord.String()); err != nil || visible {
		t.Fatalf("vanish reopened canonical Git: %v %v", visible, err)
	}
	if visible, _, err := ledger.PhysicalRepositoryAccess(ctx, "tenant", "repo", 101); err != nil || visible {
		t.Fatalf("vanish reopened native Git: %v %v", visible, err)
	}
	if a, err := ledger.Admission(ctx, announcement.ID.Hex()); err != nil || a.Phase != "holding" {
		t.Fatalf("vanish did not claim pending intent: %s %v", a.Phase, err)
	}
}

func TestArchiveTransitionDoesNotHoldRelayWriter(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ledger, backend := openAdmission(t, t.TempDir())
	announcement := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(announcement.PubKey, "repo")
	if err := ledger.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(announcement.PubKey), Pubkey: announcement.PubKey.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo", GiteaRepoID: 101, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	entered, finish := make(chan struct{}), make(chan struct{})
	s := New(ledger, backend, func(_ context.Context, in Input) (Decision, error) {
		if in.Event.ID == announcement.ID {
			return Decision{Coordinate: coord, Disposition: "archive"}, nil
		}
		return Decision{}, nil
	}, nil, WithArchiveTransition(func(ctx context.Context, _ store.AdmissionRecord) error {
		close(entered)
		select {
		case <-finish:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	archive := make(chan error, 1)
	go func() { _, err := s.Submit(ctx, Input{Event: announcement}); archive <- err }()
	select {
	case <-entered:
	case err := <-archive:
		t.Fatalf("archive did not enter forge transition: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	other := signed(t, 1, 1, 2)
	unrelated := make(chan error, 1)
	go func() { _, err := s.Submit(ctx, Input{Event: other}); unrelated <- err }()
	select {
	case err := <-unrelated:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("unrelated event blocked behind forge transition")
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{announcement.ID, other.ID}}, other.ID)
	close(finish)
	if err := <-archive; err != nil {
		t.Fatal(err)
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{announcement.ID}}, announcement.ID)
}

func TestLifecyclePrivateAuthorUsesCurrentMembership(t *testing.T) {
	ledger, backend := openAdmission(t, t.TempDir())
	life, _ := repolifecycle.New("wss://relay.example", false, nil)
	member := false
	rules := Rules{Config: config.ParityConfig{GRASP02Enabled: true, GRASP08Enabled: true, GRASPLifecycleEnabled: true}, PrivateMember: func(nostr.PubKey) bool { return member }}
	s := New(ledger, backend, rules.Evaluate, nil, WithLifecycle(life, 90*24*time.Hour))
	for _, ev := range []nostr.Event{signed(t, 5, 1, 1, nostr.Tag{"e", (nostr.ID{1}).Hex()}), signed(t, 62, 2, 2, nostr.Tag{"relay", "ALL_RELAYS"})} {
		member = false
		if _, err := s.Submit(t.Context(), Input{Event: ev}); !errors.Is(err, ErrRejected) {
			t.Fatalf("non-member kind %d: %v", ev.Kind, err)
		}
		member = true
		submit(t, s, ev, true)
	}
}

func TestLifecycleIDDeletionRestoresAnnouncementWithoutCascade(t *testing.T) {
	ledger, backend := openAdmission(t, t.TempDir())
	life, _ := repolifecycle.New("wss://relay.example", false, nil)
	older, newer := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"}), signed(t, 30617, 2, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(older.PubKey, "repo")
	s := New(ledger, backend, func(_ context.Context, in Input) (Decision, error) {
		if !lifecycleKind(in.Event.Kind) {
			return Decision{Coordinate: coord, Disposition: "listed"}, nil
		}
		return Decision{}, nil
	}, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error {
		return errors.New("ID rollback must not archive")
	}))
	submit(t, s, older, true)
	submit(t, s, newer, true)
	issue := signed(t, 1621, 3, 2, nostr.Tag{"a", coord.String()})
	submit(t, s, issue, true)
	submit(t, s, signed(t, 5, 4, 1, nostr.Tag{"e", newer.ID.Hex()}), true)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{older.ID, newer.ID, issue.ID}}, older.ID, issue.ID)
}

type lifecycleCrowdedGraph struct {
	Backend
	event nostr.Event
}

func (b lifecycleCrowdedGraph) CountEvents(f nostr.Filter) (uint32, error) {
	if len(f.Tags["a"]) > 0 {
		return maxLifecycleQuery + 1, nil
	}
	return b.Backend.CountEvents(f)
}
func (b lifecycleCrowdedGraph) QueryEvents(f nostr.Filter, limit int) iter.Seq[nostr.Event] {
	if len(f.Tags["a"]) == 0 {
		return b.Backend.QueryEvents(f, limit)
	}
	return func(yield func(nostr.Event) bool) {
		for range maxLifecycleQuery + 1 {
			if !yield(b.event) {
				break
			}
		}
	}
}

func TestLifecycleGraphBudgetFallsBackToDirectSuppression(t *testing.T) {
	ledger, backend := openAdmission(t, t.TempDir())
	life, _ := repolifecycle.New("wss://relay.example", false, nil)
	owner := signed(t, 30617, 1, 1, nostr.Tag{"d", "repo"})
	coord := coordinate(owner.PubKey, "repo")
	issue := signed(t, 1621, 2, 2, nostr.Tag{"a", coord.String()})
	s := New(ledger, lifecycleCrowdedGraph{backend, issue}, func(_ context.Context, in Input) (Decision, error) {
		if !lifecycleKind(in.Event.Kind) {
			return Decision{Coordinate: coord, Disposition: "listed"}, nil
		}
		return Decision{}, nil
	}, nil, WithLifecycle(life, 90*24*time.Hour), WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return nil }))
	submit(t, s, owner, true)
	submit(t, s, issue, true)
	submit(t, s, signed(t, 5, 3, 1, nostr.Tag{"a", coord.String()}), true)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{owner.ID, issue.ID}})
	if a, err := ledger.Admission(t.Context(), issue.ID.Hex()); err != nil || a.Phase != "active" {
		t.Fatalf("partial graph cascaded unrelated bytes: %s %v", a.Phase, err)
	}
}
