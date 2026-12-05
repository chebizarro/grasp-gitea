//go:build full

package repoadmission

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func openAdmission(t *testing.T, dir string) (*store.SQLiteStore, *lmdb.LMDBBackend) {
	t.Helper()
	db, err := store.Open(filepath.Join(dir, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := raw.Init(); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db, raw
}
func signed(t *testing.T, k nostr.Kind, ts nostr.Timestamp, signer byte, tags ...nostr.Tag) nostr.Event {
	t.Helper()
	ev := nostr.Event{Kind: k, CreatedAt: ts, Tags: nostr.Tags(tags)}
	if err := ev.Sign([32]byte{31: signer}); err != nil {
		t.Fatal(err)
	}
	return ev
}
func acceptedCoordinate(_ context.Context, in Input) (Decision, error) {
	return Decision{Coordinate: coordinate(in.Event.PubKey, "repo")}, nil
}
func submit(t *testing.T, s *Service, e nostr.Event, want bool) {
	t.Helper()
	got, err := s.Submit(context.Background(), Input{Event: e})
	if err != nil || got != want {
		t.Fatalf("submit %s: accepted=%v, want %v, err=%v", e.ID, got, want, err)
	}
}
func queryIDs(t *testing.T, s *Service, f nostr.Filter, want ...nostr.ID) {
	t.Helper()
	i := 0
	for ev := range s.Query(context.Background(), f, 500) {
		if i >= len(want) || ev.ID != want[i] {
			t.Fatalf("unexpected query result %v at %d; want %v", ev.ID, i, want)
		}
		i++
	}
	if i != len(want) {
		t.Fatalf("query got %d results; want %v", i, want)
	}
}

func TestAdmissionPlannerSnapshotThenFeed(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	s := New(db, raw, acceptedCoordinate, nil)
	old := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	next := signed(t, nostr.KindRepositoryAnnouncement, 101, 1, nostr.Tag{"d", "repo"})
	submit(t, s, old, true)
	const consumer = "snapshot-fixture"
	var snapshot []nostr.ID
	if err := s.BootstrapConsumer(ctx, consumer, nostr.Filter{Kinds: []nostr.Kind{old.Kind}}, func(e nostr.Event, coord string) {
		if coord != coordinate(old.PubKey, "repo").String() {
			t.Errorf("unbound snapshot event: %q", coord)
		}
		snapshot = append(snapshot, e.ID)
	}); err != nil || len(snapshot) != 1 || snapshot[0] != old.ID {
		t.Fatalf("snapshot %v: %v", snapshot, err)
	}
	submit(t, s, next, true)
	for _, want := range []struct {
		id      nostr.ID
		visible bool
	}{{old.ID, false}, {next.ID, true}} {
		if err := s.consume(ctx, consumer, func(_ context.Context, got FeedItem) error {
			if got.EventID != want.id.Hex() || got.Visible != want.visible {
				t.Fatalf("feed row %+v; want %+v", got, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.consume(ctx, consumer, func(context.Context, FeedItem) error { return errors.New("unexpected extra row") }); !errors.Is(err, errFeedEmpty) {
		t.Fatalf("feed not caught up: %v", err)
	}
}

func TestAdmissionCrashRecovery(t *testing.T) {
	for _, at := range []string{"before-intent", "intent", "lmdb", "finalize"} {
		t.Run(at, func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			db, raw := openAdmission(t, dir)
			old := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
			next := signed(t, nostr.KindRepositoryAnnouncement, 101, 1, nostr.Tag{"d", "repo"})
			s := New(db, raw, acceptedCoordinate, nil)
			submit(t, s, old, true)
			fault := errors.New("simulate crash")
			s.checkpoint = func(phase string) error {
				if phase == at {
					return fault
				}
				return nil
			}
			if _, err := s.Submit(ctx, Input{Event: next, Origin: Sync, SourceRelay: "wss://example.test"}); !errors.Is(err, fault) {
				t.Fatalf("checkpoint not reached: %v", err)
			}
			f := nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}}
			if at == "before-intent" {
				queryIDs(t, s, f, old.ID)
			} else if at == "finalize" {
				queryIDs(t, s, f, next.ID)
			} else {
				queryIDs(t, s, f)
			}
			raw.Close()
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, raw = openAdmission(t, dir)
			defer db.Close()
			defer raw.Close()
			s = New(db, raw, acceptedCoordinate, nil)
			if err := s.Recover(ctx); err != nil {
				t.Fatal(err)
			}
			if at == "before-intent" {
				queryIDs(t, s, f, old.ID)
				if accepted, err := s.Submit(ctx, Input{Event: next, Origin: Sync, SourceRelay: "wss://example.test"}); err != nil || !accepted {
					t.Fatalf("retry before-intent: %v %v", accepted, err)
				}
			}
			queryIDs(t, s, f, next.ID)
			submit(t, s, next, false)
			for _, name := range []string{"reflector", "sync"} {
				var got []FeedItem
				handler := func(_ context.Context, item FeedItem) error { got = append(got, item); return nil }
				for {
					err := s.consume(ctx, name, handler)
					if errors.Is(err, errFeedEmpty) {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if len(got) != 2 || got[0].Visible || got[0].EventID != old.ID.Hex() || !got[1].Visible || got[1].Event.ID != next.ID || got[1].SourceRelay != "wss://example.test" {
					t.Fatalf("feed %s: %+v", name, got)
				}
			}
		})
	}
}

func TestRepositoryConsumerDefersOneCoordinateAndRetainsOrder(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	first := signed(t, 30617, 100, 1, nostr.Tag{"d", "stuck"})
	later := signed(t, 30617, 101, 1, nostr.Tag{"d", "stuck"})
	other := signed(t, 30617, 102, 2, nostr.Tag{"d", "other"})
	submit(t, svc, first, true)
	// Use a different addressable kind on the same coordinate without
	// replacing the first event (the accepted-coordinate policy keys by d).
	later.Kind = 30618
	var k nostr.SecretKey
	k[31] = 1
	if err := later.Sign(k); err != nil {
		t.Fatal(err)
	}
	submit(t, svc, later, true)
	submit(t, svc, other, true)
	var order []string
	fail := true
	handle := func(_ context.Context, item FeedItem) error {
		order = append(order, item.EventID)
		if fail && item.EventID == first.ID.Hex() {
			return errors.New("temporary backend failure")
		}
		return nil
	}
	base := time.Now()
	for _, now := range []time.Time{base, base, base.Add(3 * time.Second)} {
		// The fresh turn must take the unrelated row even when a retry is due.
		if _, err := svc.consumeRepository(ctx, "test-reflector", now, false, slog.Default(), handle); err != nil {
			t.Fatal(err)
		}
	}
	if len(order) != 2 || order[0] != first.ID.Hex() || order[1] != other.ID.Hex() {
		t.Fatalf("blocked another coordinate or reordered work: %v", order)
	}
	// A fresh service has no in-memory queue to recover; the deferred cursor
	// and per-repository order were committed to SQLite.
	svc = New(db, raw, acceptedCoordinate, nil)
	fail = false
	for range 2 {
		if _, err := svc.consumeRepository(ctx, "test-reflector", base.Add(3*time.Second), true, slog.Default(), handle); err != nil {
			t.Fatal(err)
		}
	}
	if len(order) != 4 || order[2] != first.ID.Hex() || order[3] != later.ID.Hex() {
		t.Fatalf("durable replay order: %v", order)
	}
}

func TestAdmissionFeedDistinguishesHandlerFailureFromEmpty(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	event := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	submit(t, svc, event, true)
	if err := svc.consume(ctx, "test", func(context.Context, FeedItem) error { return sql.ErrNoRows }); !errors.Is(err, sql.ErrNoRows) || errors.Is(err, errFeedEmpty) {
		t.Fatalf("consumer failure mistaken for an empty feed: %v", err)
	}
	if err := svc.consume(ctx, "test", func(_ context.Context, item FeedItem) error {
		if item.EventID != event.ID.Hex() {
			t.Fatalf("retried wrong event: %+v", item)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.consume(ctx, "test", func(context.Context, FeedItem) error {
		t.Fatal("acknowledged item was delivered again")
		return nil
	}); !errors.Is(err, errFeedEmpty) {
		t.Fatalf("expected empty feed, got %v", err)
	}
}

func TestLiveAdmissionRecoversIntentWithoutOriginalPublisher(t *testing.T) {
	ctx := context.Background()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	publish, cancel := context.WithCancel(ctx)
	defer cancel()
	lost := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	svc.checkpoint = func(phase string) error {
		if phase == "intent" {
			cancel()
		}
		return nil
	}
	if accepted, err := svc.Submit(publish, Input{Event: lost}); err != nil || !accepted {
		t.Fatalf("committed intent lost to disconnect: %v %v", accepted, err)
	}
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{lost.ID}}, lost.ID)
	broken := signed(t, nostr.KindRepositoryAnnouncement, 101, 1, nostr.Tag{"d", "repo"})
	fail := errors.New("transient interruption")
	svc.checkpoint = func(phase string) error {
		if phase == "lmdb" {
			return fail
		}
		return nil
	}
	if _, err := svc.Submit(ctx, Input{Event: broken}); !errors.Is(err, fail) {
		t.Fatal(err)
	}
	svc.checkpoint = nil
	unrelated := signed(t, nostr.KindRepositoryAnnouncement, 100, 2, nostr.Tag{"d", "repo"})
	submit(t, svc, unrelated, true)
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{broken.ID}}, broken.ID)
}

func TestExpiredRawPredecessorDoesNotPreventReplacement(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, raw := openAdmission(t, dir)
	now := int64(100)
	clock := WithClock(func() time.Time { return time.Unix(now, 0) })
	svc := New(db, raw, acceptedCoordinate, nil, clock)
	old := signed(t, 39842, 100, 1, nostr.Tag{"d", "run"}, nostr.Tag{"expiration", "101"})
	next := signed(t, 39842, 99, 1, nostr.Tag{"d", "run"})
	submit(t, svc, old, true)
	submit(t, svc, next, false)
	now = 101
	fault := errors.New("interrupt after retiring expired bytes")
	svc.checkpoint = func(phase string) error {
		if phase == "expiry-retired" {
			return fault
		}
		return nil
	}
	if _, err := svc.Submit(ctx, Input{Event: next}); !errors.Is(err, fault) {
		t.Fatalf("expired predecessor still vetoed replacement: %v", err)
	}
	raw.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, raw = openAdmission(t, dir)
	defer db.Close()
	defer raw.Close()
	svc = New(db, raw, acceptedCoordinate, nil, clock)
	if err := svc.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, svc, nostr.Filter{Kinds: []nostr.Kind{39842}}, next.ID)
}

func TestAdmissionHoldPromotesAtCurrentPlacement(t *testing.T) {
	ctx := context.Background()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	ev := signed(t, nostr.KindRepositoryState, 100, 2, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", "0123456789012345678901234567890123456789"})
	owner := (nostr.SecretKey{31: 1}).Public()
	npub := nip19.EncodeNpub(owner)
	coord := coordinate(owner, "repo")
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: npub, Pubkey: owner.Hex(), RepoID: "repo", Owner: "original", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	var placement sync.Mutex
	resolvedOld := make(chan struct{})
	s := New(db, raw, func(ctx context.Context, in Input) (Decision, error) {
		m, err := db.GetMapping(ctx, npub, "repo")
		if in.Origin == Promotion && m.Owner == "original" {
			close(resolvedOld)
		}
		return Decision{Coordinate: coord, RepoPath: m.Owner}, err
	}, func(_ nostrauthz.RepositoryCoordinate, fn func() error) error {
		placement.Lock()
		defer placement.Unlock()
		return fn()
	})
	s.objectType = func(_ context.Context, path, _ string) string {
		if path == "moved" {
			return "commit"
		}
		return ""
	}
	submit(t, s, ev, false)
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{ev.ID}})
	held, err := db.Admission(ctx, ev.ID.Hex())
	if err != nil || held.Phase != "held" {
		t.Fatalf("hold: %+v %v", held, err)
	}
	placement.Lock()
	done := make(chan error, 1)
	sent := make(chan nostr.Event, 1)
	go func() { done <- s.Promote(ctx, func(ev nostr.Event) { sent <- ev }) }()
	select {
	case <-resolvedOld:
	case err := <-done:
		placement.Unlock()
		t.Fatalf("promotion never evaluated old placement: %v", err)
	}
	updateErr := db.UpdateMappingPhysical(ctx, npub, "repo", "moved", "repo", "tenant.test", "", true)
	placement.Unlock()
	if updateErr != nil {
		t.Fatal(updateErr)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-sent:
		if got.ID != ev.ID {
			t.Fatal(got.ID)
		}
	default:
		t.Fatal("promotion did not broadcast")
	}
	queryIDs(t, s, nostr.Filter{IDs: []nostr.ID{ev.ID}}, ev.ID)
	if err := s.consume(ctx, "sync", func(_ context.Context, item FeedItem) error {
		if item.Coordinate != coord || item.PlacementGeneration == 0 {
			return fmt.Errorf("wrong feed coordinate/generation: %+v", item)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	submit(t, s, ev, false)
}

func TestAdmissionParentLinkedPRWaitsForGit(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	const oid = "0123456789012345678901234567890123456789"
	owner := (nostr.SecretKey{31: 1}).Public()
	coord := coordinate(owner, "repo")
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner), Pubkey: owner.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	rules := Rules{Ledger: db, RepositoriesDir: "repos"}
	svc := New(db, raw, func(ctx context.Context, in Input) (Decision, error) { return rules.Evaluate(ctx, in) }, nil)
	rules.Query = svc.Query
	rules.CoordinateOf = svc.Visible
	var haveGit bool
	svc.objectType = func(_ context.Context, path, sha string) string {
		if path != filepath.Join("repos", "tenant", "repo.git") || sha != oid {
			t.Fatalf("checked wrong Git object: %s %s", path, sha)
		}
		if haveGit {
			return "commit"
		}
		return ""
	}
	root := signed(t, nostr.KindGitPullRequest, 100, 2, nostr.Tag{"a", coord.String()})
	submit(t, svc, root, true)
	update := signed(t, nostr.KindGitPullRequestUpdate, 101, 2, nostr.Tag{"E", root.ID.Hex()}, nostr.Tag{"c", oid})
	submit(t, svc, update, false)
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{update.ID}})
	a, err := db.Admission(ctx, update.ID.Hex())
	if err != nil || a.Phase != "held" || a.Coordinate != coord.String() {
		t.Fatalf("wrong inherited hold: %+v %v", a, err)
	}
	haveGit = true
	if err := svc.Promote(ctx, func(nostr.Event) {}); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{update.ID}}, update.ID)
}

func TestAdmissionVisibilityPhases(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, raw := openAdmission(t, dir)
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	ev := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	submit(t, svc, ev, true)
	sqlDB, err := sql.Open("sqlite3", filepath.Join(dir, "journal.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := sqlDB.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	f := nostr.Filter{IDs: []nostr.ID{ev.ID}}
	assertHidden := func() {
		t.Helper()
		queryIDs(t, svc, f)
		if n, err := svc.Count(ctx, f); err != nil || n != 0 {
			t.Fatalf("hidden count: %d, %v", n, err)
		}
	}
	for _, phase := range []string{"intent", "held", "holding", "suppressed", "expired", "rejected"} {
		set(`UPDATE repo_admission SET phase=? WHERE event_id=?`, phase, ev.ID.Hex())
		assertHidden()
	}
	set(`UPDATE repo_admission SET phase='active' WHERE event_id=?`, ev.ID.Hex())
	set(`INSERT INTO repo_lifecycle (coordinate,generation,visibility,disposition) VALUES (?,1,'pending','listed')`, coordinate(ev.PubKey, "repo").String())
	assertHidden()
	set(`UPDATE repo_lifecycle SET visibility='parked'`)
	assertHidden()
	set(`UPDATE repo_lifecycle SET visibility='active'`)
	queryIDs(t, svc, f, ev.ID)
	set(`UPDATE repo_event_index SET visible=FALSE`)
	assertHidden()
}

func TestAdmissionCountFiltersBeforeApplyingVisibility(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil, WithClock(func() time.Time { return time.Unix(101, 0) }))
	for i, topic := range []string{"wanted", "wanted", "other"} {
		submit(t, svc, signed(t, 1, nostr.Timestamp(80+i), 1, nostr.Tag{"t", topic}), true)
	}
	rawOnly := signed(t, 1, 99, 1, nostr.Tag{"t", "wanted"})
	if err := raw.SaveEvent(rawOnly); err != nil {
		t.Fatal(err)
	}
	f := nostr.Filter{Kinds: []nostr.Kind{1}, Tags: nostr.TagMap{"t": []string{"wanted"}}, Limit: 1}
	if count, err := svc.Count(ctx, f); err != nil || count != 2 {
		t.Fatalf("count = %d, err = %v; want the two visible matches, independent of REQ limit", count, err)
	}
}

func TestAdmissionImportSurfacesOperationalFailure(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	ev := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	if err := raw.SaveEvent(ev); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("lookup unavailable")
	if err := svc.ImportStored(ctx, func(context.Context, Input) (Decision, error) { return Decision{}, failure }); !errors.Is(err, failure) {
		t.Fatalf("import hid the classification failure: %v", err)
	}
	if err := svc.ImportStored(ctx, acceptedCoordinate); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{ev.ID}}, ev.ID)
	if _, err := db.NextAdmissionFeed(ctx, "test"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("historical import became live work: %v", err)
	}
}

func TestAdmissionGoldenAddressReferences(t *testing.T) {
	type fixture struct {
		Name, Layer, Expect string
		Requires, Held      []string
		Event               nostr.Event
	}
	file, err := os.Open("../conformance/testdata/nip-c1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	targets := map[string]nostr.Event{}
	var cases []fixture
	scan := bufio.NewScanner(file)
	for scan.Scan() {
		var f fixture
		if err := json.Unmarshal(scan.Bytes(), &f); err != nil {
			t.Fatal(err)
		}
		targets[f.Name] = f.Event
		if f.Layer == "relay-admission-only" {
			cases = append(cases, f)
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 5 {
		t.Fatalf("missing address fixtures: %d", len(cases))
	}
	for _, f := range cases {
		t.Run(f.Name, func(t *testing.T) {
			ctx := context.Background()
			db, raw := openAdmission(t, t.TempDir())
			defer db.Close()
			defer raw.Close()
			seed := map[nostr.ID]bool{}
			rules := Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true}}
			svc := New(db, raw, func(ctx context.Context, in Input) (Decision, error) {
				if seed[in.Event.ID] {
					return Decision{}, nil
				}
				return rules.Evaluate(ctx, in)
			}, nil, WithClock(func() time.Time { return time.Unix(int64(f.Event.CreatedAt), 0) }))
			rules.Query = svc.Query
			rules.CoordinateOf = svc.Visible
			for _, name := range f.Requires {
				ev, ok := targets[name]
				if !ok {
					t.Fatal(name)
				}
				seed[ev.ID] = true
				submit(t, svc, ev, true)
			}
			for _, name := range f.Held {
				ev, ok := targets[name]
				if !ok {
					t.Fatal(name)
				}
				// Simulate a raw ID present but not finalized: storage alone cannot grant authority.
				if err := raw.SaveEvent(ev); err != nil {
					t.Fatal(err)
				}
				bytes, err := json.Marshal(ev)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.WriteAdmission(ctx, store.AdmissionRecord{ID: ev.ID.Hex(), Raw: bytes, Phase: "held"}, nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			accepted, err := svc.Submit(ctx, Input{Event: f.Event})
			if f.Expect == "accept" && (!accepted || err != nil) {
				t.Fatalf("want acceptance: %v", err)
			}
			if f.Expect == "reject" && (accepted || err == nil) {
				t.Fatalf("want rejection: accepted=%v err=%v", accepted, err)
			}
		})
	}
}

func TestAdmissionExactAddressAndExpiry(t *testing.T) {
	ctx := context.Background()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	listed := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	addr := coordinate(listed.PubKey, "repo").String()
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(listed.PubKey), Pubkey: listed.PubKey.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	var svc *Service
	rules := Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true}, Listed: func(nostr.Event) bool { return true }}
	// Install the same query and visibility seams used by the embedded relay.
	svc = New(db, raw, func(ctx context.Context, in Input) (Decision, error) { return rules.Evaluate(ctx, in) }, nil)
	rules.Query = svc.Query
	rules.CoordinateOf = svc.Visible
	svc.now = func() time.Time { return time.Unix(100, 0) }
	submit(t, svc, listed, true)
	a := signed(t, 39842, 100, 1, nostr.Tag{"d", "run-a"}, nostr.Tag{"a", addr})
	b := signed(t, 39842, 100, 2, nostr.Tag{"d", "run-b"}, nostr.Tag{"a", addr}, nostr.Tag{"expiration", "101"})
	submit(t, svc, a, true)
	submit(t, svc, b, true)
	mixed := signed(t, 9841, 100, 3, nostr.Tag{"q", fmt.Sprintf("39842:%s:run-b", a.PubKey.Hex())}, nostr.Tag{"q", fmt.Sprintf("39842:%s:run-missing", b.PubKey.Hex())})
	if _, err := svc.Submit(ctx, Input{Event: mixed}); err == nil {
		t.Fatal("pooled-author address match was admitted")
	}
	good := signed(t, 9841, 100, 3, nostr.Tag{"q", fmt.Sprintf("39842:%s:run-b", b.PubKey.Hex())})
	submit(t, svc, good, true)
	svc.now = func() time.Time { return time.Unix(101, 0) }
	f := nostr.Filter{IDs: []nostr.ID{b.ID}}
	queryIDs(t, svc, f)
	if n, err := svc.Count(ctx, f); err != nil || n != 0 {
		t.Fatalf("count expired: %d, %v", n, err)
	}
}
