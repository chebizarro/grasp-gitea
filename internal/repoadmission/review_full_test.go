//go:build full

package repoadmission

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestAdmissionPreflightsCodecAndAbortsOldUnwritableIntent(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, raw := openAdmission(t, dir)
	svc := New(db, raw, acceptedCoordinate, nil)
	old := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	submit(t, svc, old, true)
	oversized := signed(t, old.Kind, 101, 1, nostr.Tag{"d", "repo"})
	oversized.Content = strings.Repeat("x", 65536)
	if err := oversized.Sign([32]byte{31: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Submit(ctx, Input{Event: oversized}); !errors.Is(err, ErrRejected) {
		t.Fatalf("expected codec rejection before intent: %v", err)
	}
	largeTags := signed(t, old.Kind, 102, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"x", strings.Repeat("x", 40000), strings.Repeat("y", 40000)})
	if _, err := svc.Submit(ctx, Input{Event: largeTags}); !errors.Is(err, ErrRejected) {
		t.Fatalf("expected aggregate tag rejection: %v", err)
	}
	f := nostr.Filter{IDs: []nostr.ID{old.ID}}
	queryIDs(t, svc, f, old.ID)
	// Seed exactly what the former writer left after the SQLite transaction.
	data, err := json.Marshal(oversized)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.WriteAdmission(ctx, store.AdmissionRecord{ID: oversized.ID.Hex(), Coordinate: coordinate(old.PubKey, "repo").String(), Raw: data, Phase: "intent"}, nil, []string{old.ID.Hex()}); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, svc, f)
	raw.Close()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, raw = openAdmission(t, dir)
	defer db.Close()
	defer raw.Close()
	svc = New(db, raw, acceptedCoordinate, nil)
	if err := svc.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	queryIDs(t, svc, f, old.ID)
	rejected, err := db.Admission(ctx, oversized.ID.Hex())
	if err != nil || rejected.Phase != "rejected" {
		t.Fatalf("old intent not aborted: %v %+v", err, rejected)
	}
	submit(t, svc, signed(t, 1, 104, 2), true)
}

func TestParityRepositoryReferenceNeedsVisibleAnnouncement(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	ann := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"expiration", "102"})
	coord := coordinate(ann.PubKey, "repo")
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(ann.PubKey), Pubkey: ann.PubKey.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	var now int64 = 101
	rules := Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true}, Listed: func(nostr.Event) bool { return true }}
	svc := New(db, raw, func(ctx context.Context, in Input) (Decision, error) { return rules.Evaluate(ctx, in) }, nil, WithClock(func() time.Time { return time.Unix(now, 0) }))
	rules.Query = svc.Query
	rules.CoordinateOf = svc.Visible
	for _, tag := range []string{"a", "A", "q"} {
		ev := signed(t, 9841, 101, 2, nostr.Tag{tag, coord.String()})
		if _, err := svc.Submit(ctx, Input{Event: ev}); !errors.Is(err, ErrRejected) {
			t.Fatalf("mapping without announcement admitted via %s: %v", tag, err)
		}
	}
	submit(t, svc, ann, true)
	submit(t, svc, signed(t, 9841, 101, 2, nostr.Tag{"q", coord.String()}), true)
	now = 102
	for _, tag := range []string{"a", "A", "q"} {
		ev := signed(t, 9841, 102, 2, nostr.Tag{tag, coord.String()})
		if _, err := svc.Submit(ctx, Input{Event: ev}); !errors.Is(err, ErrRejected) {
			t.Fatalf("expired announcement admitted via %s: %v", tag, err)
		}
	}
	rules.Config.GRASP02Enabled = false
	submit(t, svc, signed(t, 1621, 102, 2, nostr.Tag{"a", coord.String()}), true)
}

func TestUnrelatedSubmissionBroadcastsRecoveredIntentToLiveREQ(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	r := khatru.NewRelay()
	svc.SetBroadcast(func(ev nostr.Event) { r.BroadcastEvent(ev) })
	server := httptest.NewServer(r)
	defer server.Close()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	recovered := signed(t, nostr.KindRepositoryAnnouncement, 100, 1, nostr.Tag{"d", "repo"})
	if err := wsjson.Write(ctx, conn, []any{"REQ", "live", map[string]any{"authors": []string{recovered.PubKey.Hex()}, "kinds": []nostr.Kind{recovered.Kind}, "#d": []string{"repo"}, "limit": 0}}); err != nil {
		t.Fatal(err)
	}
	_, frame, err := conn.Read(ctx)
	if err != nil || !strings.Contains(string(frame), `"EOSE"`) {
		t.Fatalf("subscription readiness: %s %v", frame, err)
	}
	fault := errors.New("interrupted after LMDB write")
	svc.checkpoint = func(phase string) error {
		if phase == "lmdb" {
			return fault
		}
		return nil
	}
	if _, err := svc.Submit(ctx, Input{Event: recovered}); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	svc.checkpoint = nil
	submit(t, svc, signed(t, 1, 101, 2), true)
	_, frame, err = conn.Read(ctx)
	if err != nil || !strings.Contains(string(frame), `["EVENT","live",`) || !strings.Contains(string(frame), recovered.ID.Hex()) {
		t.Fatalf("live recovery broadcast: %s %v", frame, err)
	}
}

func TestCrossCoordinateWireReplacementSharesStateApplyFence(t *testing.T) {
	ctx := t.Context()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	a := coordinate((nostr.SecretKey{31: 1}).Public(), "repo")
	b := coordinate((nostr.SecretKey{31: 2}).Public(), "repo")
	svc := New(db, raw, func(_ context.Context, in Input) (Decision, error) {
		coord, err := nostrauthz.ParseRepositoryCoordinate(in.Event.Tags.Find("a")[1])
		return Decision{Coordinate: coord}, err
	}, nil)
	state := signed(t, nostr.KindRepositoryState, 100, 3, nostr.Tag{"d", "repo"}, nostr.Tag{"a", a.String()})
	replacement := signed(t, nostr.KindRepositoryState, 101, 3, nostr.Tag{"d", "repo"}, nostr.Tag{"a", b.String()})
	submit(t, svc, state, true)
	assertFenced := func() {
		t.Helper()
		f := svc.wireFence(replacement)
		if f.TryLock() {
			f.Unlock()
			t.Fatal("cross-coordinate replacement was not fenced")
		}
	}
	applied := false
	if err := svc.WithCurrentState(ctx, FeedItem{Coordinate: a, Event: state}, func(string) error { assertFenced(); applied = true; return nil }); err != nil || !applied {
		t.Fatalf("state apply: applied=%t %v", applied, err)
	}
	svc.checkpoint = func(phase string) error {
		if phase == "before-intent" {
			assertFenced()
		}
		return nil
	}
	submit(t, svc, replacement, true)
	queryIDs(t, svc, nostr.Filter{IDs: []nostr.ID{state.ID, replacement.ID}}, replacement.ID)
}

func TestStateApplyDoesNotBlockUnrelatedAdmission(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, raw := openAdmission(t, t.TempDir())
	defer db.Close()
	defer raw.Close()
	svc := New(db, raw, acceptedCoordinate, nil)
	state := signed(t, nostr.KindRepositoryState, 100, 1, nostr.Tag{"d", "repo"})
	submit(t, svc, state, true)
	entered, release, applied := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	defer func() { close(release); <-applied }()
	go func() {
		applied <- svc.WithCurrentState(ctx, FeedItem{Event: state, Coordinate: coordinate(state.PubKey, "repo")}, func(string) error { close(entered); <-release; return nil })
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	unrelated := signed(t, 1, 101, 2)
	done := make(chan error, 1)
	go func() {
		ok, err := svc.Submit(ctx, Input{Event: unrelated})
		if err == nil && !ok {
			err = errors.New("not admitted")
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("unrelated admission waited for Git apply")
	}
}
