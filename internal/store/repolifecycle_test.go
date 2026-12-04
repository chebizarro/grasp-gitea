package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestLifecyclePreemptionQuotaIsTransactional(t *testing.T) {
	ctx := t.Context()
	st, err := Open(filepath.Join(t.TempDir(), "quota.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096)
 INSERT INTO repo_tombstones(type,author,target,request_id,cutoff,relay_scope,expires_at)
 SELECT 'preemptive','author',printf('%064x',i),'old',0,'',200 FROM n`); err != nil {
		t.Fatal(err)
	}
	a := AdmissionRecord{ID: "new", Kind: 5, Raw: []byte("signed"), Received: 50, Origin: "client", Parents: "[]"}
	windows := LifecycleRequestWindows{ServedUntil: 100, RetainUntil: 200}
	target := []LifecycleTarget{{Type: "preemptive", Value: "another"}}
	if err := st.WriteLifecycleIntent(ctx, a, "author", windows, target, LifecycleEffects{}); !errors.Is(err, ErrLifecyclePreemptionBudget) {
		t.Fatalf("aggregate quota: %v", err)
	}
	if _, err := st.Admission(ctx, a.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("refused request left an intent: %v", err)
	}
	if err := st.WriteLifecycleIntent(ctx, a, "other", windows, target, LifecycleEffects{}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleRevivalCutoffUpgradesExistingSQLite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	prior, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prior.Exec(`CREATE TABLE repo_lifecycle(coordinate TEXT PRIMARY KEY,generation BIGINT NOT NULL DEFAULT 0,
 visibility TEXT NOT NULL,disposition TEXT NOT NULL,active_announcement_id TEXT,active_state_id TEXT);
 INSERT INTO repo_lifecycle(coordinate,generation,visibility,disposition) VALUES('legacy',7,'parked','listed')`); err != nil {
		prior.Close()
		t.Fatal(err)
	}
	if err := prior.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		cutoff, err := st.LifecycleRevivalCutoff(ctx, "legacy")
		if err != nil || cutoff.Valid {
			st.Close()
			t.Fatalf("legacy NULL cutoff: %v, %v", cutoff, err)
		}
		if generation, visible, err := st.RepositoryVisibility(ctx, "legacy"); err != nil || visible || generation != 7 {
			st.Close()
			t.Fatalf("legacy row changed: %d %v %v", generation, visible, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLifecycleIntentDeadlinesSurviveRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "lifecycle.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { st.Close() }()
	a := AdmissionRecord{ID: "request", Kind: 5, Raw: []byte("signed bytes"), Received: 50, Origin: "client", Parents: "[]"}
	target := LifecycleTarget{Type: "event", Value: "target"}
	windows := LifecycleRequestWindows{ServedUntil: 100, RetainUntil: 150}
	// A partial write must leave neither a request nor a serving deadline.
	if err := st.WriteLifecycleIntent(ctx, a, "author", windows, []LifecycleTarget{target, target}, LifecycleEffects{}); err == nil {
		t.Fatal("duplicate target did not abort the write")
	}
	if _, err := st.Admission(ctx, a.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("intent persisted after rollback: %v", err)
	}
	if _, err := st.LifecycleWindows(ctx, a.ID, "author"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("deadline persisted after rollback: %v", err)
	}
	if err := st.WriteLifecycleIntent(ctx, a, "author", windows, []LifecycleTarget{target}, LifecycleEffects{}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.LifecycleWindows(ctx, a.ID, "author")
	if err != nil || got != windows {
		t.Fatalf("reopened deadlines: %+v, %v", got, err)
	}
	intent, err := st.Admission(ctx, a.ID)
	if err != nil || intent.Phase != "intent" || string(intent.Raw) != string(a.Raw) {
		t.Fatalf("reopened intent: %+v, %v", intent, err)
	}
	var gate int64
	if err := st.db.QueryRowContext(ctx, `SELECT expires_at FROM repo_tombstones WHERE type='event' AND author='author' AND target='target' AND request_id=?`, a.ID).Scan(&gate); err != nil || gate != windows.RetainUntil {
		t.Fatalf("reopened gate: %d, %v", gate, err)
	}
}

func TestLifecycleGateCreditsOneSufficientRequest(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const address = "39844:owner:repo"
	unused := LifecycleRequestWindows{ServedUntil: 100, RetainUntil: 200}
	next := LifecycleRequestWindows{ServedUntil: 250, RetainUntil: 350}
	for _, row := range []struct {
		id               string
		received, cutoff int64
	}{
		{"insufficient", 1, 8}, {"a", 2, 9}, {"b", 2, 9},
	} {
		a := AdmissionRecord{ID: row.id, Kind: 5, Raw: []byte(row.id), Received: row.received, Origin: "client", Parents: "[]"}
		if err := st.WriteLifecycleIntent(ctx, a, "owner", unused, []LifecycleTarget{{Type: "address", Value: address, Cutoff: row.cutoff}}, LifecycleEffects{}); err != nil {
			t.Fatal(err)
		}
	}
	candidate := LifecycleCandidate{Author: "owner", ID: "late", Address: address, Created: 9, Kind: 39844}
	foreign := candidate
	foreign.Author = "foreign"
	newer := candidate
	newer.Created++
	for _, c := range []LifecycleCandidate{foreign, newer} {
		if got, err := st.UseLifecycleGate(ctx, c, 101, next); got != "" || err != nil {
			t.Fatalf("unexpected match: %q, %v", got, err)
		}
	}
	if got, err := st.UseLifecycleGate(ctx, candidate, 101, next); got != "a" || err != nil {
		t.Fatalf("winner: %q, %v", got, err)
	}
	older := LifecycleRequestWindows{ServedUntil: 249, RetainUntil: 349}
	if got, err := st.UseLifecycleGate(ctx, candidate, 100, older); got != "a" || err != nil {
		t.Fatalf("older renewal: %q, %v", got, err)
	}
	next.Used = true
	if got, err := st.LifecycleWindows(ctx, "a", "owner"); got != next || err != nil {
		t.Fatalf("winner deadlines: %+v, %v", got, err)
	}
	if got, err := st.LifecycleWindows(ctx, "b", "owner"); got != unused || err != nil {
		t.Fatalf("loser deadlines: %+v, %v", got, err)
	}
	if got, err := st.UseLifecycleGate(ctx, candidate, next.RetainUntil, next); got != "" || err != nil {
		t.Fatalf("expired match: %q, %v", got, err)
	}
}

func TestLifecycleIntentSuppressesBeforeBackendEffects(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	coord := "30617:owner:repo"
	a := AdmissionRecord{ID: "announcement", Coordinate: coord, Kind: 30617, Raw: []byte("announcement"), Phase: "intent", Disposition: "listed", Origin: "client", Parents: "[]"}
	if err := st.WriteAdmission(ctx, a, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishAdmission(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := st.AdmissionVisibility(ctx, a.ID); !visible || err != nil {
		t.Fatalf("initial visibility: %v, %v", visible, err)
	}
	request := AdmissionRecord{ID: "deletion", Kind: 5, Raw: []byte("deletion"), Received: 50, Origin: "client", Parents: "[]"}
	w := LifecycleRequestWindows{ServedUntil: 100, RetainUntil: 150}
	effects := LifecycleEffects{Hold: []string{a.ID}, Park: []LifecycleParking{{Coordinate: coord, AnchorID: "nonexistent", ArchivePath: "archive"}}, HoldingUntil: 200}
	if err := st.WriteLifecycleIntent(ctx, request, "owner", w, nil, effects); err == nil {
		t.Fatal("missing archive anchor was accepted")
	}
	if _, visible, err := st.AdmissionVisibility(ctx, a.ID); !visible || err != nil {
		t.Fatalf("failed intent changed visibility: %v, %v", visible, err)
	}
	effects.Park[0].AnchorID = a.ID
	if err := st.WriteLifecycleIntent(ctx, request, "owner", w, nil, effects); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := st.AdmissionVisibility(ctx, a.ID); visible || err != nil {
		t.Fatalf("after intent: %v, %v", visible, err)
	}
	if parked, err := st.IsCoordinateParked(ctx, coord); !parked || err != nil {
		t.Fatalf("after intent: %v, %v", parked, err)
	}
	var archive string
	if err := st.db.QueryRowContext(ctx, `SELECT archive_path FROM repo_holding WHERE event_id=?`, a.ID).Scan(&archive); err != nil || archive != "archive" {
		t.Fatalf("archive journal: %q, %v", archive, err)
	}
	intent, err := st.Admission(ctx, request.ID)
	if err != nil || intent.Phase != "intent" {
		t.Fatalf("deletion journal: %v, %v", intent.Phase, err)
	}
}

func TestLifecycleHistoryCapturesBeforeReplacement(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := AdmissionRecord{ID: "old", Coordinate: "30617:owner:repo", Kind: 30618, Created: 80, Raw: []byte("old signed state"), Phase: "intent", Origin: "client", Parents: "[]"}
	if err := st.WriteAdmission(ctx, old, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := st.FinishAdmission(ctx, old, false); err != nil {
		t.Fatal(err)
	}
	next := old
	next.ID, next.Coordinate, next.Created, next.Received = "new", "30617:other:repo", 90, 100
	deadline := time.UnixMilli(200)
	if err := st.WriteAdmissionWithHistory(ctx, next, []string{old.ID}, deadline); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := st.AdmissionVisibility(ctx, old.ID); visible || err != nil {
		t.Fatalf("old state visibility: %v, %v", visible, err)
	}
	if got, err := st.LifecycleHistory(ctx, old.Coordinate, old.Kind, deadline.Add(-time.Millisecond), 10); len(got) != 1 || err != nil || got[0].ID != old.ID || string(got[0].Raw) != string(old.Raw) {
		t.Fatalf("history: %+v, %v", got, err)
	}
	if got, err := st.LifecycleHistory(ctx, old.Coordinate, old.Kind, deadline, 10); len(got) != 0 || err != nil {
		t.Fatalf("expired history: %+v, %v", got, err)
	}
}

func TestIsCoordinateParked(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "lifecycle.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`INSERT INTO repo_lifecycle(coordinate,visibility,disposition) VALUES('blocked','parked','listed'),('warming','pending','listed'),('ready','active','listed')`); err != nil {
		t.Fatal(err)
	}
	for coordinate, want := range map[string]bool{"blocked": true, "warming": false, "ready": false, "unknown": false} {
		got, err := st.IsCoordinateParked(ctx, coordinate)
		if err != nil || got != want {
			t.Fatalf("parked %s = %v, %v; want %v", coordinate, got, err, want)
		}
	}
}
