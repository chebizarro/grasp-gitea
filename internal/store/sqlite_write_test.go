package store

import (
	"database/sql"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattn/go-sqlite3"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestSQLiteWriterDSNPreservesOptions(t *testing.T) {
	dsn, err := sqliteStoreDSN("file:fixture?cache=private&fixture=left?right&_busy_timeout=31&_txlock=deferred")
	if err != nil {
		t.Fatal(err)
	}
	name, query, _ := strings.Cut(dsn, "?")
	got, err := url.ParseQuery(query)
	if err != nil || name != "file:fixture" || got.Get("fixture") != "left?right" || got.Get("cache") != "private" || got.Get("_busy_timeout") != "31" || got.Get("_txlock") != "immediate" {
		t.Fatalf("writer DSN did not preserve configured options: %q %v", dsn, err)
	}
}

func TestSQLiteDeferredAdmissionSnapshotCannotUpgrade(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "repo.sqlite")
	writer, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	// Reconstruct the old FinishAdmission ordering using the original driver
	// defaults (including the five-second busy handler).
	legacy, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	tx, err := legacy.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM repo_lifecycle`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if err := writer.SaveRelayFrontier(ctx, "wss://fixture.invalid", "frontier", relay.Frontier{Since: 1}); err != nil {
		t.Fatal(err)
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES('fixture','repo','event',TRUE,1)`)
	var sqliteErr sqlite3.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.ExtendedCode != sqlite3.ErrBusySnapshot {
		t.Fatalf("deferred read-to-write upgrade returned %v; want SQLITE_BUSY_SNAPSHOT", err)
	}
}

func TestSQLiteAdmissionWriterReservationAcrossHandles(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "repo.sqlite")
	admission, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer admission.Close()
	// A zero-wait handle is a probe. Production retains the driver's busy
	// timeout; this probe makes any attempt to steal the writer slot observable.
	other, err := Open(path + "?_busy_timeout=0")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	a := AdmissionRecord{ID: "event", Coordinate: "30617:owner:repo", Kind: 30617, Raw: []byte(`{}`), Phase: "intent", Disposition: "listed"}
	if err := other.WriteAdmission(ctx, a, nil, nil); err != nil {
		t.Fatal(err)
	}
	tx, err := admission.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM repo_lifecycle`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Admission(ctx, a.ID); err != nil {
		t.Fatalf("WAL reader could not coexist with writer reservation: %v", err)
	}
	if err := other.FinishAdmission(ctx, a, false); !errors.Is(err, ErrAdmissionBusy) {
		t.Fatalf("contending admission finish: %v, want retryable busy before any writes", err)
	}
	if row, err := other.Admission(ctx, a.ID); err != nil || row.Phase != "intent" {
		t.Fatalf("failed lock acquisition changed the journal: %+v %v", row, err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := other.FinishAdmission(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	if row, err := admission.Admission(ctx, a.ID); err != nil || row.Phase != "active" {
		t.Fatalf("released writer did not allow finalization: %+v %v", row, err)
	}
}
