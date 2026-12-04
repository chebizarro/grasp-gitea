package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSQLiteParityMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bridge.db")
	old, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE purgatory_events (
		event_id TEXT PRIMARY KEY, pubkey TEXT NOT NULL, kind INTEGER NOT NULL,
		d_tag TEXT NOT NULL DEFAULT '', event_json TEXT NOT NULL, event_created_at INTEGER NOT NULL DEFAULT 0,
		required_shas TEXT NOT NULL, repo_path TEXT NOT NULL, accepted_at TIMESTAMP NOT NULL
	);
	INSERT INTO purgatory_events(event_id,pubkey,kind,event_json,required_shas,repo_path,accepted_at)
	VALUES('legacy','owner',30618,'{"created_at":123}','["old-sha"]','/old/path','2026-01-01');`); err != nil {
		old.Close()
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer st.Close()
			var event, shas, origin string
			var coordinate sql.NullString
			var expiresAt sql.NullInt64
			var softExpired bool
			err := st.db.QueryRow(`SELECT event_json,required_shas,origin,coordinate,expires_at,soft_expired FROM purgatory_events WHERE event_id='legacy'`).Scan(&event, &shas, &origin, &coordinate, &expiresAt, &softExpired)
			if err != nil {
				t.Fatal(err)
			}
			if event != `{"created_at":123}` || shas != `["old-sha"]` || origin != "client" || coordinate.Valid || expiresAt.Valid || softExpired {
				t.Fatal("legacy hold was changed or prematurely backfilled")
			}
			assertParityTablesEmpty(t, st.db, []string{"repo_feed", "repo_admission", "repo_event_index", "repo_feed_offsets", "relay_sync_frontiers", "git_hydration", "repo_lifecycle", "repo_tombstones", "repo_history", "repo_holding", "grasp06_submissions", "blossom_refs", "blossom_blobs"})
			checkCISchema(t, st.db)
		}()
	}
}

func TestPostgresParityMigration(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	schema := fmt.Sprintf("w0_%d_%d", os.Getpid(), time.Now().UnixNano())
	st, err := OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer st.Close()
		if err := st.DropSchema(context.Background(), schema); err != nil {
			t.Error(err)
		}
	})
	checkCISchema(t, st.db)
	if err := st.ensureSchema(); err != nil {
		t.Fatal(err)
	}
	checkCISchema(t, st.db)
}

func assertParityTablesEmpty(t *testing.T, db *sql.DB, names []string) {
	t.Helper()
	for _, name := range names {
		var rows int
		if err := db.QueryRow("SELECT count(*) FROM " + name).Scan(&rows); err != nil || rows != 0 {
			t.Fatalf("expected new, inert table %s, got %d rows: %v", name, rows, err)
		}
	}
}

func checkCISchema(t *testing.T, db *sql.DB) {
	t.Helper()
	assertParityTablesEmpty(t, db, []string{"ci_runs", "ci_jobs", "ci_allocations", "ci_edges", "ci_evidence", "ci_ready_evidence", "ci_control", "ci_groups", "ci_secret_frontier", "ci_outbox"})
	// Use a transaction per check so an expected Postgres constraint error
	// does not mask any subsequent assertion.
	const payload = `INSERT INTO ci_outbox (event_id,destination,payload,next_attempt_at) VALUES ('e','wss://relay.example','signed bytes',1)`
	const gitea = `INSERT INTO ci_outbox (run_id,transition_revision,destination,payload,next_attempt_at) VALUES ('r',0,'gitea','status bytes',1)`
	for _, stmt := range []string{payload, gitea} {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		_, insertErr := tx.Exec(stmt)
		var duplicateErr error
		if insertErr == nil {
			_, duplicateErr = tx.Exec(stmt)
		}
		rollbackErr := tx.Rollback()
		if insertErr != nil || duplicateErr == nil || rollbackErr != nil {
			t.Fatalf("outbox primary identity: insert=%v duplicate=%v rollback=%v", insertErr, duplicateErr, rollbackErr)
		}
	}
	if _, err := db.Exec(`INSERT INTO ci_outbox(destination,payload,next_attempt_at) VALUES ('invalid','data',0)`); err == nil {
		t.Fatal("outbox allowed a row with neither publication identity")
	}
}
