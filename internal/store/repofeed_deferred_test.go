package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestUpgradeAddsReflectorBookkeepingWithoutResettingFeed(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "existing.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Recreate the pre-upgrade schema for this change, leaving populated
	// admission/feed tables and an already advanced consumer cursor intact.
	for _, stmt := range []string{
		`DROP TABLE repo_feed_deferred`,
		`DROP TABLE repo_native_pull_repair`,
		`INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES ('accepted:first','repo-one','first',TRUE,1),('accepted:second','repo-two','second',TRUE,2)`,
		`INSERT INTO repo_admission(event_id,coordinate,kind,created_at,raw_event,phase,disposition,accepted_seq,received_at) VALUES ('first','repo-one',30617,1,X'7B7D','active','listed',1,1),('second','repo-two',30617,2,X'7B7D','active','listed',2,2)`,
		`INSERT INTO repo_feed_offsets(consumer,accepted_seq) VALUES ('reflector',1)`,
	} {
		if _, err := db.db.ExecContext(ctx, stmt); err != nil {
			db.Close()
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, err := db.AdmissionFeedAt(ctx, 1)
	if err != nil || first.EventID != "first" {
		t.Fatalf("previous feed row: %+v %v", first, err)
	}
	next, err := db.NextAdmissionFeed(ctx, "reflector")
	if err != nil || next.EventID != "second" {
		t.Fatalf("previous cursor: %+v %v", next, err)
	}
	due := time.Unix(100, 0)
	if err := db.DeferAdmissionFeed(ctx, "reflector", next, due, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.NextAdmissionFeed(ctx, "reflector"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cursor did not advance: %v", err)
	}
	if seq, when, attempts, err := db.NextDeferredAdmission(ctx, "reflector"); err != nil || seq != next.Seq || !when.Equal(due) || attempts != 1 {
		t.Fatalf("deferred row: %v %v %v %v", seq, when, attempts, err)
	}
	if claimed, err := db.ClaimNativePullRepair(ctx, 42); err != nil || !claimed {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	if refused, err := db.NativePullRepairRefused(ctx, 42); err != nil || refused {
		t.Fatalf("initial refusal: %v %v", refused, err)
	}
	if err := db.RefuseNativePullRepair(ctx, 42); err != nil {
		t.Fatal(err)
	}
	if refused, err := db.NativePullRepairRefused(ctx, 42); err != nil || !refused {
		t.Fatalf("persist refusal: %v %v", refused, err)
	}
}
