package graspci

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type statusRecorder struct{ sent []gitea.CommitStatus }

func (r *statusRecorder) CreateCommitStatus(_ context.Context, _, _, _ string, s gitea.CommitStatus) error {
	r.sent = append(r.sent, s)
	return nil
}

func TestCIStatusMonotonic(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "ci.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger, err := db.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	queue := func(id string) store.ParityCIRunSnapshot {
		t.Helper()
		run := store.ParityCIRun{RunID: id, ClaimKey: id, Coordinate: "repo", Commit: "commit", WorkflowPath: "workflows/ci.yml"}
		if added, err := ledger.Queue(ctx, run, nil); err != nil || !added {
			t.Fatalf("queue %t %v", added, err)
		}
		return store.ParityCIRunSnapshot{ParityCIRun: run, State: "queued"}
	}
	old := queue("z")
	if ok, err := QueueGiteaStatus(ctx, ledger, old, "ci", ""); err != nil || !ok {
		t.Fatalf("old pending %t %v", ok, err)
	}
	lease, ok, err := ledger.Claim(ctx, old.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim %t %v", ok, err)
	}
	if ok, err := ledger.Conclude(ctx, lease, "failure", nil); err != nil || !ok {
		t.Fatalf("conclude %t %v", ok, err)
	}
	old.Revision = lease.Revision + 1
	if ok, err := QueueGiteaStatus(ctx, ledger, old, "ci", "failure"); err != nil || !ok {
		t.Fatalf("old terminal %t %v", ok, err)
	}
	newer := queue("a")
	if ok, err := QueueGiteaStatus(ctx, ledger, newer, "ci", ""); err != nil || !ok {
		t.Fatalf("new pending %t %v", ok, err)
	}
	clock, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer clock.Close()
	if _, err := clock.ExecContext(ctx, `UPDATE ci_runs SET queued_at=1000`); err != nil {
		t.Fatal(err)
	}
	due, err := ledger.DueCIStatuses(ctx, 8)
	if err != nil || len(due) != 3 {
		t.Fatalf("due %d %v", len(due), err)
	}
	recorder := new(statusRecorder)
	location := func(context.Context, string) (string, string, error) { return "owner", "repo", nil }
	// Deliver the newest first, then replay the stale queued and failed statuses.
	for _, want := range []string{"a", "z"} {
		for _, item := range due {
			if item.RunID == want {
				if err := deliverGiteaStatus(ctx, ledger, recorder, location, item); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if len(recorder.sent) != 1 || recorder.sent[0].State != "pending" {
		t.Fatalf("non-monotonic projection: %+v", recorder.sent)
	}
}
