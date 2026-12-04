package store

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestParityCILedgerSQLiteClaimAndRecovery(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "ci.db")
	db1, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	db2, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	a, err := db1.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	b, err := db2.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	run := ParityCIRun{RunID: "run", ClaimKey: "claim", Coordinate: "coordinate", TriggerID: "trigger", Commit: "commit", WorkflowPath: "workflow", WorkflowSHA256: "digest", Family: "act", Backend: "test", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if added, err := a.Queue(ctx, run, nil); err != nil || !added {
		t.Fatalf("queue: %t %v", added, err)
	}
	if added, err := b.Queue(ctx, run, nil); err != nil || added {
		t.Fatalf("queue replay: %t %v", added, err)
	}
	type attempt struct {
		ledger  *ParityCILedger
		lease   ParityCILease
		claimed bool
		err     error
	}
	start := make(chan struct{})
	results := make(chan attempt, 2)
	for _, ledger := range []*ParityCILedger{a, b} {
		go func() {
			<-start
			lease, claimed, err := ledger.Claim(ctx, run.RunID, 0, time.Minute)
			results <- attempt{ledger, lease, claimed, err}
		}()
	}
	close(start)
	x, y := <-results, <-results
	if x.err != nil || y.err != nil || x.claimed == y.claimed {
		t.Fatalf("claims: %+v %+v", x, y)
	}
	if !x.claimed {
		x, y = y, x
	}
	if _, err := db1.db.ExecContext(ctx, "UPDATE ci_runs SET lease_until=0 WHERE run_id=?", run.RunID); err != nil {
		t.Fatal(err)
	}
	if _, got, err := y.ledger.Claim(ctx, run.RunID, x.lease.Revision, time.Minute); err != nil || got {
		t.Fatalf("expired lease granted a new launch: %t %v", got, err)
	}
	lease, recovered, err := y.ledger.Recover(ctx, run.RunID, x.lease.Revision, time.Minute)
	if err != nil || !recovered || lease.Fence <= x.lease.Fence {
		t.Fatalf("recover: %+v %t %v", lease, recovered, err)
	}
	p := ParityCIPublish{EventID: "result", Destination: "wss://repo.example/", Payload: []byte(`{"signed":"original bytes"}`)}
	if changed, err := x.ledger.Conclude(ctx, x.lease, "success", []ParityCIPublish{p}); err != nil || changed {
		t.Fatalf("stale conclusion: %t %v", changed, err)
	}
	if changed, err := y.ledger.Conclude(ctx, lease, "startup_failure", []ParityCIPublish{p}); err != nil || !changed {
		t.Fatalf("interrupted conclusion: %t %v", changed, err)
	}
	var received []byte
	if err := db1.db.QueryRowContext(ctx, "SELECT payload FROM ci_outbox WHERE event_id=? AND destination=?", p.EventID, p.Destination).Scan(&received); err != nil || !bytes.Equal(received, p.Payload) {
		t.Fatalf("persisted payload: %q %v", received, err)
	}
}
