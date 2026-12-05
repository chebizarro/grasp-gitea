package store

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestActLedgerKeepsReceiptsAndDoesNotRelaunch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ci.db")
	first, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	a, err := first.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	checkActLedger(t, a, b)
}

func TestActPostgresLedgerKeepsReceiptsAndDoesNotRelaunch(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	schema := fmt.Sprintf("w11_%d_%d", os.Getpid(), time.Now().UnixNano())
	first, err := OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	defer func() {
		if err := first.DropSchema(context.Background(), schema); err != nil {
			t.Error(err)
		}
	}()
	second, err := OpenPostgresInSchema(dsn, schema)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	a, err := first.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	b, err := second.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	checkActLedger(t, a, b)
}

func checkActLedger(t *testing.T, a, b *ParityCILedger) {
	t.Helper()
	ctx := t.Context()
	c := a.claims
	run := ParityCIRun{RunID: "run", ClaimKey: "claim", Coordinate: "coordinate", TriggerID: "trigger", Commit: "commit", WorkflowPath: "workflow", WorkflowSHA256: "digest", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := a.QueueActWithGraph(ctx, run, nil, nil, []string{"build", "test"}, []CIPlanEdge{{Job: "test", Name: "build", PrerequisiteJob: "build"}}); err != nil || !ok {
		t.Fatalf("queue: %t %v", ok, err)
	}
	start := make(chan struct{})
	claims := make(chan struct {
		ledger *ParityCILedger
		lease  ParityCILease
		won    bool
		err    error
	}, 2)
	for _, l := range []*ParityCILedger{a, b} {
		go func() {
			<-start
			lease, won, err := l.Claim(ctx, run.RunID, 0, time.Minute)
			claims <- struct {
				ledger *ParityCILedger
				lease  ParityCILease
				won    bool
				err    error
			}{l, lease, won, err}
		}()
	}
	close(start)
	x, y := <-claims, <-claims
	if x.err != nil || y.err != nil || x.won == y.won {
		t.Fatalf("claim receipts: %+v %+v", x, y)
	}
	if !x.won {
		x, y = y, x
	}
	const relay = "wss://repo.example/"
	rec := ActJobReceipt{Job: "build", EventID: "id", Author: "act-key", State: "accepted", Relay: relay, Raw: []byte(`{"fixture_only":"terminal raw"}`)}
	pub := []ParityCIPublish{{EventID: rec.EventID, Destination: relay, Payload: rec.Raw}}
	if ok, err := x.ledger.RecordActJob(ctx, x.lease, rec, pub); err != nil || !ok {
		t.Fatalf("persist: %t %v", ok, err)
	}
	if ok, err := x.ledger.RecordActJob(ctx, x.lease, rec, pub); err != nil || ok {
		t.Fatalf("replay: %t %v", ok, err)
	}
	var frozen string
	if err := c.db.QueryRowContext(ctx, c.query("SELECT frozen_evidence FROM ci_edges WHERE run_id=$1 AND job_id=$2"), run.RunID, "test").Scan(&frozen); err != nil || frozen != rec.EventID {
		t.Fatalf("edge evidence %q: %v", frozen, err)
	}
	if _, err := c.db.ExecContext(ctx, c.query("UPDATE ci_runs SET lease_until=0 WHERE run_id=$1"), run.RunID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := y.ledger.Claim(ctx, run.RunID, x.lease.Revision, time.Minute); err != nil || ok {
		t.Fatalf("relaunched lost ownership: %t %v", ok, err)
	}
	recovery, ok, err := y.ledger.Recover(ctx, run.RunID, x.lease.Revision, time.Minute)
	if err != nil || !ok {
		t.Fatalf("recovery: %t %v", ok, err)
	}
	restored, ok, err := y.ledger.Run(ctx, run.RunID)
	if err != nil || !ok || restored.State != "interrupted" {
		t.Fatalf("interrupted state: %s %t %v", restored.State, ok, err)
	}
	receipts, err := y.ledger.ActJobReceipts(ctx, run.RunID)
	if err != nil || len(receipts) != 1 || receipts[0].Job != rec.Job || !bytes.Equal(receipts[0].Raw, rec.Raw) {
		t.Fatalf("stored receipts: %+v %v", receipts, err)
	}
	if _, err := c.db.ExecContext(ctx, c.query("UPDATE ci_runs SET state='cancelling' WHERE run_id=$1"), run.RunID); err != nil {
		t.Fatal(err)
	}
	rec.Job = "test"
	if ok, err := y.ledger.RecordActJob(ctx, recovery, rec, pub); err != nil || ok {
		t.Fatalf("cancelling recovery minted a receipt: %t %v", ok, err)
	}
	neverStarted := run
	neverStarted.RunID, neverStarted.ClaimKey = "never-started", "never-started"
	if ok, err := a.QueueActWithGraph(ctx, neverStarted, nil, nil, []string{"test"}, nil); err != nil || !ok {
		t.Fatalf("queue not-started run: %t %v", ok, err)
	}
	if _, err := c.db.ExecContext(ctx, c.query("UPDATE ci_runs SET state='cancelling' WHERE run_id=$1"), neverStarted.RunID); err != nil {
		t.Fatal(err)
	}
	recovery, ok, err = b.Recover(ctx, neverStarted.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("not-started recovery: %t %v", ok, err)
	}
	if ok, err = b.RecordActJob(ctx, recovery, rec, pub); err != nil || ok {
		t.Fatalf("not-started recovery minted a receipt: %t %v", ok, err)
	}
}
