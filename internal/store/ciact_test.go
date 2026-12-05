package store

import (
	"bytes"
	"context"
	"errors"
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
	t.Run("staged-cancellation-and-recovery", func(t *testing.T) { checkActStagedCancellation(t, a, b) })
	t.Run("deferred-queue-does-not-starve", func(t *testing.T) { checkActDeferredQueue(t, a) })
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
	t.Run("staged-cancellation-and-recovery", func(t *testing.T) { checkActStagedCancellation(t, a, b) })
	t.Run("deferred-queue-does-not-starve", func(t *testing.T) { checkActDeferredQueue(t, a) })
	t.Run("frontier-lock-through-daemon-handoff", func(t *testing.T) { testActFrontierLockThroughHandoff(t, a, b) })
	t.Run("lease-expires-while-waiting-for-scope", func(t *testing.T) { testActLeaseExpiryAtSecretStart(t, a, b) })
}

func checkActStagedCancellation(t *testing.T, a, b *ParityCILedger) {
	ctx := t.Context()
	r := ParityCIRun{RunID: "staged-run", ClaimKey: "staged-claim", Coordinate: "staged-coordinate", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := a.QueueActWithGraph(ctx, r, nil, nil, []string{"build"}, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	l, ok, err := a.Claim(ctx, r.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	box := ActSandbox{Name: "sandbox", Endpoint: "unix:///run/grasp-act/lab.sock", Engine: "engine-id", Ledger: a.CoordinatorIdentity(), RunID: r.RunID}
	bad := box
	bad.Ledger = "foreign"
	if err := a.StageActSandbox(ctx, l, "build", bad); err == nil {
		t.Fatal("foreign ledger staged")
	}
	if err := a.StageActSandbox(ctx, l, "build", box); err != nil {
		t.Fatal(err)
	}
	if ok, err := a.ReserveActCell(ctx, l, "build"); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	if err := a.ConsumeActSandbox(ctx, l, "build", box); !errors.Is(err, ErrCIActLaunchDenied) {
		t.Fatalf("unconfirmed creation consumed: %v", err)
	}
	box.Prepared = true
	if err := a.PrepareActSandbox(ctx, l, "build", box); err != nil {
		t.Fatal(err)
	}
	if err := a.ConsumeActSandbox(ctx, l, "build", box); err != nil {
		t.Fatal(err)
	}
	if err := a.ConsumeActSandbox(ctx, l, "build", box); !errors.Is(err, ErrCIActLaunchDenied) {
		t.Fatalf("one-shot reservation was reusable: %v", err)
	}
	c := b.claims
	if _, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET state='cancelling', revision=revision+1 WHERE run_id=$1`), r.RunID); err != nil {
		t.Fatal(err)
	}
	started := false
	if err := a.StartActSecretCell(ctx, l, "build", "", func() error { started = true; return nil }); !errors.Is(err, ErrCIActLaunchDenied) || started {
		t.Fatalf("committed cancellation did not fence a secretless handoff: %v %v", err, started)
	}
	if _, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET lease_until=0 WHERE run_id=$1`), r.RunID); err != nil {
		t.Fatal(err)
	}
	recovery, ok, err := b.Recover(ctx, r.RunID, l.Revision+1, time.Minute)
	if err != nil || !ok {
		t.Fatalf("recover: %v %v", ok, err)
	}
	got, err := b.ActSandboxes(ctx, recovery)
	if err != nil || len(got) != 1 || got["build"] != box {
		t.Fatalf("missing recovery identity: %+v %v", got, err)
	}
	if err := a.ClearActSandbox(ctx, l, "build"); !errors.Is(err, ErrCIActLaunchDenied) {
		t.Fatalf("stale owner erased identity: %v", err)
	}
	if err := b.ClearActSandbox(ctx, recovery, "build"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := b.Claim(ctx, r.RunID, recovery.Revision, time.Minute); err != nil || ok {
		t.Fatalf("lost attempt relaunched: %v %v", ok, err)
	}
}

func checkActDeferredQueue(t *testing.T, ledger *ParityCILedger) {
	ctx := t.Context()
	for i := 0; i <= 16; i++ {
		id := fmt.Sprintf("deferred-%02d", i)
		r := ParityCIRun{RunID: id, ClaimKey: id, Coordinate: "queue-coordinate", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
		if ok, err := ledger.QueueActWithGraph(ctx, r, nil, nil, []string{"build"}, nil); err != nil || !ok {
			t.Fatalf("queue: %v %v", ok, err)
		}
		if i < 16 {
			snapshot, ok, err := ledger.Run(ctx, id)
			if err != nil || !ok {
				t.Fatal("cannot load blocked row")
			}
			if err := ledger.PostponeAct(ctx, snapshot, time.Minute); err != nil {
				t.Fatal(err)
			}
		}
	}
	due, err := ledger.ActDue(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0] != "deferred-16" {
		t.Fatalf("deferred rows starved eligible work: %v", due)
	}
}

func testActFrontierLockThroughHandoff(t *testing.T, a, b *ParityCILedger) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r := ParityCIRun{RunID: "handoff-run", ClaimKey: "handoff-claim", Coordinate: "handoff-coordinate", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := a.QueueActWithGraph(ctx, r, nil, nil, []string{"build"}, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	l, ok, err := a.Claim(ctx, r.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if ok, err := a.ReserveActCell(ctx, l, "build"); err != nil || !ok {
		t.Fatalf("reserve: %v %v", ok, err)
	}
	cli, ack := make(chan struct{}), make(chan struct{})
	started := make(chan error, 1)
	go func() {
		started <- a.StartActSecretCell(ctx, l, "build", CISecretRevision(nil), func() error {
			close(cli)
			select {
			case <-ack:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-cli:
	case err := <-started:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	writer, err := b.claims.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	var pid int
	if err := writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	revoked := make(chan error, 1)
	go func() { revoked <- b.lockSecretScope(ctx, writer, r.Coordinate) }()
	for {
		var blocked bool
		if err := b.claims.db.QueryRowContext(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case err := <-revoked:
			t.Fatalf("frontier could change after CLI startup but before daemon receipt: %v", err)
		default:
		}
	}
	close(ack)
	if err := <-started; err != nil {
		t.Fatal(err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if err := writer.Rollback(); err != nil {
		t.Fatal(err)
	}
}

func testActLeaseExpiryAtSecretStart(t *testing.T, a, b *ParityCILedger) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	r := ParityCIRun{RunID: "scope-lock-run", ClaimKey: "scope-lock-claim", Coordinate: "scope-lock-coordinate", Family: "act", Backend: "act-local", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := a.QueueActWithGraph(ctx, r, nil, nil, []string{"build"}, nil); err != nil || !ok {
		t.Fatalf("queue: %t %v", ok, err)
	}
	lease, ok, err := a.Claim(ctx, r.RunID, 0, 4*time.Second)
	if err != nil || !ok {
		t.Fatalf("claim: %t %v", ok, err)
	}
	if ok, err := a.ReserveActCell(ctx, lease, "build"); err != nil || !ok {
		t.Fatalf("reserve: %t %v", ok, err)
	}
	scope, err := b.claims.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer scope.Rollback()
	if err := b.lockSecretScope(ctx, scope, r.Coordinate); err != nil {
		t.Fatal(err)
	}
	var blocker int
	if err := scope.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- a.StartActSecretCell(ctx, lease, "build", CISecretRevision(nil), func() error { return errors.New("start called for expired lease") })
	}()
	for {
		select {
		case err := <-result:
			t.Fatalf("start did not wait for scope: %v", err)
		default:
		}
		var waiting bool
		if err := b.claims.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
	}
	// Wait on the actual database lease deadline, after observing the waiter.
	// Do not release the scope lock until that durable deadline has expired.
	if _, err := scope.ExecContext(ctx, `SELECT pg_sleep_until(to_timestamp((lease_until+1)/1000.0)) FROM ci_runs WHERE run_id=$1`, r.RunID); err != nil {
		t.Fatal(err)
	}
	if err := scope.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrCIActLaunchDenied) {
			t.Fatalf("expired lease passed guard: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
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
	if ok, err := x.ledger.ReserveActCell(ctx, x.lease, "build"); err != nil || !ok {
		t.Fatalf("reserve secret cell: %t %v", ok, err)
	}
	previous := CISecretRevision(nil)
	// The other connection commits a binding after release and before start.
	if n, err := y.ledger.ApplySecretFrontier(ctx, CISecretReceipt{Coordinate: run.Coordinate, EventID: "binding", Author: "owner", AdvertisementID: "advert"}, []CISecretOperation{{Name: "WORKFLOW_SECRETS_DECRYPTION_BUNKER", KeyID: "test", Ciphertext: []byte("fixture-ciphertext")}}); err != nil || n != 1 {
		t.Fatalf("commit binding: %d %v", n, err)
	}
	started := false
	startCell := func() error { started = true; return nil }
	if err := x.ledger.StartActSecretCell(ctx, x.lease, "build", previous, startCell); !errors.Is(err, ErrCISecretFrontierChanged) || started {
		t.Fatalf("stale secret grant started: %t %v", started, err)
	}
	frontier, err := x.ledger.SecretFrontier(ctx, run.Coordinate)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.ledger.StartActSecretCell(ctx, x.lease, "build", CISecretRevision(frontier), startCell); err != nil || !started {
		t.Fatalf("current secret grant not started: %t %v", started, err)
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
