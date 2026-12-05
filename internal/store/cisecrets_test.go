// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

const secretCrashExit = 73

func TestCISecretResealCrashRecovery(t *testing.T) {
	if path := os.Getenv("GRASP_TEST_CI_SECRET_CRASH_DB"); path != "" {
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		db.db.SetMaxOpenConns(1)
		ledger, err := db.ParityCILedger("test")
		if err != nil {
			t.Fatal(err)
		}
		snap, err := ledger.SecretFrontier(t.Context(), "scope")
		if err != nil {
			t.Fatal(err)
		}
		conn, err := db.db.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		err = conn.Raw(func(raw any) error {
			// Terminate after the selected write, with the SQL transaction still
			// open. os.Exit bypasses Go defers and SQLite's connection shutdown.
			return raw.(*sqlite3.SQLiteConn).RegisterFunc("simulate_crash", func() int {
				os.Exit(secretCrashExit)
				return 0
			}, false)
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = conn.Close(); err != nil {
			t.Fatal(err)
		}
		trigger := os.Getenv("GRASP_TEST_CI_SECRET_CRASH_TRIGGER")
		if _, err = db.db.Exec(`CREATE TRIGGER crash_reseal ` + trigger + ` BEGIN SELECT simulate_crash(); END`); err != nil {
			t.Fatal(err)
		}
		_, err = ledger.ApplySealedSecretFrontier(t.Context(), CISecretReceipt{"scope", "after", "author", "ad", 2},
			[]CISecretOperation{{Name: "WORKFLOW_SECRETS_DECRYPTION_BUNKER", KeyID: "v1", Ciphertext: []byte{3}}, {Name: "Z_NEW", KeyID: "sealed-v1:v1", Ciphertext: []byte{4}}},
			snap, []CISecretOperation{{Name: "FIRST", KeyID: "sealed-v1:v1", Ciphertext: []byte{5}}, {Name: "SECOND", KeyID: "sealed-v1:v1", Ciphertext: []byte{6}}})
		t.Fatalf("expected abrupt exit at fault point, got %v", err)
	}
	for _, point := range []struct{ name, sql string }{
		{"first rewrite", `AFTER UPDATE ON ci_secret_frontier WHEN OLD.name='FIRST'`},
		{"last rewrite", `AFTER UPDATE ON ci_secret_frontier WHEN OLD.name='SECOND'`},
		{"binding", `AFTER INSERT ON ci_secret_frontier WHEN NEW.name='WORKFLOW_SECRETS_DECRYPTION_BUNKER'`},
		{"last write before commit", `AFTER INSERT ON ci_secret_frontier WHEN NEW.name='Z_NEW'`},
	} {
		t.Run(point.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ci.db")
			db, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			ledger, err := db.ParityCILedger("test")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ledger.ApplyOrdinarySecretFrontier(t.Context(), CISecretReceipt{"scope", "before", "author", "ad", 1},
				[]CISecretOperation{{Name: "FIRST", KeyID: "v1", Ciphertext: []byte{1}}, {Name: "SECOND", KeyID: "v1", Ciphertext: []byte{2}}}); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCISecretResealCrashRecovery$")
			cmd.Env = append(os.Environ(), "GRASP_TEST_CI_SECRET_CRASH_DB="+path, "GRASP_TEST_CI_SECRET_CRASH_TRIGGER="+point.sql)
			output, err := cmd.CombinedOutput()
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != secretCrashExit {
				t.Fatalf("fault point not reached: %v %s", err, output)
			}
			db, err = Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			ledger, err = db.ParityCILedger("test")
			if err != nil {
				t.Fatal(err)
			}
			rows, err := ledger.SecretFrontier(t.Context(), "scope")
			if err != nil || len(rows) != 2 {
				t.Fatalf("partial state survived crash: %d %v", len(rows), err)
			}
			for i, row := range rows {
				if row.EventID != "before" || row.KeyID != "v1" || len(row.Ciphertext) != 1 || row.Ciphertext[0] != byte(i+1) {
					t.Fatal("partial rewrite survived crash")
				}
			}
		})
	}
}

func TestNixSecretGrantInvalidatedAcrossLeaseChange(t *testing.T) {
	t.Run("recovered", func(t *testing.T) { testNixSecretGrantInvalidated(t, false) })
	t.Run("binding wins before the first wire write", func(t *testing.T) { testNixSecretGrantInvalidated(t, true) })
}

func testNixSecretGrantInvalidated(t *testing.T, ownIntent bool) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "stale.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { db.Close() }()
	l, err := db.ParityCILedger("fixture")
	if err != nil {
		t.Fatal(err)
	}
	r := ParityCIRun{RunID: "run", ClaimKey: "run", Coordinate: "scope", Backend: "nix", Family: "nix", Binding: "{}", Plan: "{}"}
	if ok, err := l.QueueNixWithGraph(ctx, r, nil, nil, []string{"job"}, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	lease, ok, err := l.Claim(ctx, "run", 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	receipt := CISecretReceipt{"scope", "ordinary", "owner", "ad", 1}
	if _, err = l.ApplyOrdinarySecretFrontier(ctx, receipt, []CISecretOperation{{Name: "TOKEN", KeyID: "ordinary", Ciphertext: []byte{1}}}); err != nil {
		t.Fatal(err)
	}
	rows, err := l.SecretFrontier(ctx, "scope")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.ExecContext(ctx, `UPDATE ci_jobs SET state='allocated' WHERE job_id='job';
 INSERT INTO ci_allocations(allocation_id,run_id,job_id,attempt,provider,advertisement_id,raw_advertisement,raw_allocation,inbox_relays,result_relays,start_deadline,cancellation_state,capacity_reserved) VALUES('old','run','job',1,'provider','offer',X'00',X'00','[]','[]',1,'none',1)`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.db.ExecContext(ctx, `INSERT INTO ci_nix_secret_grants(allocation_id,revision) VALUES('old',?)`, CISecretRevision(rows)); err != nil {
		t.Fatal(err)
	}
	const token = "first-launch"
	if ownIntent {
		if err = l.nixSecretGrant(ctx, lease, "old", token, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	receipt.CreatedAt, receipt.EventID = 2, "binding"
	if _, err = l.ApplySealedSecretFrontier(ctx, receipt, []CISecretOperation{{Name: "WORKFLOW_SECRETS_DECRYPTION_BUNKER", KeyID: "binding", Ciphertext: []byte{2}}},
		rows, []CISecretOperation{{Name: "TOKEN", KeyID: "sealed", Ciphertext: []byte{3}}}); err != nil {
		t.Fatal(err)
	}
	send := func() error { t.Error("stale secret grant reached the wire"); return nil }
	if ownIntent {
		err = l.nixSecretGrant(ctx, lease, "old", token, false, send)
	} else {
		if err = l.ReleaseNixLease(ctx, lease); err != nil {
			t.Fatal(err)
		}
		if err = db.Close(); err != nil {
			t.Fatal(err)
		}
		db, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		l, err = db.ParityCILedger("fixture")
		if err != nil {
			t.Fatal(err)
		}
		lease, ok, err = l.Recover(ctx, "run", lease.Revision, time.Minute)
		if err != nil || !ok {
			t.Fatalf("recover: %v %v", ok, err)
		}
		if ok, err := l.ResumeNixRun(ctx, lease); err != nil || !ok {
			t.Fatalf("resume: %v %v", ok, err)
		}

		err = l.PublishNixSecretGrant(ctx, lease, "old", send)
	}
	if !errors.Is(err, ErrCINixStaleGrant) {
		t.Fatalf("unsent grant not invalidated: %v", err)
	}

	jobs, err := l.NixJobs(ctx, "run")
	if err != nil || len(jobs) != 1 || jobs[0].State != "pending" {
		t.Fatalf("fresh release cannot resume: %v", err)
	}
	if allocations, err := l.NixAllocations(ctx, "run"); err != nil || len(allocations) != 0 {
		t.Fatal("stale grant or its reservation survived")
	}
}
