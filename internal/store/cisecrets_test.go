// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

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
