package hiveci

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/loom"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCISharedClaimAndRecovery(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			var first, second *store.CIClaims
			var db *sql.DB
			expireSQL := "UPDATE ci_runs SET lease_until=0 WHERE run_id=?"
			if backend == "postgres" {
				dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("GRASP_TEST_POSTGRES_DSN not set")
				}
				schema := fmt.Sprintf("w0a_%d_%d", os.Getpid(), time.Now().UnixNano())
				a, err := store.OpenPostgresInSchema(dsn, schema)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if err := a.DropSchema(ctx, schema); err != nil {
						t.Error(err)
					}
					a.Close()
				})
				b, err := store.OpenPostgresInSchema(dsn, schema)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { b.Close() })
				first, second = a.CIClaims(), b.CIClaims()
				db, err = sql.Open("pgx", dsn)
				if err != nil {
					t.Fatal(err)
				}
				expireSQL = "UPDATE " + schema + ".ci_runs SET lease_until=0 WHERE run_id=$1"
			} else {
				path := filepath.Join(t.TempDir(), "claims.db")
				ledger, err := store.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { ledger.Close() })
				first, second = ledger.CIClaims(), ledger.CIClaims()
				db, err = sql.Open("sqlite3", path)
				if err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { db.Close() })
			st, mapping, priv := newHiveTestStore(t)
			workflow := ".gitea/workflows/ci.yml"
			repo := setupHiveRepo(t, mapping, workflow)
			act, count := countingAct(t)
			makeRunner := func(claims *store.CIClaims) (*Runner, *recordingStatusSink) {
				r := New(Config{Enabled: true, ActPath: act, TriggerRepos: []string{"*"}}, st, repo.repositoriesDir, nil)
				sink := &recordingStatusSink{}
				r.SetStatusSink(sink, "hive-ci")
				r.SetSharedClaims(claims)
				return r, sink
			}
			r1, s1 := makeRunner(first)
			r2, s2 := makeRunner(second)
			tags := nostr.Tags{{"d", mapping.RepoID}, {"p", mapping.Pubkey}, {"refs/heads/main", repo.commit}}
			ev := signedHiveEvent(t, priv, relay.KindRepositoryState, tags, "")
			ready := make(chan struct{}, 2)
			start := make(chan struct{})
			results := make(chan error, 2)
			for _, r := range []*Runner{r1, r2} {
				go func() { copy := *ev; ready <- struct{}{}; <-start; results <- r.HandleEvent(ctx, &copy) }()
			}
			<-ready
			<-ready
			close(start)
			for range 2 {
				if err := <-results; err != nil {
					t.Fatal(err)
				}
			}
			assertActCount(t, count, 1)
			if len(s1.statuses)+len(s2.statuses) != 1 {
				t.Fatalf("expected one terminal status: %v, %v", s1.statuses, s2.statuses)
			}

			ev = signedHiveEvent(t, priv, relay.KindRepositoryState, tags, "replacement fixture")
			ref := localStatusRef(mapping, ev, "push", repo.commit, workflow)
			coordinate := mapping.Pubkey + ":" + mapping.RepoID
			recovery := loom.Status{Ref: ref, State: store.LoomStatusError, Source: store.LoomSourceLocalRecovery, Description: "outcome unavailable"}
			won, err := first.Claim(ctx, store.CIClaim{RunID: ref.WorkflowRunID, Key: store.LegacyCIKey(coordinate, ev.ID.Hex(), repo.commit, workflow, "push"), Coordinate: coordinate, TriggerID: ev.ID.Hex(), Commit: repo.commit, Workflow: workflow, Backend: "legacy-local", Document: encodeSharedStatus(recovery)})
			if !won || err != nil {
				t.Fatalf("seed owned run: %v, %v", won, err)
			}
			s2.statuses = nil
			if err := r2.RecoverInterruptedLocalRuns(ctx); err != nil {
				t.Fatal(err)
			}
			if len(s2.statuses) != 0 {
				t.Fatal("recovered a live lease")
			}
			if _, err := db.ExecContext(ctx, expireSQL, ref.WorkflowRunID); err != nil {
				t.Fatal(err)
			}
			if err := r2.RecoverInterruptedLocalRuns(ctx); err != nil {
				t.Fatal(err)
			}
			if len(s2.statuses) != 1 || s2.statuses[0].Source != store.LoomSourceLocalRecovery || !strings.Contains(s2.statuses[0].Description, "outcome unavailable") {
				t.Fatalf("wrong recovery: %+v", s2.statuses)
			}
			if ok, err := first.FinishLocal(ctx, ref.WorkflowRunID, "success", encodeSharedStatus(recovery)); ok || err != nil {
				t.Fatalf("stale executor terminal CAS: %v, %v", ok, err)
			}
			if err := r2.HandleEvent(ctx, ev); err != nil {
				t.Fatal(err)
			}
			assertActCount(t, count, 1)
		})
	}
}
