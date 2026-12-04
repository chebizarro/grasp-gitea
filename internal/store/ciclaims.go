package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"strings"
	"time"
)

// CIClaims is separate from AuthStore. Only a successful insert grants launch
// permission; lease takeover grants permission to project status, never launch.
type CIClaims struct {
	db     *sql.DB
	owner  string
	sqlite bool
}

const CIClaimLease = 30 * time.Second

func (s *PostgresStore) CIClaims() *CIClaims { return newCIClaims(s.db, false) }
func (s *SQLiteStore) CIClaims() *CIClaims   { return newCIClaims(s.db, true) }

func newCIClaims(db *sql.DB, sqlite bool) *CIClaims {
	var id [16]byte
	rand.Read(id[:])
	return &CIClaims{db: db, owner: hex.EncodeToString(id[:]), sqlite: sqlite}
}

type CIClaim struct {
	RunID, Key, Coordinate, TriggerID, Commit, Workflow, Backend, Document string
}

type CIClaimProjection struct {
	RunID, Document string
	Fence           int64
}

func (s *CIClaims) query(q string) string {
	now := `CAST(EXTRACT(EPOCH FROM statement_timestamp()) * 1000 AS BIGINT)`
	if s.sqlite {
		q = strings.ReplaceAll(q, "$", "?")
		now = `CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)`
	}
	return strings.ReplaceAll(q, "DB_NOW", now)
}

func ciChanged(result sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *CIClaims) Claim(ctx context.Context, c CIClaim) (bool, error) {
	return ciChanged(s.db.ExecContext(ctx, s.query(`INSERT INTO ci_runs
 (run_id,claim_key,coordinator_pubkey,coordinate,trigger_id,"commit",workflow_path,workflow_sha256,
 family,backend,state,revision,binding_doc,plan_doc,queued_at,started_at,lease_owner,lease_until,fence)
 VALUES ($1,$2,'',$3,$4,$5,$6,'','act',$7,'active',1,$8,'{"schema_version":1}',DB_NOW,DB_NOW,$9,DB_NOW+$10,1)
 ON CONFLICT DO NOTHING`), c.RunID, c.Key, c.Coordinate, c.TriggerID, c.Commit, c.Workflow, c.Backend, c.Document, s.owner, CIClaimLease.Milliseconds()))
}

func (s *CIClaims) RenewLocal(ctx context.Context, runID string) (bool, error) {
	return ciChanged(s.db.ExecContext(ctx, s.query(`UPDATE ci_runs SET lease_until=DB_NOW+$3
 WHERE run_id=$1 AND lease_owner=$2 AND fence=1 AND backend='legacy-local' AND state='active' AND lease_until>DB_NOW`), runID, s.owner, CIClaimLease.Milliseconds()))
}

func (s *CIClaims) HasLocalClaim(ctx context.Context, runID string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, s.query(`SELECT EXISTS (
 SELECT 1 FROM ci_runs WHERE run_id=$1 AND backend='legacy-local')`), runID).Scan(&exists)
	return exists, err
}

// FinishLocal retains terminal evidence and gives the executor the first
// chance to project it. Recovery can take over after that lease expires.
func (s *CIClaims) FinishLocal(ctx context.Context, runID, conclusion, doc string) (bool, error) {
	return ciChanged(s.db.ExecContext(ctx, s.query(`UPDATE ci_runs SET state='finalizing', revision=revision+1,
 conclusion=$3,binding_doc=$4,concluded_at=DB_NOW,lease_until=DB_NOW+$5
 WHERE run_id=$1 AND lease_owner=$2 AND fence=1 AND backend='legacy-local' AND lease_until>DB_NOW AND state='active'`), runID, s.owner, conclusion, doc, CIClaimLease.Milliseconds()))
}

// RecoverLocal claims finished or expired local attempts for status projection.
// An expired active row contains the unknown-outcome document, not launch work.
func (s *CIClaims) RecoverLocal(ctx context.Context) ([]CIClaimProjection, error) {
	rows, err := s.db.QueryContext(ctx, s.query(`UPDATE ci_runs SET state='finalizing',revision=revision+1,
 fence=fence+1,lease_owner=$1,lease_until=DB_NOW+$2,concluded_at=COALESCE(concluded_at,DB_NOW)
 WHERE run_id IN (SELECT run_id FROM ci_runs WHERE backend='legacy-local' AND state IN ('active','finalizing')
 AND lease_until<=DB_NOW ORDER BY lease_until,run_id LIMIT 32)
 AND backend='legacy-local' AND state IN ('active','finalizing') AND lease_until<=DB_NOW
 RETURNING run_id,binding_doc,fence`), s.owner, CIClaimLease.Milliseconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []CIClaimProjection
	for rows.Next() {
		var p CIClaimProjection
		if err := rows.Scan(&p.RunID, &p.Document, &p.Fence); err != nil {
			return nil, err
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (s *CIClaims) AckLocal(ctx context.Context, runID string, fence int64) error {
	_, err := s.db.ExecContext(ctx, s.query(`UPDATE ci_runs SET state=CASE WHEN conclusion IS NULL THEN 'interrupted' ELSE 'concluded' END,
 revision=revision+1,lease_until=NULL,lease_owner=NULL WHERE run_id=$1 AND lease_owner=$2 AND fence=$3 AND state='finalizing'`), runID, s.owner, fence)
	return err
}

// LegacyCIKey binds backend selection to the immutable workflow, not to the
// physical Gitea placement or to the bridge's signer.
func LegacyCIKey(coordinate, eventID, commit, workflow, trigger string) string {
	return strings.Join([]string{"legacy", coordinate, eventID, commit, workflow, trigger}, ":")
}
