package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrBlossomQuota = errors.New("keeper pool quota exhausted")

type BlossomBlob struct {
	Digest, State  string
	Size, Attempts int64
}
type BlossomRef struct{ EventID, Coordinate, Pool string }
type BlossomQuotas struct{ Member, NonMember int64 }

func (q BlossomQuotas) limit(pool string) int64 {
	if pool == "member" {
		return q.Member
	}
	return q.NonMember
}

// BlossomTrack adds an idempotent reason. A pending, never verified digest
// has size zero and does not consume quota. Verified shared bytes do not need
// to be downloaded again to accept another reason.
func (s *SQLiteStore) BlossomTrack(ctx context.Context, digest string, ref BlossomRef, q BlossomQuotas, received int64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil) // SQLite's configured immediate transaction
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO blossom_blobs(digest,state,last_seen_at,next_attempt_at) VALUES(?,'pending',?,?)`, digest, received, now.UnixMilli()); err != nil {
		return err
	}
	var size int64
	if err = tx.QueryRowContext(ctx, `SELECT verified_bytes FROM blossom_blobs WHERE digest=?`, digest).Scan(&size); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO blossom_refs(event_id,digest,coordinate,pool) VALUES(?,?,?,?)`, ref.EventID, digest, ref.Coordinate, ref.Pool)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	if size > 0 {
		if err = blossomFit(ctx, tx, digest, ref.Pool, size, q.limit(ref.Pool)); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE blossom_blobs SET state=CASE WHEN state='releasing' THEN 'pending' ELSE state END,next_attempt_at=MIN(next_attempt_at,?) WHERE digest=?`, now.UnixMilli(), digest)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// A mixed digest is charged to members, but reserves space in nonmembers too:
// removing the last member edge must not overcommit or release surviving edges.
// Shared victims cannot be evicted. A failed fit rolls back all candidate changes.
func blossomFit(ctx context.Context, tx *sql.Tx, digest, pool string, size, limit int64) error {
	if size > limit {
		return ErrBlossomQuota
	}
	var used int64
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(SUM(b.verified_bytes),0) FROM blossom_blobs b WHERE b.digest<>? AND EXISTS (SELECT 1 FROM blossom_refs r WHERE r.digest=b.digest AND r.pool=?)`, digest, pool).Scan(&used); err != nil {
		return err
	}
	for used > limit-size {
		var victim string
		var bytes int64
		err := tx.QueryRowContext(ctx, `SELECT b.digest,b.verified_bytes FROM blossom_blobs b JOIN blossom_refs r ON r.digest=b.digest WHERE b.digest<>? AND b.verified_bytes>0 AND r.pool=? AND (SELECT COUNT(*) FROM blossom_refs rr WHERE rr.digest=b.digest)=1 AND (b.last_seen_at,b.digest)<(SELECT last_seen_at,digest FROM blossom_blobs WHERE digest=?) ORDER BY b.last_seen_at,b.digest LIMIT 1`, digest, pool, digest).Scan(&victim, &bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrBlossomQuota
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM blossom_refs WHERE digest=?`, victim); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE blossom_blobs SET state='releasing',next_attempt_at=0,attempts=0 WHERE digest=?`, victim); err != nil {
			return err
		}
		used -= bytes
	}
	return nil
}

func (s *SQLiteStore) BlossomReserve(ctx context.Context, digest string, size int64, q BlossomQuotas) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, pool := range []string{"member", "nonmember"} {
		var needed bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM blossom_refs WHERE digest=? AND pool=?)`, digest, pool).Scan(&needed); err != nil {
			return err
		}
		if needed {
			if err := blossomFit(ctx, tx, digest, pool, size, q.limit(pool)); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE blossom_blobs SET verified_bytes=? WHERE digest=?`, size, digest); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) BlossomDrop(ctx context.Context, eventID, coordinate string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE blossom_blobs SET state='releasing',next_attempt_at=0,attempts=0 WHERE digest IN (SELECT digest FROM blossom_refs WHERE event_id=? AND coordinate=?) AND NOT EXISTS (SELECT 1 FROM blossom_refs r WHERE r.digest=blossom_blobs.digest AND (r.event_id<>? OR r.coordinate<>?))`, eventID, coordinate, eventID, coordinate); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM blossom_refs WHERE event_id=? AND coordinate=?`, eventID, coordinate); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) BlossomRefs(ctx context.Context, digest string) ([]BlossomRef, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event_id,coordinate,pool FROM blossom_refs WHERE digest=? ORDER BY event_id`, digest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var refs []BlossomRef
	for rows.Next() {
		var r BlossomRef
		if err := rows.Scan(&r.EventID, &r.Coordinate, &r.Pool); err != nil {
			return nil, err
		}
		refs = append(refs, r)
	}
	return refs, rows.Err()
}

func (s *SQLiteStore) BlossomIndex(ctx context.Context) ([]BlossomBlob, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT digest,state,verified_bytes,attempts FROM blossom_blobs ORDER BY digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var blobs []BlossomBlob
	for rows.Next() {
		var b BlossomBlob
		if err := rows.Scan(&b.Digest, &b.State, &b.Size, &b.Attempts); err != nil {
			return nil, err
		}
		blobs = append(blobs, b)
	}
	return blobs, rows.Err()
}

func (s *SQLiteStore) BlossomNext(ctx context.Context, now time.Time) (BlossomBlob, bool, error) {
	var b BlossomBlob
	err := s.db.QueryRowContext(ctx, `SELECT digest,state,verified_bytes,attempts FROM blossom_blobs WHERE state<>'retained' AND next_attempt_at<=? ORDER BY next_attempt_at,digest LIMIT 1`, now.UnixMilli()).Scan(&b.Digest, &b.State, &b.Size, &b.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return b, false, nil
	}
	return b, err == nil, err
}

func (s *SQLiteStore) BlossomDeadline(ctx context.Context) (time.Time, error) {
	var due sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MIN(next_attempt_at) FROM blossom_blobs WHERE state<>'retained'`).Scan(&due)
	if !due.Valid {
		return time.Time{}, err
	}
	return time.UnixMilli(due.Int64), err
}

func (s *SQLiteStore) BlossomRetained(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET state='retained',attempts=0,next_attempt_at=0 WHERE digest=? AND state='pending' AND EXISTS(SELECT 1 FROM blossom_refs WHERE digest=blossom_blobs.digest)`, digest)
	return err
}

func (s *SQLiteStore) BlossomRetry(ctx context.Context, digest string, due time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET attempts=attempts+1,next_attempt_at=? WHERE digest=?`, due.UnixMilli(), digest)
	return err
}

func (s *SQLiteStore) BlossomReleased(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blossom_blobs WHERE digest=? AND NOT EXISTS (SELECT 1 FROM blossom_refs WHERE digest=?)`, digest, digest)
	return err
}

func (s *SQLiteStore) BlossomMissing(ctx context.Context, digest string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET state='pending',attempts=0,next_attempt_at=? WHERE digest=? AND state='retained'`, now.UnixMilli(), digest)
	return err
}

func (s *SQLiteStore) BlossomUnknown(ctx context.Context, digest string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO blossom_blobs(digest,state,last_seen_at,next_attempt_at) VALUES(?,'releasing',?,?)`, digest, now.UnixMilli(), now.UnixMilli())
	return err
}

// BlossomSnapshot returns a page of active journal IDs. Current visibility and
// CI eligibility are checked by the caller after closing the SQL cursor.
func (s *SQLiteStore) BlossomSnapshot(ctx context.Context, after int64) (ids []string, next int64, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT a.event_id,a.accepted_seq FROM repo_admission a WHERE a.phase='active' AND a.coordinate<>'' AND a.accepted_seq>? ORDER BY a.accepted_seq LIMIT 128`, after)
	if err != nil {
		return nil, after, err
	}
	defer rows.Close()
	next = after
	for rows.Next() {
		var id string
		if err := rows.Scan(&id, &next); err != nil {
			return nil, after, err
		}
		ids = append(ids, id)
	}
	return ids, next, rows.Err()
}

// BlossomValidatedCI uses only attributed coordinator evidence, not merely
// observed/early results (which the ledger explicitly stores unvalidated).
func (s *ParityCILedger) BlossomValidatedCI(ctx context.Context, id, signer, coordinate string, progress bool) (bool, error) {
	c := s.claims
	typ := "terminal"
	if progress {
		typ = "progress"
	}
	var ok bool
	err := c.db.QueryRowContext(ctx, c.query(`SELECT EXISTS(SELECT 1 FROM ci_evidence e JOIN ci_runs r ON r.run_id=e.run_id JOIN ci_jobs j ON j.run_id=e.run_id AND j.job_id=e.job_id WHERE e.event_id=$1 AND e.signer=$2 AND r.coordinate=$3 AND e.evidence_type=$4 AND r.coordinator_pubkey=$5 AND r.family='nix' AND r.backend='nix')`), id, signer, coordinate, typ, s.coordinator).Scan(&ok)
	return ok, err
}
