package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	ErrBlossomQuota   = errors.New("keeper pool quota exhausted")
	ErrBlossomPending = errors.New("keeper pending reference limit exhausted")
)

const MaxBlossomPendingPerCoordinate = 256
const MaxBlossomPendingGlobal = 8192

type BlossomBlob struct {
	Digest, State            string
	Size, Attempts, Revision int64
}
type BlossomRef struct{ EventID, Coordinate, Pool string }
type BlossomQuotas struct{ Member, NonMember int64 }

// BlossomTrack adds an idempotent reason. A pending, never verified digest
// has size zero and does not consume quota. Verified shared bytes do not need
// to be downloaded again to accept another reason.
func (s *SQLiteStore) BlossomTrack(ctx context.Context, digest string, ref BlossomRef, received int64, now time.Time, hasClaim bool) error {
	tx, err := s.db.BeginTx(ctx, nil) // SQLite's configured immediate transaction
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO blossom_blobs(digest,state,last_seen_at,next_attempt_at) VALUES(?,'pending',?,?)`, digest, received, now.UnixMilli()); err != nil {
		return err
	}
	var state string
	var existing bool
	if err := tx.QueryRowContext(ctx, `SELECT state, EXISTS(SELECT 1 FROM blossom_refs WHERE event_id=? AND digest=?) FROM blossom_blobs WHERE digest=?`, ref.EventID, digest, digest).Scan(&state, &existing); err != nil {
		return err
	}
	if !existing && state != "retained" && !hasClaim {
		var local, global int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FILTER (WHERE r.coordinate=?), COUNT(*) FROM blossom_refs r JOIN blossom_blobs b ON b.digest=r.digest WHERE b.state='pending'`, ref.Coordinate).Scan(&local, &global); err != nil {
			return err
		}
		if local >= MaxBlossomPendingPerCoordinate || global >= MaxBlossomPendingGlobal {
			return ErrBlossomPending
		}
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO blossom_refs(event_id,digest,coordinate,pool) VALUES(?,?,?,?) ON CONFLICT(event_id,digest) DO UPDATE SET pool=excluded.pool,coordinate=excluded.coordinate WHERE blossom_refs.pool<>excluded.pool OR blossom_refs.coordinate<>excluded.coordinate`, ref.EventID, digest, ref.Coordinate, ref.Pool)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE blossom_blobs SET state=CASE WHEN state='releasing' THEN 'pending' ELSE state END,last_seen_at=last_seen_at+1,next_attempt_at=CASE WHEN state='releasing' OR NOT ? THEN ? ELSE next_attempt_at END WHERE digest=?`, existing, now.UnixMilli(), digest)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) BlossomVerified(ctx context.Context, digest string, size int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET verified_bytes=? WHERE digest=?`, size, digest)
	return err
}

// BlossomCaughtUp checks the durable acknowledgement against a head read
// after dropping the last edge. Backfill rows are never delivered to this
// consumer; its local visibility snapshot covers them separately.
func (s *SQLiteStore) BlossomCaughtUp(ctx context.Context, consumer string, head int64) (bool, error) {
	var caught bool
	err := s.db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM repo_feed f JOIN repo_admission a ON a.event_id=f.event_id WHERE f.accepted_seq<=? AND f.accepted_seq>COALESCE((SELECT accepted_seq FROM repo_feed_offsets WHERE consumer=?),0) AND f.transition_id NOT LIKE 'backfill:%')`, head, consumer).Scan(&caught)
	return caught, err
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
	if _, err := tx.ExecContext(ctx, `UPDATE blossom_blobs SET last_seen_at=last_seen_at+1 WHERE digest IN (SELECT digest FROM blossom_refs WHERE event_id=? AND coordinate=?)`, eventID, coordinate); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM blossom_refs WHERE event_id=? AND coordinate=?`, eventID, coordinate); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) BlossomCoordinateEvents(ctx context.Context, coordinate string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT event_id FROM blossom_refs WHERE coordinate=? ORDER BY event_id`, coordinate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (s *SQLiteStore) BlossomEventDigests(ctx context.Context, eventID, coordinate string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT digest FROM blossom_refs WHERE event_id=? AND coordinate=?`, eventID, coordinate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var digests []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		digests = append(digests, d)
	}
	return digests, rows.Err()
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
	rows, err := s.db.QueryContext(ctx, `SELECT digest,state,verified_bytes,attempts,last_seen_at FROM blossom_blobs ORDER BY digest`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var blobs []BlossomBlob
	for rows.Next() {
		var b BlossomBlob
		if err := rows.Scan(&b.Digest, &b.State, &b.Size, &b.Attempts, &b.Revision); err != nil {
			return nil, err
		}
		blobs = append(blobs, b)
	}
	return blobs, rows.Err()
}

func (s *SQLiteStore) BlossomNext(ctx context.Context, now time.Time) (BlossomBlob, bool, error) {
	var b BlossomBlob
	err := s.db.QueryRowContext(ctx, `SELECT digest,state,verified_bytes,attempts,last_seen_at FROM blossom_blobs WHERE state<>'retained' AND next_attempt_at<=? ORDER BY next_attempt_at,digest LIMIT 1`, now.UnixMilli()).Scan(&b.Digest, &b.State, &b.Size, &b.Attempts, &b.Revision)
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

func (s *SQLiteStore) BlossomRetry(ctx context.Context, digest string, revision int64, due time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET attempts=attempts+1,next_attempt_at=? WHERE digest=? AND last_seen_at=?`, due.UnixMilli(), digest, revision)
	return err
}

func (s *SQLiteStore) BlossomReleased(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM blossom_blobs WHERE digest=? AND NOT EXISTS (SELECT 1 FROM blossom_refs WHERE digest=?)`, digest, digest)
	return err
}

func (s *SQLiteStore) BlossomMissing(ctx context.Context, digest string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET state='pending',attempts=0,last_seen_at=last_seen_at+1,next_attempt_at=? WHERE digest=? AND state='retained'`, now.UnixMilli(), digest)
	return err
}

func (s *SQLiteStore) BlossomStop(ctx context.Context, digest string, revision int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE blossom_blobs SET next_attempt_at=9223372036854775807,attempts=attempts+1 WHERE digest=? AND last_seen_at=?`, digest, revision)
	return err
}

func (s *SQLiteStore) BlossomOrphan(ctx context.Context, digest string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO blossom_blobs(digest,state,last_seen_at,next_attempt_at) VALUES(?,'releasing',0,0)`, digest)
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
