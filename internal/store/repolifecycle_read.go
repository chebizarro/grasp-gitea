package store

import (
	"context"
	"database/sql"
	"errors"
)

// LifecycleHeldCandidates filters the durable Git hold ledger instead of
// loading every pending repository into a request-scoped plan.
func (s *SQLiteStore) LifecycleHeldCandidates(ctx context.Context, author string, limit int) ([]AdmissionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+admissionFields+` FROM repo_admission a WHERE (a.phase='held'
	AND EXISTS (SELECT 1 FROM purgatory_events p WHERE p.event_id=a.event_id AND p.pubkey=?))
	OR (a.phase='intent' AND a.kind NOT IN (5,62) AND json_extract(CAST(a.raw_event AS TEXT),'$.pubkey')=?) ORDER BY a.event_id LIMIT ?`, author, author, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanLifecycleRecords(rows)
}

func scanLifecycleRecords(rows *sql.Rows) ([]AdmissionRecord, error) {
	var records []AdmissionRecord
	for rows.Next() {
		r, err := scanAdmission(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, r)
	}
	return records, rows.Err()
}

// LifecycleParkedCoordinates finds candidate hosted placements for a signed
// state d tag. The caller still has to resolve signer authority.
func (s *SQLiteStore) LifecycleReopenedCoordinates(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT coordinate FROM repo_lifecycle WHERE visibility='active' AND revival_cutoff IS NOT NULL AND active_state_id IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var coord string
		if err := rows.Scan(&coord); err != nil {
			return nil, err
		}
		out = append(out, coord)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) LifecycleParkedCoordinates(ctx context.Context, identifier string, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT l.coordinate FROM repo_lifecycle l JOIN mappings m ON l.coordinate='30617:'||m.pubkey||':'||m.repo_id
 WHERE l.visibility='parked' AND m.repo_id=? AND NOT m.migrating ORDER BY l.coordinate LIMIT ?`, identifier, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

// LifecycleRevivalCutoff is a wire timestamp, independent of request, archive,
// and payload retention. NULL is not equivalent to a recorded timestamp of zero.
// No cutoff is returned while a suppression affecting this placement is unfinished.
func (s *SQLiteStore) LifecycleRevivalCutoff(ctx context.Context, coordinate string) (sql.NullInt64, error) {
	var cutoff sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT revival_cutoff FROM repo_lifecycle l WHERE coordinate=? AND visibility='parked'
 AND NOT EXISTS (SELECT 1 FROM repo_holding h JOIN repo_admission a ON h.reason IN ('lifecycle:'||a.event_id,'lifecycle:'||a.event_id||':announcement-rollback')
 WHERE h.coordinate=l.coordinate AND a.phase='intent')`, coordinate).Scan(&cutoff)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return cutoff, err
}

// LifecycleActiveAnnouncement returns the admitted owner announcement even
// while its Git view is parked. Only internal revival policy may use it.
func (s *SQLiteStore) LifecycleActiveAnnouncement(ctx context.Context, coordinate string) (AdmissionRecord, error) {
	return scanAdmission(s.db.QueryRowContext(ctx, `SELECT `+admissionFields+` FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase='active' ORDER BY created_at DESC,event_id LIMIT 1`, coordinate))
}

func (s *SQLiteStore) LifecycleRevivalAnnouncement(ctx context.Context, coordinate string, now int64) (AdmissionRecord, error) {
	return scanAdmission(s.db.QueryRowContext(ctx, `SELECT `+admissionFields+` FROM repo_admission a WHERE coordinate=? AND kind=30617
 AND (phase='active' OR (phase='held' AND origin='lifecycle-relist' AND EXISTS (SELECT 1 FROM purgatory_events p WHERE p.event_id=a.event_id AND p.expires_at>?)))
 ORDER BY created_at DESC,event_id LIMIT 1`, coordinate, now))
}

// LifecycleHeldForRequest supplies the exact journaled cleanup set, even
// when the original LMDB events no longer exist after a partial recovery.
func (s *SQLiteStore) LifecycleHeldForRequest(ctx context.Context, requestID string) ([]LifecycleHeldRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.event_id,h.coordinate,COALESCE(h.archive_path,''),a.phase,a.kind,a.raw_event,h.reason
 FROM repo_holding h JOIN repo_admission a ON a.event_id=h.event_id WHERE h.reason IN (?,?) ORDER BY h.coordinate,h.event_id`, "lifecycle:"+requestID, "lifecycle:"+requestID+":announcement-rollback")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []LifecycleHeldRecord
	for rows.Next() {
		var r LifecycleHeldRecord
		if err := rows.Scan(&r.ID, &r.Coordinate, &r.ArchivePath, &r.Phase, &r.Kind, &r.Raw, &r.Reason); err != nil {
			return nil, err
		}
		held = append(held, r)
	}
	return held, rows.Err()
}

func (s *SQLiteStore) UnservedLifecycleRequests(ctx context.Context, now int64, enforcing bool, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.request_id FROM repo_tombstones t JOIN repo_admission a ON a.event_id=t.request_id JOIN repo_event_index i ON i.event_id=a.event_id
 WHERE t.type='request-serve' AND t.expires_at<=? AND (t.cutoff=0 OR ?) AND a.phase='active' AND i.visible ORDER BY t.expires_at,t.request_id LIMIT ?`, now, enforcing, limit)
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

func (s *SQLiteStore) MarkLifecycleUnserved(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE repo_event_index SET visible=FALSE WHERE event_id=?`, id)
	return err
}

// ExpiredLifecycleRequests only returns finalized records. Pending suppression
// cannot lose its deadline, even if the operator was offline longer than it.
func (s *SQLiteStore) ExpiredLifecycleRequests(ctx context.Context, now int64, enforcing bool, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT t.request_id FROM repo_tombstones t JOIN repo_admission a ON a.event_id=t.request_id
 WHERE t.type='request-retain' AND t.expires_at<=? AND (t.cutoff=0 OR ?) AND a.phase IN ('active','suppressed') ORDER BY t.expires_at,t.request_id LIMIT ?`, now, enforcing, limit)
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

// ForgetLifecycleRequest runs after the served copy is gone. The original
// deadline remains authoritative across crashes before this transaction.
func (s *SQLiteStore) ForgetLifecycleRequest(ctx context.Context, id string) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM repo_event_index WHERE event_id=?`, id); err != nil {
		return err
	}
	// The reference treats replay after permanent expiry as a fresh request.
	// Clear its old acceptance transition ID without rewinding any feed cursor.
	if _, err := tx.ExecContext(ctx, `DELETE FROM repo_feed WHERE event_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM repo_admission WHERE event_id=? AND phase IN ('active','suppressed')`, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM repo_tombstones WHERE request_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) ExpiredLifecycleHolding(ctx context.Context, now int64, limit int) ([]LifecycleHeldRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.event_id,h.coordinate,COALESCE(h.archive_path,''),a.phase,a.kind,a.raw_event,h.reason
 FROM repo_holding h JOIN repo_admission a ON a.event_id=h.event_id
 WHERE h.expires_at<=? AND h.reason LIKE 'lifecycle:%'
 AND NOT EXISTS (SELECT 1 FROM repo_admission r WHERE h.reason IN ('lifecycle:'||r.event_id,'lifecycle:'||r.event_id||':announcement-rollback') AND r.phase='intent') ORDER BY h.expires_at,h.event_id LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []LifecycleHeldRecord
	for rows.Next() {
		var r LifecycleHeldRecord
		if err := rows.Scan(&r.ID, &r.Coordinate, &r.ArchivePath, &r.Phase, &r.Kind, &r.Raw, &r.Reason); err != nil {
			return nil, err
		}
		held = append(held, r)
	}
	return held, rows.Err()
}

func (s *SQLiteStore) ForgetLifecycleHolding(ctx context.Context, h LifecycleHeldRecord) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if h.Phase == "holding" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM repo_history WHERE event_id=?`, h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM repo_event_index WHERE event_id=?`, h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM repo_feed WHERE event_id=?`, h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM repo_admission WHERE event_id=? AND phase='holding' AND kind NOT IN(30617,30618,5,62)`, h.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase=CASE WHEN kind IN(5,62) THEN 'suppressed' ELSE 'expired' END, raw_event=CASE WHEN kind IN(5,62) THEN raw_event ELSE zeroblob(0) END WHERE event_id=? AND phase='holding'`, h.ID); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM repo_holding WHERE event_id=? AND reason LIKE 'lifecycle:%'`, h.ID); err != nil {
		return err
	}
	return tx.Commit()
}

type LifecycleHeldRecord struct {
	ID, Coordinate, ArchivePath, Phase, Reason string
	Kind                                       int
	Raw                                        []byte
}
