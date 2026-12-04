package store

import (
	"context"
	"database/sql"
)

// LifecycleHeldCandidates filters the durable Git hold ledger instead of
// loading every pending repository into a request-scoped plan.
func (s *SQLiteStore) LifecycleHeldCandidates(ctx context.Context, author string, limit int) ([]AdmissionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+admissionFields+` FROM repo_admission a WHERE a.phase='held'
 AND EXISTS (SELECT 1 FROM purgatory_events p WHERE p.event_id=a.event_id AND p.pubkey=?) ORDER BY a.event_id LIMIT ?`, author, limit)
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

// LifecycleParkCause returns the finalized suppression journal owner. A
// hydration result cannot reopen a view while removal is unfinished.
func (s *SQLiteStore) LifecycleParkCause(ctx context.Context, coordinate string) (string, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT a.event_id FROM repo_holding h JOIN repo_admission a ON h.reason='lifecycle:'||a.event_id
 JOIN repo_lifecycle l ON l.coordinate=h.coordinate WHERE h.coordinate=? AND h.archive_path IS NOT NULL AND a.phase='active' AND l.visibility='parked'
 ORDER BY h.parked_at DESC,h.event_id LIMIT 1`, coordinate).Scan(&id)
	return id, err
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
	rows, err := s.db.QueryContext(ctx, `SELECT h.event_id,h.coordinate,COALESCE(h.archive_path,''),a.phase
 FROM repo_holding h JOIN repo_admission a ON a.event_id=h.event_id WHERE h.reason=? ORDER BY h.coordinate,h.event_id`, "lifecycle:"+requestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []LifecycleHeldRecord
	for rows.Next() {
		var r LifecycleHeldRecord
		if err := rows.Scan(&r.ID, &r.Coordinate, &r.ArchivePath, &r.Phase); err != nil {
			return nil, err
		}
		held = append(held, r)
	}
	return held, rows.Err()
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
	rows, err := s.db.QueryContext(ctx, `SELECT h.event_id,h.coordinate,COALESCE(h.archive_path,''),a.phase
 FROM repo_holding h JOIN repo_admission a ON a.event_id=h.event_id
 WHERE h.expires_at<=? AND h.reason LIKE 'lifecycle:%'
 AND NOT EXISTS (SELECT 1 FROM repo_admission r WHERE 'lifecycle:'||r.event_id=h.reason AND r.phase='intent') ORDER BY h.expires_at,h.event_id LIMIT ?`, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var held []LifecycleHeldRecord
	for rows.Next() {
		var r LifecycleHeldRecord
		if err := rows.Scan(&r.ID, &r.Coordinate, &r.ArchivePath, &r.Phase); err != nil {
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

type LifecycleHeldRecord struct{ ID, Coordinate, ArchivePath, Phase string }
