package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WriteAdmissionWithHistory adds predecessor capture to the existing W1
// intent transaction. The successor does not own the old coordinate: preserve
// each predecessor's admission coordinate even across wire replacements.
func (s *SQLiteStore) WriteAdmissionWithHistory(ctx context.Context, a AdmissionRecord, suppress []string, retainUntil time.Time) error {
	if retainUntil.UnixMilli() <= a.Received {
		return errors.New("replacement history deadline must follow receipt")
	}
	return s.writeAdmission(ctx, a, nil, suppress, false, retainUntil.UnixMilli())
}

func captureLifecyclePredecessor(ctx context.Context, tx *sql.Tx, id string, retainUntil int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO repo_history(event_id,coordinate,kind,created_at,raw_event,expires_at)
 SELECT a.event_id,a.coordinate,a.kind,a.created_at,a.raw_event,? FROM repo_admission a JOIN repo_event_index i ON i.event_id=a.event_id AND i.coordinate=a.coordinate
 WHERE a.event_id=? AND a.phase='active' AND i.visible=TRUE AND a.kind IN (30617,30618) AND a.coordinate<>''
 ON CONFLICT(event_id) DO NOTHING`, retainUntil, id)
	return err
}

// LifecycleHistory returns signed candidates in rollback order only. Callers
// must revalidate signatures, tombstones, current authority, and Git data.
func (s *SQLiteStore) LifecycleHistory(ctx context.Context, coordinate string, kind int, now time.Time, limit int) ([]AdmissionRecord, error) {
	if limit <= 0 {
		return nil, errors.New("replacement history requires a positive limit")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT event_id,coordinate,kind,created_at,raw_event FROM repo_history
 WHERE coordinate=? AND kind=? AND expires_at>? ORDER BY created_at DESC,event_id LIMIT ?`, coordinate, kind, now.UnixMilli(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []AdmissionRecord
	for rows.Next() {
		var a AdmissionRecord
		if err := rows.Scan(&a.ID, &a.Coordinate, &a.Kind, &a.Created, &a.Raw); err != nil {
			return nil, err
		}
		records = append(records, a)
	}
	return records, rows.Err()
}
