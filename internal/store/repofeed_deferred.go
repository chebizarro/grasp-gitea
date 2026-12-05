package store

import (
	"context"
	"database/sql"
	"time"
)

// DeferAdmissionFeed makes advancement and preservation of the retry one
// transaction. Later items for the coordinate queue behind the oldest retry.
func (s *SQLiteStore) DeferAdmissionFeed(ctx context.Context, consumer string, row AdmissionFeedItem, due time.Time, attempts int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed_deferred(consumer,accepted_seq,coordinate,due_at,attempts) VALUES(?,?,?,?,?) ON CONFLICT(consumer,accepted_seq) DO NOTHING`, consumer, row.Seq, row.Coordinate, due.UnixMilli(), attempts); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed_offsets(consumer,accepted_seq) VALUES(?,?) ON CONFLICT(consumer) DO UPDATE SET accepted_seq=MAX(accepted_seq,excluded.accepted_seq)`, consumer, row.Seq); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimNativePullRepair spends the one attempt for an observed empty state.
func (s *SQLiteStore) ClaimNativePullRepair(ctx context.Context, id int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `INSERT INTO repo_native_pull_repair(gitea_repo_id) VALUES(?) ON CONFLICT DO NOTHING`, id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *SQLiteStore) NativePullRepairRefused(ctx context.Context, id int64) (bool, error) {
	var refused bool
	err := s.db.QueryRowContext(ctx, `SELECT refused FROM repo_native_pull_repair WHERE gitea_repo_id=?`, id).Scan(&refused)
	if err == sql.ErrNoRows {
		return false, nil
	}
	return refused, err
}

func (s *SQLiteStore) RefuseNativePullRepair(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `UPDATE repo_native_pull_repair SET refused=TRUE WHERE gitea_repo_id=?`, id)
	return err
}

func (s *SQLiteStore) ResetNativePullRepair(ctx context.Context, id int64) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM repo_native_pull_repair WHERE gitea_repo_id=?`, id)
	return err
}

func (s *SQLiteStore) HasDeferredAdmission(ctx context.Context, consumer, coordinate string) (bool, error) {
	var blocked bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_feed_deferred WHERE consumer=? AND coordinate=?)`, consumer, coordinate).Scan(&blocked)
	return blocked, err
}

// NextDeferredAdmission includes future work so the caller can arm one timer.
func (s *SQLiteStore) NextDeferredAdmission(ctx context.Context, consumer string) (seq int64, due time.Time, attempts int, err error) {
	var ms int64
	err = s.db.QueryRowContext(ctx, `SELECT d.accepted_seq,d.due_at,d.attempts FROM repo_feed_deferred d WHERE d.consumer=? AND NOT EXISTS (
  SELECT 1 FROM repo_feed_deferred prior WHERE prior.consumer=d.consumer AND prior.coordinate=d.coordinate AND prior.accepted_seq<d.accepted_seq
 ) ORDER BY d.due_at,d.accepted_seq LIMIT 1`, consumer).Scan(&seq, &ms, &attempts)
	if err != nil && err != sql.ErrNoRows {
		return
	}
	return seq, time.UnixMilli(ms), attempts, err
}

func (s *SQLiteStore) FinishDeferredAdmission(ctx context.Context, consumer string, seq int64, due time.Time, attempts int) error {
	if due.IsZero() {
		_, err := s.db.ExecContext(ctx, `DELETE FROM repo_feed_deferred WHERE consumer=? AND accepted_seq=?`, consumer, seq)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE repo_feed_deferred SET due_at=?,attempts=? WHERE consumer=? AND accepted_seq=?`, due.UnixMilli(), attempts, consumer, seq)
	return err
}
