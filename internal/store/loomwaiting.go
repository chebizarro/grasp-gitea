package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// WaitingLoomDispatch is a workflow trigger that found no free worker. It
// holds the request, not a signed job: a job is built for one worker, and the
// worker is chosen when one is free.
type WaitingLoomDispatch struct {
	DispatchKey  string
	Request      string
	Owner        string
	RepoName     string
	WorkflowPath string
	Branch       string
	CommitSHA    string
	Attempts     int
	CreatedAt    time.Time
}

// SaveWaitingLoomDispatch queues w and drops waiting triggers for other
// commits of the same workflow and branch: only the newest push is worth
// running. Saving the same key again keeps the first row.
func (s *SQLiteStore) SaveWaitingLoomDispatch(ctx context.Context, w WaitingLoomDispatch, now time.Time) error {
	if err := s.EnsureLoomTables(ctx); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM loom_waiting_dispatches
		WHERE owner = ? AND repo_name = ? AND workflow_path = ? AND branch = ? AND commit_sha != ?`,
		w.Owner, w.RepoName, w.WorkflowPath, w.Branch, w.CommitSHA); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO loom_waiting_dispatches
		(dispatch_key, request, owner, repo_name, workflow_path, branch, commit_sha, next_attempt_at, created_at)
		VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(dispatch_key) DO NOTHING`,
		w.DispatchKey, w.Request, w.Owner, w.RepoName, w.WorkflowPath, w.Branch, w.CommitSHA, now.Unix(), now.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// SupersedeWaitingLoomDispatches drops waiting triggers that a dispatched
// commit of the same workflow and branch has replaced.
func (s *SQLiteStore) SupersedeWaitingLoomDispatches(ctx context.Context, owner, repoName, workflowPath, branch, commitSHA string) error {
	if err := s.EnsureLoomTables(ctx); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM loom_waiting_dispatches
		WHERE owner = ? AND repo_name = ? AND workflow_path = ? AND branch = ? AND commit_sha != ?`,
		owner, repoName, workflowPath, branch, commitSHA)
	return err
}

// ListDueWaitingLoomDispatches returns waiting triggers to try now, oldest first.
func (s *SQLiteStore) ListDueWaitingLoomDispatches(ctx context.Context, now time.Time, limit int) ([]WaitingLoomDispatch, error) {
	if err := s.EnsureLoomTables(ctx); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	rows, err := s.db.QueryContext(ctx, `SELECT dispatch_key, request, owner, repo_name, workflow_path, branch, commit_sha, attempts, created_at
		FROM loom_waiting_dispatches WHERE next_attempt_at <= ? ORDER BY created_at, dispatch_key LIMIT ?`, now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WaitingLoomDispatch
	for rows.Next() {
		var w WaitingLoomDispatch
		var created int64
		if err := rows.Scan(&w.DispatchKey, &w.Request, &w.Owner, &w.RepoName, &w.WorkflowPath, &w.Branch, &w.CommitSHA, &w.Attempts, &created); err != nil {
			return nil, err
		}
		w.CreatedAt = time.Unix(created, 0).UTC()
		out = append(out, w)
	}
	return out, rows.Err()
}

// DeferWaitingLoomDispatch schedules the next try.
func (s *SQLiteStore) DeferWaitingLoomDispatch(ctx context.Context, dispatchKey string, next time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE loom_waiting_dispatches SET attempts = attempts + 1, next_attempt_at = ? WHERE dispatch_key = ?`,
		next.Unix(), dispatchKey)
	return err
}

// DeleteWaitingLoomDispatch removes a trigger that was dispatched or given up.
func (s *SQLiteStore) DeleteWaitingLoomDispatch(ctx context.Context, dispatchKey string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM loom_waiting_dispatches WHERE dispatch_key = ?`, dispatchKey)
	return err
}

// EarlierRepositoryState returns the newest admitted state event of coordinate
// that precedes the given one, including states it replaced. tracked reports
// whether the given event is itself in the admission ledger; when it is not,
// the ledger cannot say what came before. Events of the same second are
// ordered by id, so of two the one with the greater id is the earlier.
func (s *SQLiteStore) EarlierRepositoryState(ctx context.Context, coordinate, eventID string, createdAt int64) (raw []byte, tracked bool, err error) {
	if err = s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_admission WHERE event_id = ? AND coordinate = ?)`,
		eventID, coordinate).Scan(&tracked); err != nil || !tracked {
		return nil, false, err
	}
	err = s.db.QueryRowContext(ctx, `SELECT raw_event FROM repo_admission
		WHERE coordinate = ? AND kind = 30618 AND phase IN ('active','suppressed') AND event_id != ?
		  AND (created_at < ? OR (created_at = ? AND event_id > ?))
		ORDER BY created_at DESC, event_id LIMIT 1`, coordinate, eventID, createdAt, createdAt, eventID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, true, nil
	}
	return raw, true, err
}

// WaitingLoomDispatchExists reports whether the trigger is still waiting.
func (s *SQLiteStore) WaitingLoomDispatchExists(ctx context.Context, dispatchKey string) (bool, error) {
	var exists bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM loom_waiting_dispatches WHERE dispatch_key = ?)`, dispatchKey).Scan(&exists)
	return exists, err
}
