package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Submission is the Git half of an admission. The existing admission journal
// remains the source of signed events and the public visibility decision.
type Submission struct {
	ID, Submitter, Identifier, Commit, Target, Phase string
	Expires                                          time.Time
}

const submissionFields = `event_id,submitter,identifier,"commit",COALESCE(target_coordinate,''),phase,expires_at`

func scanSubmission(row admissionScanner) (s Submission, err error) {
	var expires int64
	err = row.Scan(&s.ID, &s.Submitter, &s.Identifier, &s.Commit, &s.Target, &s.Phase, &expires)
	s.Expires = time.UnixMilli(expires)
	return
}

func (s *SQLiteStore) Submission(ctx context.Context, id string) (Submission, error) {
	return scanSubmission(s.db.QueryRowContext(ctx, `SELECT `+submissionFields+` FROM grasp06_submissions WHERE event_id=?`, id))
}

func (s *SQLiteStore) Submissions(ctx context.Context, submitter, identifier string) ([]Submission, error) {
	q := `SELECT ` + submissionFields + ` FROM grasp06_submissions`
	var args []any
	if submitter != "" {
		q += ` WHERE submitter=? AND identifier=?`
		args = []any{submitter, identifier}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Submission
	for rows.Next() {
		r, e := scanSubmission(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// StageSubmissions publishes a receive as a unit. The caller has already
// installed its quarantined objects and holds the submission filesystem gate.
func (s *SQLiteStore) StageSubmissions(ctx context.Context, add []Submission, now time.Time) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range add {
		_, err = tx.ExecContext(ctx, `INSERT INTO grasp06_submissions(event_id,submitter,identifier,"commit",phase,expires_at,updated_at) VALUES (?,?,?,?,'staged',?,?)`, r.ID, r.Submitter, r.Identifier, r.Commit, r.Expires.UnixMilli(), now.UnixMilli())
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pinSubmission(ctx context.Context, tx *sql.Tx, id, target string) error {
	r, err := tx.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='promoting',target_coordinate=?,updated_at=? WHERE event_id=? AND phase='staged'`, target, time.Now().UnixMilli(), id)
	if err != nil {
		return err
	}
	if n, e := r.RowsAffected(); e != nil || n != 1 {
		return errors.New("submission stage no longer available")
	}
	return nil
}

func activateSubmission(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='active',updated_at=? WHERE event_id=? AND phase='promoting'`, time.Now().UnixMilli(), id)
	return err
}

// ExpireSubmission marks before deleting Git state, so restart can finish a
// failed cleanup. A pinned admission intent always wins over expiry.
func (s *SQLiteStore) ExpireSubmission(ctx context.Context, id string, now time.Time) (bool, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='expired',updated_at=? WHERE event_id=? AND ((phase='staged' AND expires_at<=?) OR (phase='promoting' AND EXISTS(SELECT 1 FROM repo_admission WHERE event_id=? AND phase='rejected')))`, now.UnixMilli(), id, now.UnixMilli(), id)
	if err != nil {
		return false, retryableAdmissionStorage(err)
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

func (s *SQLiteStore) DeleteExpiredSubmission(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM grasp06_submissions WHERE event_id=? AND phase='expired'`, id)
	return retryableAdmissionStorage(err)
}
