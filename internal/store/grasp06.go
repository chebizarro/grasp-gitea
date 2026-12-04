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

type SubmissionCandidate struct {
	Key, ID, Submitter, Identifier, Commit string
	Expires                                time.Time
}

const candidateFields = `stage_key,event_id,submitter,identifier,"commit",expires_at`

func scanCandidate(row admissionScanner) (c SubmissionCandidate, err error) {
	var expires int64
	err = row.Scan(&c.Key, &c.ID, &c.Submitter, &c.Identifier, &c.Commit, &expires)
	c.Expires = time.UnixMilli(expires)
	return
}

func (s *SQLiteStore) SubmissionCandidate(ctx context.Context, c SubmissionCandidate) (SubmissionCandidate, error) {
	return scanCandidate(s.db.QueryRowContext(ctx, `SELECT `+candidateFields+` FROM grasp06_candidates WHERE submitter=? AND identifier=? AND event_id=? AND "commit"=?`, c.Submitter, c.Identifier, c.ID, c.Commit))
}

func (s *SQLiteStore) SubmissionCandidates(ctx context.Context, submitter, identifier string) ([]SubmissionCandidate, error) {
	q := `SELECT ` + candidateFields + ` FROM grasp06_candidates`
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
	var out []SubmissionCandidate
	for rows.Next() {
		c, e := scanCandidate(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) DeleteSubmissionCandidate(ctx context.Context, key string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM grasp06_candidates WHERE stage_key=?`, key)
	return retryableAdmissionStorage(err)
}

// StageCandidates publishes a receive as a unit after installing its scratch.
func (s *SQLiteStore) StageCandidates(ctx context.Context, add []SubmissionCandidate) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range add {
		_, err = tx.ExecContext(ctx, `INSERT INTO grasp06_candidates(`+candidateFields+`) VALUES (?,?,?,?,?,?)`, r.Key, r.ID, r.Submitter, r.Identifier, r.Commit, r.Expires.UnixMilli())
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PrepareSubmission reserves an exact binding only after the signed event has
// passed policy. Journal before opening served storage, even if Git fails.
func (s *SQLiteStore) PrepareSubmission(ctx context.Context, c SubmissionCandidate, target string, now time.Time) error {
	r, err := s.db.ExecContext(ctx, `INSERT INTO grasp06_submissions(event_id,submitter,identifier,"commit",target_coordinate,phase,expires_at,updated_at) VALUES (?,?,?,?,?,'staged',?,?) ON CONFLICT(event_id) DO UPDATE SET expires_at=excluded.expires_at WHERE grasp06_submissions.phase='staged' AND grasp06_submissions.submitter=excluded.submitter AND grasp06_submissions.identifier=excluded.identifier AND grasp06_submissions."commit"=excluded."commit" AND grasp06_submissions.target_coordinate=excluded.target_coordinate`, c.ID, c.Submitter, c.Identifier, c.Commit, target, c.Expires.UnixMilli(), now.UnixMilli())
	if err != nil {
		return retryableAdmissionStorage(err)
	}
	if n, e := r.RowsAffected(); e != nil || n != 1 {
		return errors.New("submission binding changed")
	}
	return nil
}

// RecordLegacyContributorHold records classification only; it cannot admit an event.
func (s *SQLiteStore) RecordLegacyContributorHold(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO grasp06_admissions(event_id) SELECT event_id FROM repo_admission WHERE event_id=? AND phase='held' AND kind IN (1618,1619)`, id)
	return retryableAdmissionStorage(err)
}

func (s *SQLiteStore) IsContributorAdmission(ctx context.Context, id string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM grasp06_admissions WHERE event_id=?)`, id).Scan(&found)
	return found, err
}

func pinSubmission(ctx context.Context, tx *sql.Tx, id, target string) error {
	r, err := tx.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='promoting',target_coordinate=?,updated_at=? WHERE event_id=? AND target_coordinate=? AND phase='staged'`, target, time.Now().UnixMilli(), id, target)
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
func (s *SQLiteStore) ExpireSubmission(ctx context.Context, id string, now time.Time, terminal bool) (bool, error) {
	r, err := s.db.ExecContext(ctx, `UPDATE grasp06_submissions SET phase='expired',updated_at=? WHERE event_id=? AND ((phase='staged' AND expires_at<=?) OR (phase='active' AND ?) OR (phase='promoting' AND EXISTS(SELECT 1 FROM repo_admission WHERE event_id=? AND phase='rejected')))`, now.UnixMilli(), id, now.UnixMilli(), terminal, id)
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
