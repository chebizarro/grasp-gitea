package store

import "context"

// MergeAttempt is the latest observed submission for a task branch.
type MergeAttempt struct {
	Repo, Ref, SHA string
	Push           []byte
	At             int64
	State          string
	Close          []byte
}

func (s *SQLiteStore) InitMergeAttempts(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS merge_attempts (
		repo TEXT NOT NULL, ref TEXT NOT NULL, sha TEXT NOT NULL,
		push BLOB NOT NULL, at INTEGER NOT NULL, state TEXT NOT NULL, close_event BLOB,
		PRIMARY KEY(repo, ref, at))`)
	return err
}

func (s *SQLiteStore) PutMergeAttempt(ctx context.Context, a MergeAttempt) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO merge_attempts VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(repo, ref, at) DO UPDATE SET sha=excluded.sha,push=excluded.push,
		at=excluded.at,state=excluded.state,close_event=excluded.close_event`,
		a.Repo, a.Ref, a.SHA, a.Push, a.At, a.State, a.Close)
	return err
}

func (s *SQLiteStore) MergeAttempts(ctx context.Context, repo, sha string) ([]MergeAttempt, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT repo,ref,sha,push,at,state,close_event
		FROM merge_attempts WHERE repo=? AND sha=?`, repo, sha)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MergeAttempt
	for rows.Next() {
		var a MergeAttempt
		if err := rows.Scan(&a.Repo, &a.Ref, &a.SHA, &a.Push, &a.At, &a.State, &a.Close); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
