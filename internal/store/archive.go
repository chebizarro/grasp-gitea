package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ConfigureArchiveAccess is called before publishing the ledger to workers.
// The predicate reads the live, immutable policy snapshot on every check.
func (s *SQLiteStore) ConfigureArchiveAccess(blocked func(string) bool, readOnly bool) {
	s.archiveBlocked, s.archiveReadOnly = blocked, readOnly
}

func (s *SQLiteStore) ArchiveAccessEnabled() bool { return s.archiveBlocked != nil }

func (s *SQLiteStore) RepositoryBlacklisted(coord string) bool {
	return s.archiveBlocked != nil && s.archiveBlocked(coord)
}

// ResumeArchiveHydration restores current Git demand for newly unblocked
// coordinates without touching deadlines or retry state for other repositories.
func (s *SQLiteStore) ResumeArchiveHydration(ctx context.Context, wasBlocked func(string) bool) error {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT a.coordinate, COALESCE(l.generation,0) FROM repo_admission a
 LEFT JOIN repo_lifecycle l ON l.coordinate=a.coordinate WHERE a.coordinate<>'' AND
 (a.phase='held' OR (a.phase='active' AND a.kind IN (30618,1618,1619) AND COALESCE(l.visibility='active',TRUE)))`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var demand []HydrationWork
	for rows.Next() {
		var job HydrationWork
		if err := rows.Scan(&job.Coordinate, &job.Generation); err != nil {
			return err
		}
		if wasBlocked(job.Coordinate) && !s.RepositoryBlacklisted(job.Coordinate) {
			demand = append(demand, job)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if len(demand) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now()
	for _, job := range demand {
		if err := queueHydration(ctx, tx, job.Coordinate, job.Generation, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) RepositoryAccess(ctx context.Context, coord string) (generation int64, visible, writable bool, err error) {
	var disposition string
	err = s.db.QueryRowContext(ctx, `SELECT generation,visibility='active',disposition FROM repo_lifecycle WHERE coordinate=?`, coord).Scan(&generation, &visible, &disposition)
	if errors.Is(err, sql.ErrNoRows) {
		visible, err = true, nil
	}
	visible = visible && !s.RepositoryBlacklisted(coord)
	return generation, visible, visible && !(s.archiveReadOnly && disposition == "archive"), err
}

func (s *SQLiteStore) PhysicalRepositoryAccess(ctx context.Context, owner, repo string, id int64) (visible, writable bool, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT '30617:'||m.pubkey||':'||m.repo_id, COALESCE(l.visibility='active',TRUE), COALESCE(l.disposition,'') FROM mappings m
 LEFT JOIN repo_lifecycle l ON l.coordinate='30617:'||m.pubkey||':'||m.repo_id
 WHERE (? > 0 AND m.gitea_repo_id=?) OR (m.owner=? COLLATE NOCASE AND COALESCE(NULLIF(m.repo_name,''),m.repo_id)=? COLLATE NOCASE)`, id, id, owner, repo)
	if err != nil {
		return false, false, err
	}
	defer rows.Close()
	visible, writable = true, true
	for rows.Next() {
		var coord, disposition string
		var active bool
		if err := rows.Scan(&coord, &active, &disposition); err != nil {
			return false, false, err
		}
		visible = visible && active && !s.RepositoryBlacklisted(coord)
		writable = writable && visible && !(s.archiveReadOnly && disposition == "archive")
	}
	return visible, writable, rows.Err()
}
