package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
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

// RepositoryAutomationEligible keeps archive hosting separate from authority
// to run CI or accept repository secrets, irrespective of the Git write option.
func (s *SQLiteStore) RepositoryAutomationEligible(ctx context.Context, coord string) (bool, error) {
	if d, err := s.ArchiveDisposition(ctx, coord); err != nil || d == "maintainer" {
		return false, err
	}
	if !s.ArchiveAccessEnabled() {
		parked, err := s.IsCoordinateParked(ctx, coord)
		return err == nil && !parked, err
	}
	if s.RepositoryBlacklisted(coord) {
		return false, nil
	}
	var eligible bool
	err := s.db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND (disposition='archive' OR visibility<>'active'))
	AND NOT EXISTS(SELECT 1 FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase='intent')`, coord, coord).Scan(&eligible)
	return eligible, err
}

func (s *SQLiteStore) ArchiveDisposition(ctx context.Context, coord string) (string, error) {
	var d string
	err := s.db.QueryRowContext(ctx, `SELECT CASE WHEN visibility='parked' AND EXISTS(SELECT 1 FROM repo_holding WHERE event_id=active_announcement_id AND reason='archive-delist') THEN 'delisted' ELSE disposition END FROM repo_lifecycle WHERE coordinate=?`, coord).Scan(&d)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return d, err
}

func (s *SQLiteStore) ArchiveReservationInUse(ctx context.Context, coord string) (bool, error) {
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM mappings WHERE '30617:'||pubkey||':'||repo_id=?)
	OR EXISTS(SELECT 1 FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase IN ('intent','held','active'))`, coord, coord).Scan(&active)
	return active, err
}

func (s *SQLiteStore) ArchiveTransitionInProgress(ctx context.Context, coord string) (bool, error) {
	var pending bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase='intent')`, coord).Scan(&pending)
	return pending, err
}

func (s *SQLiteStore) ArchiveDelistIntent(ctx context.Context, eventID string) (bool, error) {
	var delist bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_holding WHERE event_id=? AND reason='archive-delist')`, eventID).Scan(&delist)
	return delist, err
}

func (s *SQLiteStore) ArchiveDelisted(ctx context.Context, coord string) (bool, error) {
	d, err := s.ArchiveDisposition(ctx, coord)
	return d == "delisted", err
}

func (s *SQLiteStore) RepositoryAccess(ctx context.Context, coord string) (generation int64, visible, writable bool, err error) {
	var disposition string
	err = s.db.QueryRowContext(ctx, `SELECT generation,visibility='active',disposition FROM repo_lifecycle WHERE coordinate=?`, coord).Scan(&generation, &visible, &disposition)
	if errors.Is(err, sql.ErrNoRows) {
		visible, err = true, nil
	}
	visible = visible && disposition != "maintainer" && !s.RepositoryBlacklisted(coord)
	if err == nil && visible {
		var pending bool
		err = s.db.QueryRowContext(ctx, `SELECT `+pendingPRRetirement, coord).Scan(&pending)
		visible = err == nil && !pending
	}
	writable = visible && !(s.archiveReadOnly && disposition == "archive")
	if err == nil && visible && s.ArchiveAccessEnabled() {
		var intent bool
		intent, err = s.ArchiveTransitionInProgress(ctx, coord)
		visible = err == nil && !intent
		writable = writable && visible
	}
	return generation, visible, writable, err
}

// PR object cleanup temporarily fences Git access without parking the
// repository or changing its revival cutoff.
const pendingPRRetirement = `EXISTS (SELECT 1 FROM repo_holding h JOIN repo_admission a ON a.event_id=h.event_id
	JOIN repo_admission d ON h.reason='lifecycle:'||d.event_id WHERE h.coordinate=? AND a.kind IN (1618,1619) AND d.phase='intent'
	AND (NOT EXISTS(SELECT 1 FROM grasp06_admissions g WHERE g.event_id=a.event_id) OR EXISTS(
	SELECT 1 FROM pending_nostr_refs r JOIN mappings rm ON rm.gitea_repo_id=r.gitea_repo_id
	WHERE r.event_id=a.event_id AND h.coordinate='30617:'||rm.pubkey||':'||rm.repo_id AND ` + trackedSignedContributorTip + `)))`

func (s *SQLiteStore) PhysicalRepositoryAccess(ctx context.Context, owner, repo string, id int64) (visible, writable bool, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT '30617:'||m.pubkey||':'||m.repo_id, COALESCE(l.visibility='active',TRUE), COALESCE(l.disposition,''), m.hook_installed,
 EXISTS(SELECT 1 FROM repo_admission a WHERE a.coordinate='30617:'||m.pubkey||':'||m.repo_id AND a.kind=30617 AND a.phase='intent'),
 `+strings.Replace(pendingPRRetirement, "?", "'30617:'||m.pubkey||':'||m.repo_id", 1)+` FROM mappings m
 LEFT JOIN repo_lifecycle l ON l.coordinate='30617:'||m.pubkey||':'||m.repo_id
	WHERE (? > 0 AND m.gitea_repo_id=?) OR (m.owner=? COLLATE NOCASE AND (?='' OR COALESCE(NULLIF(m.repo_name,''),m.repo_id)=? COLLATE NOCASE))`, id, id, owner, repo, repo)
	if err != nil {
		return false, false, err
	}
	defer rows.Close()
	visible, writable = true, true
	for rows.Next() {
		var coord, disposition string
		var active, hooked, intent, prPending bool
		if err := rows.Scan(&coord, &active, &disposition, &hooked, &intent, &prPending); err != nil {
			return false, false, err
		}
		visible = visible && active && disposition != "maintainer" && !prPending && !s.RepositoryBlacklisted(coord) && (!s.ArchiveAccessEnabled() || (hooked && !intent))
		writable = writable && visible && !(s.archiveReadOnly && disposition == "archive")
	}
	return visible, writable, rows.Err()
}
