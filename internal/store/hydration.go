package store

import (
	"context"
	"database/sql"
	"time"
)

// TrackParityRef keeps accepted refs registered until removal and preserves
// the original grace deadline on a repeated observation of the same tip.
func (s *SQLiteStore) TrackParityRef(ctx context.Context, r PendingNostrRef) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO pending_nostr_refs(event_id,tip_sha,gitea_repo_id,owner,repo_name,first_seen_at) VALUES(?,?,?,?,?,?)
	ON CONFLICT(gitea_repo_id,event_id) DO UPDATE SET first_seen_at=CASE WHEN tip_sha=excluded.tip_sha THEN first_seen_at ELSE excluded.first_seen_at END,tip_sha=excluded.tip_sha,owner=excluded.owner,repo_name=excluded.repo_name`, r.EventID, r.TipSHA, r.GiteaRepoID, r.Owner, r.RepoName, r.FirstSeenAt.UTC().Format(time.RFC3339))
	return err
}

func (s *SQLiteStore) ForgetParityRef(ctx context.Context, r PendingNostrRef) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM pending_nostr_refs WHERE gitea_repo_id=? AND event_id=? AND tip_sha=?`, r.GiteaRepoID, r.EventID, r.TipSHA)
	return err
}

// ReflectedHeads also recognizes heads recorded before the dedicated
// reflected namespace was introduced.
func (s *SQLiteStore) ReflectedHeads(ctx context.Context, repoID int64) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT gitea_head_branch FROM reflected_events WHERE gitea_repo_id=? AND gitea_head_branch<>'' AND echo_armed_at<>''`, repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	heads := map[string]bool{}
	for rows.Next() {
		var branch string
		if err := rows.Scan(&branch); err != nil {
			return nil, err
		}
		heads["refs/heads/"+branch] = true
	}
	return heads, rows.Err()
}

// HydrationWork is the durable scheduling cursor, not authorization to write
// a repository. Admission must recheck placement and policy at installation.
type HydrationWork struct {
	Coordinate           string
	Generation, Revision int64
	Attempts             int
	Due                  time.Time
}

func (s *SQLiteStore) QueueHydration(ctx context.Context, coordinate string, generation int64, due time.Time) error {
	return queueHydration(ctx, s.db, coordinate, generation, due)
}

type hydrationExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func queueHydration(ctx context.Context, db hydrationExecutor, coordinate string, generation int64, due time.Time) error {
	_, err := db.ExecContext(ctx, `INSERT INTO git_hydration(coordinate,generation,next_attempt_at,demand_revision) VALUES(?,?,?,1)
 ON CONFLICT(coordinate) DO UPDATE SET generation=excluded.generation,next_attempt_at=MIN(git_hydration.next_attempt_at,excluded.next_attempt_at),attempt_count=0,demand_revision=git_hydration.demand_revision+1`, coordinate, generation, due.UnixMilli())
	return err
}

func (s *SQLiteStore) HydrationQueue(ctx context.Context, limit int) ([]HydrationWork, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT coordinate,generation,demand_revision,attempt_count,next_attempt_at FROM git_hydration ORDER BY next_attempt_at,coordinate LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var work []HydrationWork
	for rows.Next() {
		var w HydrationWork
		var due int64
		if err := rows.Scan(&w.Coordinate, &w.Generation, &w.Revision, &w.Attempts, &due); err != nil {
			return nil, err
		}
		w.Due = time.UnixMilli(due)
		work = append(work, w)
	}
	return work, rows.Err()
}

func (s *SQLiteStore) FinishHydration(ctx context.Context, w HydrationWork, next time.Time, attempts int) error {
	if next.IsZero() {
		_, err := s.db.ExecContext(ctx, `DELETE FROM git_hydration WHERE coordinate=? AND demand_revision=?`, w.Coordinate, w.Revision)
		return err
	}
	_, err := s.db.ExecContext(ctx, `UPDATE git_hydration SET next_attempt_at=?,attempt_count=? WHERE coordinate=? AND demand_revision=?`, next.UnixMilli(), attempts, w.Coordinate, w.Revision)
	return err
}

// HydrationRecords returns a coordinate's latest-first candidate records. It
// never treats a held row as visible or infers authority from a saved path.
func (s *SQLiteStore) HydrationRecords(ctx context.Context, coordinate string) ([]AdmissionRecord, error) {
	return s.gitDemandRecords(ctx, coordinate, `kind IN (30617,30618,1618,1619)`, -1)
}

func (s *SQLiteStore) GitStateRecords(ctx context.Context, coordinate string) ([]AdmissionRecord, error) {
	return s.gitDemandRecords(ctx, coordinate, `kind=30618`, 128)
}

func (s *SQLiteStore) gitDemandRecords(ctx context.Context, coordinate, scope string, limit int) ([]AdmissionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+admissionFields+` FROM repo_admission AS a WHERE coordinate=? AND `+scope+`
 AND NOT EXISTS (SELECT 1 FROM grasp06_admissions p WHERE p.event_id=a.event_id)
 AND (phase='held' OR (phase='active' AND EXISTS (SELECT 1 FROM repo_event_index i WHERE i.event_id=a.event_id AND i.coordinate=a.coordinate AND i.visible))) ORDER BY created_at DESC,event_id LIMIT ?`, coordinate, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []AdmissionRecord
	for rows.Next() {
		a, err := scanAdmission(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, a)
	}
	return result, rows.Err()
}

type HeldAnnouncement struct {
	AdmissionRecord
	Expires     time.Time
	SoftExpired bool
}

// HeldAnnouncements reads only durable holds, selecting the winning pending
// revision per coordinate and excluding a newer visible revision.
func (s *SQLiteStore) HeldAnnouncements(ctx context.Context, now time.Time) ([]HeldAnnouncement, error) {
	return s.heldAnnouncements(ctx, now, "", "", "")
}

func (s *SQLiteStore) HeldAnnouncementCandidates(ctx context.Context, now time.Time, id, identifier string) ([]HeldAnnouncement, error) {
	return s.heldAnnouncements(ctx, now, id, identifier, "")
}

func (s *SQLiteStore) HeldAnnouncementAt(ctx context.Context, now time.Time, coordinate string) ([]HeldAnnouncement, error) {
	return s.heldAnnouncements(ctx, now, "", "", coordinate)
}

func (s *SQLiteStore) heldAnnouncements(ctx context.Context, now time.Time, id, identifier, coordinate string) ([]HeldAnnouncement, error) {
	args := []any{id, id, identifier, identifier, now.UnixMilli()}
	byCoordinate := ""
	if coordinate != "" {
		byCoordinate = " AND a.coordinate=?"
		args = append(args, coordinate)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.event_id,a.coordinate,a.kind,a.created_at,a.raw_event,a.phase,a.disposition,a.generation,a.received_at,a.origin,a.source_relay,a.parent_ids,a.replacement_key,COALESCE(p.expires_at,a.received_at+1800000),p.soft_expired FROM repo_admission a
	JOIN purgatory_events p ON p.event_id=a.event_id
	WHERE a.kind=30617 AND a.phase='held' AND a.coordinate<>''
	AND (?='' OR a.event_id=?) AND (?='' OR p.d_tag=?)
	AND COALESCE(p.expires_at,a.received_at+1800000)+CASE WHEN p.soft_expired THEN 0 ELSE 86400000 END>?
	AND NOT EXISTS (SELECT 1 FROM repo_admission newer WHERE newer.coordinate=a.coordinate AND newer.kind=30617 AND newer.phase IN ('intent','held','active','suppressed','expired')
	AND (newer.created_at>a.created_at OR newer.created_at=a.created_at AND newer.event_id<a.event_id))
	`+byCoordinate+` ORDER BY a.event_id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []HeldAnnouncement
	for rows.Next() {
		var h HeldAnnouncement
		var expiry int64
		if err := rows.Scan(&h.ID, &h.Coordinate, &h.Kind, &h.Created, &h.Raw, &h.Phase, &h.Disposition, &h.Generation, &h.Received, &h.Origin, &h.Source, &h.Parents, &h.Replacement, &expiry, &h.SoftExpired); err != nil {
			return nil, err
		}
		h.Expires = time.UnixMilli(expiry)
		result = append(result, h)
	}
	return result, rows.Err()
}

func (s *SQLiteStore) HeldAnnouncementByID(ctx context.Context, a AdmissionRecord) (HeldAnnouncement, error) {
	out := HeldAnnouncement{AdmissionRecord: a}
	var expiry int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(expires_at,?+1800000),soft_expired FROM purgatory_events WHERE event_id=?`, a.Received, a.ID).Scan(&expiry, &out.SoftExpired)
	out.Expires = time.UnixMilli(expiry)
	return out, err
}

func (s *SQLiteStore) ChangeHeldAnnouncement(ctx context.Context, h HeldAnnouncement, expiry time.Time, soft bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE purgatory_events SET expires_at=?,soft_expired=? WHERE event_id=? AND COALESCE(expires_at,?+1800000)=? AND soft_expired=?`, expiry.UnixMilli(), soft, h.ID, h.Received, h.Expires.UnixMilli(), h.SoftExpired)
	return err
}

// ExpireHydrationHold retains just the durable replay boundary. Legacy
// purgatory queries exclude this row and never return it to hook callers.
func (s *SQLiteStore) ExpireHydrationHold(ctx context.Context, id string, expiredAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='expired',raw_event=CASE WHEN kind=30617 THEN x'' ELSE raw_event END WHERE event_id=? AND phase='held'`, id)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil || n == 0 {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE purgatory_events SET expires_at=?,event_json='',required_shas='[]',repo_path='' WHERE event_id=?`, expiredAt.UnixMilli(), id); err != nil {
		return err
	}
	return tx.Commit()
}

// The most recent expired announcement retains only its journal metadata
// after replay retention, as the per-coordinate supersession watermark.
func (s *SQLiteStore) ReapHydrationExpirations(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-7 * 24 * time.Hour).UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `DELETE FROM repo_admission AS a WHERE phase='expired' AND event_id IN (SELECT event_id FROM purgatory_events WHERE expires_at<=?)
 AND (a.kind<>30617 OR EXISTS(SELECT 1 FROM repo_admission newer WHERE newer.coordinate=a.coordinate AND newer.kind=30617 AND newer.phase IN ('intent','held','active','suppressed','expired') AND (newer.created_at>a.created_at OR newer.created_at=a.created_at AND newer.event_id<a.event_id)))`, cutoff); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE expires_at<=? AND event_json=''`, cutoff); err != nil {
		return err
	}
	return tx.Commit()
}

// PendingInitialHydration distinguishes first bootstrap from an existing view
// explicitly suppressed while a replacement proves archive content.
func (s *SQLiteStore) PendingInitialHydration(ctx context.Context, coordinate string) (bool, error) {
	var pending bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND visibility='pending' AND active_announcement_id IS NULL)`, coordinate).Scan(&pending)
	return pending, err
}

func (s *SQLiteStore) PendingHydration(ctx context.Context, coordinate string) (bool, error) {
	var pending bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND visibility='pending')`, coordinate).Scan(&pending)
	return pending, err
}

func (s *SQLiteStore) AnnouncementSuperseded(ctx context.Context, coordinate, id string, ts int64) (bool, error) {
	var newer bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase IN ('intent','held','active','suppressed','expired') AND (created_at>? OR created_at=? AND event_id<?))`, coordinate, ts, ts, id).Scan(&newer)
	return newer, err
}

func (s *SQLiteStore) AnnouncementTombstoned(ctx context.Context, a AdmissionRecord, author string, now time.Time) (bool, error) {
	var denied bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_tombstones WHERE author=? AND expires_at>? AND (target=? OR target=? AND cutoff>=?))`, author, now.UnixMilli(), a.ID, a.Coordinate, a.Created).Scan(&denied)
	return denied, err
}

// SeedHydrationHolds rebuilds scheduling for holds that predate the hydration queue without
// resetting an existing durable retry deadline on restart.
func (s *SQLiteStore) SeedHydrationHolds(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO git_hydration(coordinate,generation,next_attempt_at,demand_revision)
 SELECT coordinate,MAX(generation),MIN(received_at+CASE origin WHEN 'sync' THEN 500 ELSE 180000 END),1
 FROM repo_admission a WHERE phase='held' AND coordinate<>''
 AND NOT EXISTS (SELECT 1 FROM grasp06_admissions p WHERE p.event_id=a.event_id)
 GROUP BY coordinate ON CONFLICT(coordinate) DO NOTHING`)
	return err
}

func (s *SQLiteStore) SeedHydrationAccepted(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO git_hydration(coordinate,generation,next_attempt_at,demand_revision)
 SELECT a.coordinate,COALESCE(l.generation,0),?,1 FROM repo_admission a
 LEFT JOIN repo_lifecycle l ON l.coordinate=a.coordinate
 WHERE a.coordinate<>'' AND a.kind IN (30618,1618,1619) AND a.phase='active' AND COALESCE(l.visibility='active',TRUE)
 AND EXISTS (SELECT 1 FROM repo_event_index i WHERE i.event_id=a.event_id AND i.coordinate=a.coordinate AND i.visible)
 GROUP BY a.coordinate ON CONFLICT(coordinate) DO NOTHING`, now.UnixMilli())
	return err
}
