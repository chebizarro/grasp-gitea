package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"fiatjaf.com/nostr"
)

// AdmissionRecord owns durable intent and its immutable signed payload.
type AdmissionRecord struct {
	SuspendsListing                                                          bool // A held service-only archive withdrawal parks a listed incumbent.
	ID, Coordinate, Phase, Disposition, Origin, Source, Parents, Replacement string
	Kind                                                                     int
	Created, Received, Generation                                            int64
	Raw                                                                      []byte
}

func migrateAdmissionColumns(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM pragma_table_info('repo_admission')`)
	if err != nil {
		return err
	}
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		names[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, column := range []struct{ name, definition string }{
		{"origin", "TEXT NOT NULL DEFAULT 'client'"}, {"source_relay", "TEXT NOT NULL DEFAULT ''"},
		{"parent_ids", "TEXT NOT NULL DEFAULT '[]'"}, {"replacement_key", "TEXT NOT NULL DEFAULT ''"},
	} {
		if !names[column.name] {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE repo_admission ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS repo_event_wire_replacement ON repo_event_index(replacement_key,visible)`); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `CREATE TRIGGER IF NOT EXISTS repo_placement_generation AFTER UPDATE OF owner,repo_name,tenant_host,gitea_repo_id,migrating ON mappings
 WHEN OLD.owner<>NEW.owner OR OLD.repo_name<>NEW.repo_name OR OLD.tenant_host<>NEW.tenant_host OR OLD.gitea_repo_id<>NEW.gitea_repo_id OR OLD.migrating<>NEW.migrating
 BEGIN
 INSERT INTO repo_lifecycle (coordinate,generation,visibility,disposition) VALUES ('30617:'||NEW.pubkey||':'||NEW.repo_id,1,'active','')
 ON CONFLICT(coordinate) DO UPDATE SET generation=generation+1;
 END`)
	return err
}

const admissionFields = `event_id,coordinate,kind,created_at,raw_event,phase,disposition,generation,received_at,origin,source_relay,parent_ids,replacement_key`

type admissionScanner interface{ Scan(...any) error }

func scanAdmission(row admissionScanner) (a AdmissionRecord, err error) {
	err = row.Scan(&a.ID, &a.Coordinate, &a.Kind, &a.Created, &a.Raw, &a.Phase, &a.Disposition, &a.Generation, &a.Received, &a.Origin, &a.Source, &a.Parents, &a.Replacement)
	return
}

func (s *SQLiteStore) Admission(ctx context.Context, id string) (AdmissionRecord, error) {
	return scanAdmission(s.db.QueryRowContext(ctx, `SELECT `+admissionFields+` FROM repo_admission WHERE event_id=?`, id))
}

func (s *SQLiteStore) AdmissionIntents(ctx context.Context) ([]AdmissionRecord, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+admissionFields+` FROM repo_admission WHERE phase='intent' ORDER BY received_at,event_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdmissionRecord
	for rows.Next() {
		a, err := scanAdmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// WriteAdmission atomically records a hold or an intent and the associated
// visibility suppression. The caller owns the LMDB writer until finalization.
func (s *SQLiteStore) WriteAdmission(ctx context.Context, a AdmissionRecord, hold *PurgatoryEvent, suppress []string, hydrateAt ...time.Time) error {
	return s.writeAdmission(ctx, a, hold, suppress, false, 0, hydrateAt...)
}

func (s *SQLiteStore) WriteSubmissionAdmission(ctx context.Context, a AdmissionRecord, hold *PurgatoryEvent) error {
	return s.writeAdmission(ctx, a, hold, nil, true, 0)
}

func (s *SQLiteStore) writeAdmission(ctx context.Context, a AdmissionRecord, hold *PurgatoryEvent, suppress []string, submission bool, historyUntil int64, hydrateAt ...time.Time) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if submission {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO grasp06_admissions(event_id) VALUES(?)`, a.ID); err != nil {
			return err
		}
		if hold == nil {
			if err := pinSubmission(ctx, tx, a.ID, a.Coordinate); err != nil {
				return err
			}
		}
	}
	delist := a.Disposition == "delisted"
	if delist {
		a.Disposition = ""
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO repo_admission (`+admissionFields+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(event_id) DO UPDATE SET coordinate=excluded.coordinate,phase=excluded.phase,disposition=excluded.disposition,
 generation=excluded.generation,parent_ids=excluded.parent_ids,replacement_key=excluded.replacement_key WHERE repo_admission.phase='held'`,
		a.ID, a.Coordinate, a.Kind, a.Created, a.Raw, a.Phase, a.Disposition, a.Generation, a.Received, a.Origin, a.Source, a.Parents, a.Replacement)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("admission transition refused for %s: rows=%d error=%v", a.ID, n, err)
	}
	if delist {
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_holding(event_id,coordinate,reason,parked_at,expires_at) VALUES(?,?,'archive-delist',?,9223372036854775807)`, a.ID, a.Coordinate, time.Now().UnixMilli()); err != nil {
			return err
		}
	}
	if hold != nil {
		if a.SuspendsListing {
			if _, err := tx.ExecContext(ctx, `INSERT INTO repo_holding(event_id,coordinate,reason,parked_at,expires_at) VALUES(?,?,'archive-delist-proof',?,9223372036854775807) ON CONFLICT(event_id) DO NOTHING`, a.ID, a.Coordinate, time.Now().UnixMilli()); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO repo_lifecycle(coordinate,visibility,disposition,active_announcement_id) VALUES(?,'pending','archive',?)
 ON CONFLICT(coordinate) DO UPDATE SET visibility='pending',disposition='archive',active_announcement_id=excluded.active_announcement_id WHERE repo_lifecycle.visibility='active' AND repo_lifecycle.disposition='listed'`, a.Coordinate, a.ID); err != nil {
				return err
			}
		}
		shas, err := marshalStringSlice(hold.RequiredSHAs)
		if err != nil {
			return err
		}
		var existed bool
		if len(hydrateAt) != 0 {
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM purgatory_events WHERE event_id=?)`, a.ID).Scan(&existed); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO purgatory_events (event_id,pubkey,kind,d_tag,event_json,event_created_at,required_shas,repo_path,accepted_at,coordinate,origin,expires_at)
  VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO UPDATE SET coordinate=excluded.coordinate,repo_path=excluded.repo_path,expires_at=COALESCE(purgatory_events.expires_at,excluded.expires_at)`, a.ID, hold.Pubkey, a.Kind, hold.DTag, string(a.Raw), a.Created, shas, hold.RepoPath, hold.AcceptedAt, a.Coordinate, a.Origin, hold.AcceptedAt.Add(30*time.Minute).UnixMilli())
		if err != nil {
			return err
		}
		if len(hydrateAt) != 0 && !existed && a.Coordinate != "" {
			if a.Kind == int(nostr.KindRepositoryAnnouncement) {
				if _, err := tx.ExecContext(ctx, `INSERT INTO repo_lifecycle(coordinate,visibility,disposition) SELECT ?, 'pending', ? WHERE NOT EXISTS(SELECT 1 FROM repo_admission WHERE coordinate=? AND kind=30617 AND phase='active') ON CONFLICT(coordinate) DO NOTHING`, a.Coordinate, a.Disposition, a.Coordinate); err != nil {
					return err
				}
			}
			if err := queueHydration(ctx, tx, a.Coordinate, a.Generation, hydrateAt[0]); err != nil {
				return err
			}
		}
	}
	for _, id := range suppress {
		if historyUntil != 0 {
			if err := captureLifecyclePredecessor(ctx, tx, id, historyUntil); err != nil {
				return err
			}
		}
		r, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=FALSE WHERE event_id=? AND visible`, id)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			continue
		}
		if _, err = tx.ExecContext(ctx, `UPDATE repo_admission SET phase='suppressed' WHERE event_id=? AND phase='active'`, id); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO repo_feed (transition_id,coordinate,event_id,visible,recorded_at)
  SELECT ?,coordinate,event_id,FALSE,? FROM repo_admission WHERE event_id=?`, "replace:"+a.ID+":"+id, time.Now().UnixMilli(), id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AdmissionPredecessors returns only rows suppressed by this exact intent.
func (s *SQLiteStore) AdmissionPredecessors(ctx context.Context, id string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT event_id FROM repo_feed WHERE transition_id LIKE ?`, "replace:"+id+":%")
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

func (s *SQLiteStore) AbortAdmission(ctx context.Context, id string, present []string) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='rejected' WHERE event_id=? AND phase='intent'`, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("cannot abort admission %s: rows=%d error=%v", id, n, err)
	}
	for _, predecessor := range present {
		result, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='active' WHERE event_id=? AND phase='suppressed'`, predecessor)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=TRUE WHERE event_id=?`, predecessor); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed (transition_id,coordinate,event_id,visible,recorded_at) SELECT ?,coordinate,event_id,TRUE,? FROM repo_admission WHERE event_id=?`, "restore:"+id+":"+predecessor, time.Now().UnixMilli(), predecessor); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) FinishAdmission(ctx context.Context, a AdmissionRecord, backfill bool) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	{
		if a.Kind == int(nostr.KindGitPullRequest) || a.Kind == int(nostr.KindGitPullRequestUpdate) {
			if err := activateSubmission(ctx, tx, a.ID); err != nil {
				return err
			}
		}
		visible := a.Disposition != "delisted"
		// Backfill has a real snapshot sequence but is never replayed as live work.
		prefix := "accept:"
		if backfill {
			prefix = "backfill:"
		} else if a.Kind == int(nostr.KindRepositoryAnnouncement) && a.Disposition != "delisted" {
			var reopening bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_lifecycle l JOIN repo_holding h ON h.event_id=l.active_announcement_id WHERE l.coordinate=? AND l.visibility IN ('parked','pending') AND h.reason IN ('archive-delist','archive-delist-proof'))`, a.Coordinate).Scan(&reopening); err != nil {
				return err
			}
			if reopening {
				prefix = "relist:"
			}
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO repo_feed (transition_id,coordinate,event_id,visible,recorded_at) VALUES (?,?,?,?,?)`, prefix+a.ID, a.Coordinate, a.ID, visible, time.Now().UnixMilli())
		if err != nil {
			return err
		}
		seq, err := r.LastInsertId()
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO repo_event_index (coordinate,event_id,replacement_key,created_at,accepted_seq,visible,source_relay,parent_ids) VALUES (?,?,?,?,?,?,?,?)`, a.Coordinate, a.ID, a.Replacement, a.Created, seq, visible, a.Source, a.Parents); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE repo_admission SET phase='active',accepted_seq=? WHERE event_id=? AND phase='intent'`, seq, a.ID); err != nil {
			return err
		}
	}
	if a.Kind == int(nostr.KindRepositoryAnnouncement) && a.Coordinate != "" {
		if _, err = tx.ExecContext(ctx, `INSERT INTO repo_lifecycle(coordinate,visibility,active_announcement_id,disposition)
	SELECT ?, CASE WHEN ?='delisted' THEN 'parked' ELSE 'active' END, ?, CASE WHEN ?='delisted' THEN '' ELSE ? END WHERE ? IN ('archive','maintainer','delisted') OR EXISTS (SELECT 1 FROM repo_lifecycle WHERE coordinate=?)
	ON CONFLICT(coordinate) DO UPDATE SET visibility=excluded.visibility, active_announcement_id=excluded.active_announcement_id, disposition=excluded.disposition
	WHERE repo_lifecycle.visibility IN ('pending','active') OR (repo_lifecycle.visibility='parked' AND excluded.disposition='listed' AND EXISTS(SELECT 1 FROM repo_holding WHERE event_id=repo_lifecycle.active_announcement_id AND reason='archive-delist'))`, a.Coordinate, a.Disposition, a.ID, a.Disposition, a.Disposition, a.Disposition, a.Coordinate); err != nil {
			return err
		}
		if a.Disposition != "delisted" {
			if _, err := tx.ExecContext(ctx, `DELETE FROM repo_holding WHERE coordinate=? AND reason IN ('archive-delist','archive-delist-proof')
	AND EXISTS(SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND visibility='active' AND active_announcement_id=?)
	AND NOT EXISTS(SELECT 1 FROM repo_admission WHERE event_id=repo_holding.event_id AND phase='intent')`, a.Coordinate, a.Coordinate, a.ID); err != nil {
				return err
			}
		}
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, a.ID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) ExpireAdmissionHold(ctx context.Context, id string) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE repo_admission SET phase='expired' WHERE event_id=? AND phase='held'`, id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) AdmissionVisibility(ctx context.Context, id string) (string, bool, error) {
	var coord string
	var visible bool
	err := s.db.QueryRowContext(ctx, `SELECT a.coordinate,a.phase='active' AND COALESCE(i.visible,FALSE) AND COALESCE(l.visibility='active',TRUE)
 AND NOT (? AND EXISTS(SELECT 1 FROM repo_admission pending WHERE pending.coordinate=a.coordinate AND pending.coordinate<>'' AND pending.kind=30617 AND pending.phase='intent'))
 FROM repo_admission a LEFT JOIN repo_event_index i ON i.event_id=a.event_id AND i.coordinate=a.coordinate
 LEFT JOIN repo_lifecycle l ON l.coordinate=a.coordinate WHERE a.event_id=?`, s.ArchiveAccessEnabled(), id).Scan(&coord, &visible)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return coord, visible && !s.RepositoryBlacklisted(coord), err
}

func (s *SQLiteStore) RepositoryVisibility(ctx context.Context, coord string) (int64, bool, error) {
	gen, visible, _, err := s.RepositoryAccess(ctx, coord)
	return gen, visible, err
}

// PhysicalRepositoryVisible applies the coordinate lifecycle gate to a Gitea
// route. Unmanaged repositories have no lifecycle row and retain proxy access.
func (s *SQLiteStore) PhysicalRepositoryVisible(ctx context.Context, owner, repo string, giteaID int64) (bool, error) {
	visible, _, err := s.PhysicalRepositoryAccess(ctx, owner, repo, giteaID)
	return visible, err
}

// WalkAdmissionIndex streams finalized candidates in relay history order.
func (s *SQLiteStore) WalkAdmissionIndex(ctx context.Context, visit func([]byte) bool) error {
	return s.walkAdmissionIndex(ctx, "", nil, visit)
}

func (s *SQLiteStore) WalkRepositoryState(ctx context.Context, coordinate string, visit func([]byte) bool) error {
	return s.walkAdmissionIndex(ctx, " AND a.coordinate=? AND a.kind=30618", []any{coordinate}, visit)
}

func (s *SQLiteStore) walkAdmissionIndex(ctx context.Context, scope string, args []any, visit func([]byte) bool) error {
	rows, err := s.db.QueryContext(ctx, `SELECT a.raw_event FROM repo_admission a
 JOIN repo_event_index i ON i.event_id=a.event_id AND i.coordinate=a.coordinate
 LEFT JOIN repo_lifecycle l ON l.coordinate=a.coordinate
 WHERE a.phase='active' AND i.visible AND COALESCE(l.visibility='active',TRUE)
`+scope+` ORDER BY a.created_at DESC,a.event_id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return err
		}
		if !visit(raw) {
			return nil
		}
	}
	return rows.Err()
}

type AdmissionFeedItem struct {
	Seq, Generation                                        int64
	Coordinate, EventID, Source, TransitionID, Disposition string
	Visible                                                bool
	Raw                                                    []byte
}

// Old rows recover their disposition at the original acceptance sequence.
const admissionFeedSelect = `SELECT f.accepted_seq,f.coordinate,f.event_id,f.visible,a.raw_event,a.generation,a.source_relay,f.transition_id,
	CASE WHEN a.kind<>30617 AND a.coordinate<>'' AND a.disposition='' AND (
	SELECT prior.disposition FROM repo_admission prior WHERE prior.coordinate=a.coordinate AND prior.kind=30617 AND prior.accepted_seq<a.accepted_seq
	ORDER BY prior.accepted_seq DESC LIMIT 1
	)='archive' THEN 'archive' ELSE a.disposition END FROM repo_feed f
 JOIN repo_admission a ON a.event_id=f.event_id `

func scanAdmissionFeed(row *sql.Row) (item AdmissionFeedItem, err error) {
	err = row.Scan(&item.Seq, &item.Coordinate, &item.EventID, &item.Visible, &item.Raw, &item.Generation, &item.Source, &item.TransitionID, &item.Disposition)
	return
}

func (s *SQLiteStore) NextAdmissionFeed(ctx context.Context, consumer string) (AdmissionFeedItem, error) {
	return scanAdmissionFeed(s.db.QueryRowContext(ctx, admissionFeedSelect+`WHERE f.accepted_seq>COALESCE((SELECT accepted_seq FROM repo_feed_offsets WHERE consumer=?),0) AND f.transition_id NOT LIKE 'backfill:%' ORDER BY f.accepted_seq LIMIT 1`, consumer))
}

func (s *SQLiteStore) AdmissionFeedAt(ctx context.Context, seq int64) (AdmissionFeedItem, error) {
	return scanAdmissionFeed(s.db.QueryRowContext(ctx, admissionFeedSelect+`WHERE f.accepted_seq=?`, seq))
}
func (s *SQLiteStore) AckAdmissionFeed(ctx context.Context, consumer string, seq int64) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO repo_feed_offsets (consumer,accepted_seq) VALUES (?,?) ON CONFLICT(consumer) DO UPDATE SET accepted_seq=MAX(accepted_seq,excluded.accepted_seq)`, consumer, seq)
	return err
}

// SuppressCIRepositoryStatus hides an already matched 39844 record.
func (s *SQLiteStore) SuppressCIRepositoryStatus(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE repo_admission SET phase='suppressed' WHERE event_id=? AND kind=39844 AND phase='active'`, id)
	return err
}
