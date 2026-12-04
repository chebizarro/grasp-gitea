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

// RestoreLifecycleAnnouncement reopens a parked view after an ID-only
// deletion without treating the repository's dependants as deleted.
func (s *SQLiteStore) RestoreLifecycleAnnouncement(ctx context.Context, request string, prior AdmissionRecord, now int64) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var visibility string
	var owner sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT visibility,active_announcement_id FROM repo_lifecycle WHERE coordinate=?`, prior.Coordinate).Scan(&visibility, &owner); err != nil {
		return err
	}
	if visibility == "active" && owner.String == prior.ID {
		return nil
	}
	if visibility != "parked" {
		return errors.New("announcement rollback coordinate is not parked")
	}
	r, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='active',disposition=? WHERE event_id=? AND coordinate=? AND kind=30617 AND phase='suppressed'`, prior.Disposition, prior.ID, prior.Coordinate)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return errors.New("announcement predecessor changed")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=TRUE WHERE event_id=?`, prior.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_lifecycle SET visibility='active',generation=generation+1,active_announcement_id=?,disposition=? WHERE coordinate=?`, prior.ID, prior.Disposition, prior.Coordinate); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at)
 SELECT ?||event_id,coordinate,event_id,TRUE,? FROM repo_event_index WHERE coordinate=? AND visible=TRUE`, "lifecycle-rollback:"+request+":", now, prior.Coordinate); err != nil {
		return err
	}
	return tx.Commit()
}

// RestoreLifecycleState publishes the already-installed state and reopens
// its currently admitted owner view. It cannot restore a held direct target.
func (s *SQLiteStore) RestoreLifecycleState(ctx context.Context, requestID, ownerID string, state AdmissionRecord, generation, now int64) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var activeState sql.NullString
	var visibility string
	var currentGeneration int64
	if err := tx.QueryRowContext(ctx, `SELECT visibility,active_state_id,generation FROM repo_lifecycle WHERE coordinate=?`, state.Coordinate).Scan(&visibility, &activeState, &currentGeneration); err != nil {
		return err
	}
	if visibility == "active" && activeState.String == state.ID {
		return nil
	}
	if visibility != "parked" || currentGeneration != generation {
		return errors.New("rollback coordinate is not parked")
	}
	owner, err := scanAdmission(tx.QueryRowContext(ctx, `SELECT `+admissionFields+` FROM repo_admission WHERE event_id=? AND coordinate=? AND kind=30617`, ownerID, state.Coordinate))
	if err != nil {
		return err
	}
	if owner.Phase == "held" && owner.Origin == "lifecycle-relist" {
		if err := activateLifecycleRelist(ctx, tx, requestID, owner, now); err != nil {
			return err
		}
	} else if owner.Phase != "active" {
		return errors.New("revival announcement is no longer eligible")
	}
	result, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='active' WHERE event_id=? AND coordinate=? AND kind=30618 AND (phase='suppressed' OR (phase='held' AND origin='lifecycle-revival'))`, state.ID, state.Coordinate)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n != 1 {
		return errors.New("rollback state is no longer a suppressed predecessor")
	}
	stateFeed, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES(?,?,?,TRUE,?)`, "lifecycle-rollback:"+requestID+":"+state.ID, state.Coordinate, state.ID, now)
	if err != nil {
		return err
	}
	seq, err := stateFeed.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_event_index(coordinate,event_id,replacement_key,created_at,accepted_seq,visible,source_relay,parent_ids)
 SELECT coordinate,event_id,replacement_key,created_at,?,TRUE,source_relay,parent_ids FROM repo_admission WHERE event_id=?
 ON CONFLICT(coordinate,event_id) DO UPDATE SET visible=TRUE,accepted_seq=excluded.accepted_seq`, seq, state.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET accepted_seq=? WHERE event_id=?`, seq, state.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_lifecycle SET visibility='active',generation=generation+1,active_announcement_id=?,active_state_id=?,disposition=? WHERE coordinate=?`, ownerID, state.ID, owner.Disposition, state.Coordinate); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, state.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at)
 SELECT ?||event_id,coordinate,event_id,TRUE,? FROM repo_event_index WHERE coordinate=? AND visible=TRUE AND event_id<>? AND (event_id<>? OR ?) ORDER BY event_id`, "lifecycle-rollback:"+requestID+":", now, state.Coordinate, state.ID, owner.ID, owner.Phase == "active"); err != nil {
		return err
	}
	return tx.Commit()
}

func activateLifecycleRelist(ctx context.Context, tx *sql.Tx, requestID string, a AdmissionRecord, now int64) error {
	if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=FALSE WHERE coordinate=? AND event_id IN (SELECT event_id FROM repo_admission WHERE kind=30617 AND phase='active' AND coordinate=?)`, a.Coordinate, a.Coordinate); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='suppressed' WHERE kind=30617 AND phase='active' AND coordinate=?`, a.Coordinate); err != nil {
		return err
	}
	r, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES(?,?,?,TRUE,?)`, "lifecycle-rollback:"+requestID+":"+a.ID, a.Coordinate, a.ID, now)
	if err != nil {
		return err
	}
	seq, err := r.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_event_index(coordinate,event_id,replacement_key,created_at,accepted_seq,visible,source_relay,parent_ids) VALUES(?,?,?,?,?,TRUE,?,?)`, a.Coordinate, a.ID, a.Replacement, a.Created, seq, a.Source, a.Parents); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='active',accepted_seq=? WHERE event_id=? AND phase='held'`, seq, a.ID); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, a.ID)
	return err
}

// QueueLifecycleRollback reuses W3's Git demand queue for an authorized
// predecessor whose objects are incomplete. It stays invisible while held.
func (s *SQLiteStore) QueueLifecycleRollback(ctx context.Context, candidate AdmissionRecord, hold PurgatoryEvent, when time.Time) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='held',origin='lifecycle-revival',received_at=?,generation=(SELECT generation FROM repo_lifecycle WHERE coordinate=?)
 WHERE event_id=? AND phase='suppressed'`, when.UnixMilli(), candidate.Coordinate, candidate.ID)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return nil
	}
	shas, err := marshalStringSlice(hold.RequiredSHAs)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO purgatory_events(event_id,pubkey,kind,d_tag,event_json,event_created_at,required_shas,repo_path,accepted_at,coordinate,origin)
 VALUES(?,?,?,?,?,?,?,?,?,?,'sync')`, candidate.ID, hold.Pubkey, candidate.Kind, hold.DTag, string(candidate.Raw), candidate.Created, shas, hold.RepoPath, when, candidate.Coordinate); err != nil {
		return err
	}
	var generation int64
	if err := tx.QueryRowContext(ctx, `SELECT generation FROM repo_lifecycle WHERE coordinate=?`, candidate.Coordinate).Scan(&generation); err != nil {
		return err
	}
	if err := queueHydration(ctx, tx, candidate.Coordinate, generation, when); err != nil {
		return err
	}
	return tx.Commit()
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
