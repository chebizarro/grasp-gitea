package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
)

// LifecycleRequestWindows are absolute Unix millisecond deadlines. They are
// stored separately from target rows because a request may contain only no-op
// targets, but still has a serving and retention window of its own.
type LifecycleRequestWindows struct {
	ServedUntil, RetainUntil int64
	Used                     bool
}

// writeLifecycleRequestWindows participates in the same immediate transaction
// as request intent or use attribution. Neither deadline is derived on read.
func writeLifecycleRequestWindows(ctx context.Context, tx *sql.Tx, requestID, author string, w LifecycleRequestWindows) error {
	if w.ServedUntil <= 0 || w.RetainUntil <= w.ServedUntil {
		return errors.New("invalid lifecycle request deadlines")
	}
	for _, row := range []struct {
		kind     string
		deadline int64
	}{
		{"request-serve", w.ServedUntil}, {"request-retain", w.RetainUntil},
	} {
		_, err := tx.ExecContext(ctx, `INSERT INTO repo_tombstones(type,author,target,request_id,cutoff,relay_scope,expires_at)
 VALUES(?,?,?,?,?,'',?) ON CONFLICT(type,author,target,request_id) DO UPDATE SET cutoff=MAX(repo_tombstones.cutoff,excluded.cutoff),expires_at=MAX(repo_tombstones.expires_at,excluded.expires_at)`,
			row.kind, author, requestID, requestID, w.Used, row.deadline)
		if err != nil {
			return err
		}
	}
	return nil
}

// LifecycleWindows returns the authoritative deadlines for a retained request.
func (s *SQLiteStore) LifecycleWindows(ctx context.Context, requestID, author string) (LifecycleRequestWindows, error) {
	var w LifecycleRequestWindows
	err := s.db.QueryRowContext(ctx, `SELECT serve.expires_at, retain.expires_at, retain.cutoff<>0
 FROM repo_tombstones retain JOIN repo_tombstones serve USING(author,target,request_id)
 WHERE retain.type='request-retain' AND serve.type='request-serve' AND retain.author=? AND retain.target=? AND retain.request_id=?`,
		author, requestID, requestID).Scan(&w.ServedUntil, &w.RetainUntil, &w.Used)
	return w, err
}

// LifecycleTarget is a prevalidated author-scoped target in the lifecycle
// intent. Scope records the relay selection for vanish requests.
type LifecycleTarget struct {
	Type, Value, Scope string
	Cutoff             int64
}

type LifecycleParking struct {
	Coordinate, AnchorID, ArchivePath string
	AnnouncementRollback              bool
}

// LifecycleEffects is a precomputed suppression plan. The writer must own the
// affected placement/replacement fences while checking and committing it.
type LifecycleRehome struct{ ID, From, To string }

type LifecycleEffects struct {
	Rehome       []LifecycleRehome
	RetainStates []string
	Hold         []string
	Park         []LifecycleParking
	HoldingUntil int64
}

var ErrLifecyclePreemptionBudget = errors.New("lifecycle preemption budget exceeded")

// Enforce both budgets inside the admission write transaction. The row charge
// covers index keys; charge original signed bytes for each retained request.
func checkLifecyclePreemptionBudget(ctx context.Context, tx *sql.Tx, a AdmissionRecord, author string, targets []LifecycleTarget) error {
	// Retained no-op and address-only requests also consume journal space.
	for _, limit := range []struct {
		author      string
		rows, bytes int64
	}{{author, 4096, 16 << 20}, {"", 65536, 256 << 20}} {
		var n, b int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(128+length(a.raw_event)),0) FROM repo_tombstones t JOIN repo_admission a ON a.event_id=t.request_id WHERE t.type='request-retain' AND (?='' OR t.author=?)`, limit.author, limit.author).Scan(&n, &b); err != nil {
			return err
		}
		if n+1 > limit.rows || b+128+int64(len(a.Raw)) > limit.bytes {
			return ErrLifecyclePreemptionBudget
		}
	}
	var rows, bytes int64
	for _, target := range targets {
		if target.Type == "preemptive" {
			rows++
			bytes += int64(128 + len(author) + len(a.ID) + len(target.Value))
		}
	}
	if rows == 0 {
		return nil
	}
	bytes += int64(len(a.Raw))
	for _, limit := range []struct {
		author      string
		rows, bytes int64
	}{{author, 4096, 2 << 20}, {"", 65536, 64 << 20}} {
		var n, b, raw int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(128+length(author)+length(target)+length(request_id)),0) FROM repo_tombstones WHERE type='preemptive' AND (?='' OR author=?)`, limit.author, limit.author).Scan(&n, &b); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(sum(length(a.raw_event)),0) FROM repo_admission a JOIN (SELECT DISTINCT request_id FROM repo_tombstones WHERE type='preemptive' AND (?='' OR author=?)) t ON a.event_id=t.request_id`, limit.author, limit.author).Scan(&raw); err != nil {
			return err
		}
		if n+rows > limit.rows || b+raw+bytes > limit.bytes {
			return ErrLifecyclePreemptionBudget
		}
	}
	return nil
}

// WriteLifecycleIntent persists the signed request, gates, and visibility
// suppression atomically. No backend I/O may occur in this transaction.
func (s *SQLiteStore) WriteLifecycleIntent(ctx context.Context, a AdmissionRecord, author string, w LifecycleRequestWindows, targets []LifecycleTarget, effects LifecycleEffects) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkLifecyclePreemptionBudget(ctx, tx, a, author, targets); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO repo_admission (`+admissionFields+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID, a.Coordinate, a.Kind, a.Created, a.Raw, "intent", a.Disposition, a.Generation, a.Received, a.Origin, a.Source, a.Parents, a.Replacement); err != nil {
		return err
	}
	if err := writeLifecycleRequestWindows(ctx, tx, a.ID, author, w); err != nil {
		return err
	}
	for _, target := range targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_tombstones(type,author,target,request_id,cutoff,relay_scope,expires_at) VALUES(?,?,?,?,?,?,?)`,
			target.Type, author, target.Value, a.ID, target.Cutoff, target.Scope, w.RetainUntil); err != nil {
			return err
		}
	}
	if err := applyLifecycleSuppression(ctx, tx, a, effects); err != nil {
		return err
	}
	return tx.Commit()
}

func applyLifecycleSuppression(ctx context.Context, tx *sql.Tx, request AdmissionRecord, effects LifecycleEffects) error {
	if len(effects.Hold)+len(effects.Park) > 0 && effects.HoldingUntil <= request.Received {
		return errors.New("holding expiry must be after the lifecycle request receipt")
	}
	marker := "lifecycle:" + request.ID
	for _, move := range effects.Rehome {
		if move.From == "" || move.To == "" || move.From == move.To {
			return errors.New("invalid lifecycle rehome coordinates")
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES(?,?,?,FALSE,?)`, marker+":detach:"+move.ID, move.From, move.ID, request.Received); err != nil {
			return err
		}
		f, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) VALUES(?,?,?,TRUE,?)`, marker+":rehome:"+move.ID, move.To, move.ID, request.Received)
		if err != nil {
			return err
		}
		seq, err := f.LastInsertId()
		if err != nil {
			return err
		}
		r, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET coordinate=?,accepted_seq=? WHERE event_id=? AND coordinate=? AND visible=TRUE`, move.To, seq, move.ID, move.From)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return errors.New("lifecycle rehome source is no longer active")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET coordinate=?,accepted_seq=?,generation=COALESCE((SELECT generation FROM repo_lifecycle WHERE coordinate=?),0) WHERE event_id=? AND coordinate=? AND phase='active'`, move.To, seq, move.To, move.ID, move.From); err != nil {
			return err
		}
	}
	for _, id := range effects.RetainStates {
		if err := captureLifecyclePredecessor(ctx, tx, id, 1<<63-1); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=FALSE WHERE event_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='suppressed' WHERE event_id=? AND phase='active' AND kind=30618`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at) SELECT ?,coordinate,event_id,FALSE,? FROM repo_admission WHERE event_id=?`, marker+":archive-state:"+id, request.Received, id); err != nil {
			return err
		}
	}
	for _, id := range effects.Hold {
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed (transition_id,coordinate,event_id,visible,recorded_at)
 SELECT ?,coordinate,event_id,FALSE,? FROM repo_event_index WHERE event_id=? AND visible=TRUE ON CONFLICT(transition_id) DO NOTHING`, marker+":hold:"+id, request.Received, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=FALSE WHERE event_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE repo_admission SET phase='holding' WHERE event_id=? AND (phase IN ('active','held') OR (phase='intent' AND kind NOT IN (5,62)))`, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_holding(event_id,coordinate,reason,parked_at,expires_at)
 SELECT event_id,coordinate,?,?,? FROM repo_admission WHERE event_id=? AND phase='holding' ON CONFLICT(event_id) DO NOTHING`, marker, request.Received, effects.HoldingUntil, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM purgatory_events WHERE event_id=?`, id); err != nil {
			return err
		}
	}
	for _, park := range effects.Park {
		if park.Coordinate == "" || park.AnchorID == "" {
			return errors.New("cannot park without a coordinate and signed anchor")
		}
		r, err := tx.ExecContext(ctx, `INSERT INTO repo_holding(event_id,coordinate,reason,parked_at,expires_at,archive_path)
 SELECT event_id,coordinate,?,?,?,NULLIF(?,'') FROM repo_admission WHERE event_id=? AND coordinate=?
 ON CONFLICT(event_id) DO UPDATE SET archive_path=excluded.archive_path WHERE repo_holding.reason=excluded.reason AND repo_holding.coordinate=excluded.coordinate`,
			marker, request.Received, effects.HoldingUntil, park.ArchivePath, park.AnchorID, park.Coordinate)
		if err != nil {
			return err
		}
		if n, err := r.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return errors.New("lifecycle parking anchor missing or already held by another transition")
		}
		if park.AnnouncementRollback {
			if _, err := tx.ExecContext(ctx, `UPDATE repo_holding SET reason=? WHERE event_id=? AND reason=?`, marker+":announcement-rollback", park.AnchorID, marker); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at)
 SELECT ?||event_id,coordinate,event_id,FALSE,? FROM repo_event_index WHERE coordinate=? AND visible=TRUE
 AND NOT EXISTS (SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND visibility<>'active')`, marker+":park:"+park.Coordinate+":", request.Received, park.Coordinate, park.Coordinate); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_lifecycle(coordinate,generation,visibility,disposition,revival_cutoff)
	SELECT ?,1,'parked','',MAX(?,created_at) FROM repo_admission WHERE event_id=?
	ON CONFLICT(coordinate) DO UPDATE SET visibility='parked',generation=generation+1,
	revival_cutoff=MAX(COALESCE(repo_lifecycle.revival_cutoff,excluded.revival_cutoff),excluded.revival_cutoff)`, park.Coordinate, request.Created, park.AnchorID); err != nil {
			return err
		}
	}
	return nil
}

// LifecycleCandidate carries the immutable event identity used for admission
// gating. Address is the wire replacement key, not a hosted coordinate.
type LifecycleCandidate struct {
	Author, ID, Address string
	Created             int64
	Kind                int
}

const lifecycleGateSQL = `SELECT gate.request_id
 FROM repo_tombstones gate JOIN repo_tombstones life
 ON life.type='request-retain' AND life.request_id=gate.request_id AND life.author=gate.author AND life.target=gate.request_id
 JOIN repo_admission a ON a.event_id=gate.request_id AND a.phase IN ('active','intent')
 WHERE gate.author=? AND gate.expires_at>? AND gate.request_id<>? AND
 ((gate.type IN ('event','preemptive') AND gate.target=? AND ? NOT IN (5,62))
  OR (gate.type='address' AND gate.target=? AND gate.cutoff>=?)
  OR (gate.type='author' AND gate.target=?))
 ORDER BY life.cutoff DESC,a.received_at,gate.request_id LIMIT 1`

// LifecycleGate reports a matching live gate without extending its lifetime.
// UseLifecycleGate repeats the lookup in the immediate transaction to credit it.
func (s *SQLiteStore) LifecycleGate(ctx context.Context, c LifecycleCandidate, now int64) (string, error) {
	var requestID string
	err := s.db.QueryRowContext(ctx, lifecycleGateSQL, c.Author, now, c.ID, c.ID, c.Kind, c.Address, c.Created, c.Author).Scan(&requestID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return requestID, err
}

// UseLifecycleGate deterministically credits only one sufficient request and
// saves the renewed deadlines before the caller reports a protocol refusal.
// Callers must not invoke it in disrespector mode, and must restore the served
// copy through the admission writer if the request was previously unserved.
func (s *SQLiteStore) UseLifecycleGate(ctx context.Context, c LifecycleCandidate, now int64, used LifecycleRequestWindows) (requestID string, err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, lifecycleGateSQL, c.Author, now, c.ID, c.ID, c.Kind, c.Address, c.Created, c.Author).Scan(&requestID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var wasUnserved bool
	if err := tx.QueryRowContext(ctx, `SELECT expires_at<=? FROM repo_tombstones WHERE request_id=? AND author=? AND type='request-serve'`, now, requestID, c.Author).Scan(&wasUnserved); err != nil {
		return "", err
	}
	if err := renewLifecycleWindow(ctx, tx, requestID, c.Author, used); err != nil {
		return "", err
	}
	if wasUnserved {
		if _, err := tx.ExecContext(ctx, `UPDATE repo_event_index SET visible=TRUE WHERE event_id=?`, requestID); err != nil {
			return "", err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO repo_feed(transition_id,coordinate,event_id,visible,recorded_at)
 SELECT ?,coordinate,event_id,TRUE,? FROM repo_admission WHERE event_id=? AND phase='active' ON CONFLICT(transition_id) DO NOTHING`, "lifecycle-request-visible:"+requestID+":"+strconv.FormatInt(now, 10), now, requestID); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return requestID, nil
}

// MarkLifecycleUsed credits successful journaled target retirement. A replay
// with the original timestamps cannot shorten a later admission renewal.
func (s *SQLiteStore) MarkLifecycleUsed(ctx context.Context, requestID, author string, used LifecycleRequestWindows) (err error) {
	defer func() { err = retryableAdmissionStorage(err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := renewLifecycleWindow(ctx, tx, requestID, author, used); err != nil {
		return err
	}
	return tx.Commit()
}

func renewLifecycleWindow(ctx context.Context, tx *sql.Tx, requestID, author string, used LifecycleRequestWindows) error {
	used.Used = true
	if err := writeLifecycleRequestWindows(ctx, tx, requestID, author, used); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE repo_tombstones SET expires_at=MAX(expires_at,?) WHERE author=? AND request_id=? AND type IN ('event','preemptive','address','author')`, used.RetainUntil, author, requestID)
	return err
}

// IsCoordinateParked reports explicit parking (including policy parking), not
// whether an unknown or pending coordinate can be served. Mirroring must still
// require a hosted, visible target and recheck under its placement gate.
func (s *SQLiteStore) IsCoordinateParked(ctx context.Context, coordinate string) (bool, error) {
	var parked bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM repo_lifecycle WHERE coordinate=? AND visibility='parked')`, coordinate).Scan(&parked)
	return parked, err
}
