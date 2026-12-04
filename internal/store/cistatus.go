package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"
)

type CIStatusDelivery struct {
	RunID, Destination, Coordinate, Commit string
	Revision, Attempts                     int64
	Payload                                []byte
}

func (s *ParityCILedger) QueueCIStatus(ctx context.Context, run string, revision int64, destination string, payload []byte) (bool, error) {
	if destination == "" || len(payload) == 0 {
		return false, errors.New("invalid CI status payload")
	}
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`INSERT INTO ci_outbox(run_id,transition_revision,destination,payload,next_attempt_at)
 SELECT run_id,revision,$1,$2,DB_NOW FROM ci_runs WHERE run_id=$3 AND coordinator_pubkey=$4 AND revision=$5
 ON CONFLICT DO NOTHING`), destination, payload, run, s.coordinator, revision))
}

func (s *ParityCILedger) DueCIStatuses(ctx context.Context, limit int) ([]CIStatusDelivery, error) {
	if limit <= 0 || limit > 128 {
		return nil, errors.New("invalid CI status batch size")
	}
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT o.run_id,o.transition_revision,o.destination,r.coordinate,r."commit",o.payload,o.attempts
 FROM ci_outbox o JOIN ci_runs r ON r.run_id=o.run_id
 WHERE r.coordinator_pubkey=$1 AND o.acknowledged_at IS NULL AND o.next_attempt_at<=DB_NOW
 ORDER BY o.next_attempt_at,o.run_id,o.transition_revision LIMIT $2`), s.coordinator, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []CIStatusDelivery
	for rows.Next() {
		var d CIStatusDelivery
		if err := rows.Scan(&d.RunID, &d.Revision, &d.Destination, &d.Coordinate, &d.Commit, &d.Payload, &d.Attempts); err != nil {
			return nil, err
		}
		result = append(result, d)
	}
	return result, rows.Err()
}

var singleCIStatusWriter sync.Mutex

// DeliverCIStatus serializes same-destination deliveries and checks current
// revision and newer attempts immediately before invoking the Gitea writer.
// This holds no database transaction across HTTP.
func (s *ParityCILedger) DeliverCIStatus(ctx context.Context, d CIStatusDelivery, retry time.Duration, send func(context.Context) error) error {
	c := s.claims
	if c.sqlite {
		singleCIStatusWriter.Lock()
		defer singleCIStatusWriter.Unlock()
		return s.deliverCIStatus(ctx, c.db, d, retry, send)
	}
	conn, err := c.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	key := "parity-ci-status:" + d.Destination
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended($1,0))`, key); err != nil {
		return err
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended($1,0))`, key)
	}()
	return s.deliverCIStatus(ctx, conn, d, retry, send)
}

type ciStatusSQL interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *ParityCILedger) deliverCIStatus(ctx context.Context, db ciStatusSQL, d CIStatusDelivery, retry time.Duration, send func(context.Context) error) error {
	c := s.claims
	var latest bool
	err := db.QueryRowContext(ctx, c.query(`SELECT r.revision=o.transition_revision AND NOT EXISTS (
 SELECT 1 FROM ci_outbox newer JOIN ci_runs n ON n.run_id=newer.run_id
 WHERE newer.destination=o.destination AND n.coordinator_pubkey=r.coordinator_pubkey
 AND (n.queued_at>r.queued_at OR (n.queued_at=r.queued_at AND n.run_id>r.run_id)))
 FROM ci_outbox o JOIN ci_runs r ON r.run_id=o.run_id
 WHERE o.run_id=$1 AND o.transition_revision=$2 AND o.destination=$3 AND o.acknowledged_at IS NULL AND r.coordinator_pubkey=$4`),
		d.RunID, d.Revision, d.Destination, s.coordinator).Scan(&latest)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	code := ""
	if !latest {
		code = "superseded"
	} else if err := send(ctx); err != nil {
		_, dbErr := db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET next_attempt_at=DB_NOW+$1,attempts=attempts+1,error_code='gitea_delivery_failed'
  WHERE run_id=$2 AND transition_revision=$3 AND destination=$4 AND acknowledged_at IS NULL`), retry.Milliseconds(), d.RunID, d.Revision, d.Destination)
		return dbErr
	}
	_, err = db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET acknowledged_at=DB_NOW,attempts=attempts+1,error_code=NULLIF($1,'')
 WHERE run_id=$2 AND transition_revision=$3 AND destination=$4 AND acknowledged_at IS NULL`), code, d.RunID, d.Revision, d.Destination)
	return err
}

func (s *ParityCILedger) insertCITransitionStatus(ctx context.Context, tx *sql.Tx, run string, revision int64, status *CIStatusIntent) error {
	if status == nil {
		return nil
	}
	if status.Destination == "" || len(status.Payload) == 0 {
		return errors.New("invalid CI transition status")
	}
	_, err := tx.ExecContext(ctx, s.claims.query(`INSERT INTO ci_outbox(run_id,transition_revision,destination,payload,next_attempt_at)VALUES($1,$2,$3,$4,DB_NOW)`),
		run, revision, status.Destination, status.Payload)
	return err
}
