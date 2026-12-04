package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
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
	filter := ""
	if s.omitNixDelivery {
		filter = " AND r.backend<>'nix'"
	}
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT o.run_id,o.transition_revision,o.destination,r.coordinate,r."commit",o.payload,o.attempts
 FROM ci_outbox o JOIN ci_runs r ON r.run_id=o.run_id
 WHERE r.coordinator_pubkey=$1 AND o.acknowledged_at IS NULL AND o.next_attempt_at<=DB_NOW`+filter+`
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
	err := db.QueryRowContext(ctx, s.statusGenerationQuery(`SELECT r.revision=o.transition_revision AND NOT EXISTS (
 SELECT 1 FROM ci_outbox newer JOIN ci_runs n ON n.run_id=newer.run_id
 WHERE newer.destination=o.destination AND n.coordinator_pubkey=r.coordinator_pubkey
 AND (STATUS_GENERATION_N>STATUS_GENERATION_R OR (STATUS_GENERATION_N=STATUS_GENERATION_R AND n.run_id>r.run_id)))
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

func (s *ParityCILedger) statusGenerationQuery(q string) string {
	expr := func(alias string) string {
		if s.claims.sqlite {
			return "COALESCE(CASE WHEN json_valid(" + alias + ".binding_doc) THEN CAST(json_extract(" + alias + ".binding_doc,char(36)||'.status_generation') AS INTEGER) END," + alias + ".queued_at)"
		}
		return "COALESCE(CAST(NULLIF(" + alias + ".binding_doc,'')::jsonb->>'status_generation' AS BIGINT)," + alias + ".queued_at)"
	}
	return s.claims.query(strings.NewReplacer("STATUS_GENERATION_N", expr("n"), "STATUS_GENERATION_R", expr("r")).Replace(q))
}

// A per-coordinate/commit counter is shared by all status contexts at that
// target. State revisions order one attempt; this orders different attempts.
func (s *ParityCILedger) bindStatusGeneration(ctx context.Context, tx *sql.Tx, run ParityCIRun) (string, error) {
	if s.claims.sqlite {
		if _, err := tx.ExecContext(ctx, `UPDATE ci_runs SET revision=revision WHERE 1=0`); err != nil {
			return "", err
		}
	} else {
		key, _ := json.Marshal([]string{s.coordinator, run.Coordinate, run.Commit})
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "ci-status-generation:"+string(key)); err != nil {
			return "", err
		}
	}
	var generation int64
	if err := tx.QueryRowContext(ctx, s.statusGenerationQuery(`SELECT COALESCE(MAX(STATUS_GENERATION_R),0)+1
 FROM ci_runs r WHERE coordinator_pubkey=$1 AND coordinate=$2 AND "commit"=$3`), s.coordinator, run.Coordinate, run.Commit).Scan(&generation); err != nil {
		return "", err
	}
	doc := map[string]json.RawMessage{"schema_version": json.RawMessage("1")}
	if run.Binding != "" {
		if err := json.Unmarshal([]byte(run.Binding), &doc); err != nil || doc == nil {
			return "", errors.New("invalid CI binding document")
		}
	}
	doc["status_generation"], _ = json.Marshal(generation)
	raw, err := json.Marshal(doc)
	return string(raw), err
}
