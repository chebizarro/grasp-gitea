// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// RelayDelivery is one persisted record for one required destination. Relay
// resend can be concurrent after a driver failure; it carries the same bytes.
type RelayDelivery struct {
	ParityCIPublish
	Attempts int64
}

// QueueRelayPublications records stand-alone signed advertisements and
// repository status updates. Replaying an identical publication is a no-op.
func (s *ParityCILedger) QueueRelayPublications(ctx context.Context, publications []ParityCIPublish) error {
	tx, err := s.claims.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, p := range publications {
		if p.EventID == "" || p.Destination == "" || len(p.Payload) == 0 {
			return errors.New("incomplete CI publication")
		}
		_, err := tx.ExecContext(ctx, s.claims.query(`INSERT INTO ci_outbox (event_id,destination,payload,next_attempt_at) VALUES ($1,$2,$3,DB_NOW) ON CONFLICT DO NOTHING`), p.EventID, p.Destination, p.Payload)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Nix-only wire kinds are intrinsically classified. Common CI publications
// identify their backend through the stable run tag and durable run record.
func (s *ParityCILedger) nixRelayDeliveryFilter() string {
	if !s.omitNixDelivery {
		return ""
	}
	if s.claims.sqlite {
		return ` AND NOT (json_extract(CAST(payload AS TEXT),char(36)||'.kind') IN (9845,9847,9849) OR EXISTS(SELECT 1 FROM ci_runs r,json_each(CAST(ci_outbox.payload AS TEXT),char(36)||'.tags') t WHERE r.backend='nix' AND ((json_extract(t.value,char(36)||'[0]') IN ('r','d') AND json_extract(t.value,char(36)||'[1]')=r.run_id) OR (json_extract(t.value,char(36)||'[0]')='q' AND json_extract(t.value,char(36)||'[1]')='39842:'||r.coordinator_pubkey||':'||r.run_id))))`
	}
	return ` AND NOT (CAST(convert_from(payload,'UTF8')::jsonb->>'kind' AS INTEGER) IN (9845,9847,9849) OR EXISTS(SELECT 1 FROM ci_runs r CROSS JOIN LATERAL jsonb_array_elements(convert_from(ci_outbox.payload,'UTF8')::jsonb->'tags') AS t(tag) WHERE r.backend='nix' AND ((tag->>0 IN ('r','d') AND tag->>1=r.run_id) OR (tag->>0='q' AND tag->>1='39842:'||r.coordinator_pubkey||':'||r.run_id))))`
}

// DueRelayDeliveries reads from the shared CI ledger, whose coordinator and
// publisher identities are deployment-bound. It never regenerates payloads.
func (s *ParityCILedger) DueRelayDeliveries(ctx context.Context, limit int) ([]RelayDelivery, error) {
	if limit <= 0 || limit > 128 {
		return nil, errors.New("CI delivery batch must be between 1 and 128")
	}
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT event_id,destination,payload,attempts FROM ci_outbox WHERE event_id IS NOT NULL AND acknowledged_at IS NULL AND (error_code IS NULL OR error_code<>'relay_policy_refused') AND next_attempt_at<=DB_NOW`+s.nixRelayDeliveryFilter()+` ORDER BY next_attempt_at,event_id,destination LIMIT $1`), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]RelayDelivery, 0, limit)
	for rows.Next() {
		var d RelayDelivery
		if err := rows.Scan(&d.EventID, &d.Destination, &d.Payload, &d.Attempts); err != nil {
			return nil, err
		}
		result = append(result, d)
	}
	return result, rows.Err()
}

// NextRelayDelivery returns the next durable wake time, independent of any
// WebSocket connection lifetime.
func (s *ParityCILedger) NextRelayDelivery(ctx context.Context) (time.Time, bool, error) {
	var ms sql.NullInt64
	err := s.claims.db.QueryRowContext(ctx, `SELECT MIN(next_attempt_at) FROM ci_outbox WHERE event_id IS NOT NULL AND acknowledged_at IS NULL AND (error_code IS NULL OR error_code<>'relay_policy_refused')`+s.nixRelayDeliveryFilter()).Scan(&ms)
	if err != nil || !ms.Valid {
		return time.Time{}, false, err
	}
	return time.UnixMilli(ms.Int64), true, nil
}

// AckRelayDelivery is called only on a positive exact-event relay OK. An ACK
// wins a racing failed-send receipt for the same immutable delivery.
func (s *ParityCILedger) AckRelayDelivery(ctx context.Context, d RelayDelivery) (bool, error) {
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET acknowledged_at=DB_NOW,attempts=attempts+1,error_code=NULL WHERE event_id=$1 AND destination=$2 AND acknowledged_at IS NULL`), d.EventID, d.Destination))
}

func (s *ParityCILedger) RescheduleRelayDelivery(ctx context.Context, d RelayDelivery, delay time.Duration) (bool, error) {
	if delay.Milliseconds() <= 0 {
		return false, errors.New("positive CI retry delay required")
	}
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET next_attempt_at=DB_NOW+$1,attempts=attempts+1,error_code='relay_not_acknowledged' WHERE event_id=$2 AND destination=$3 AND attempts=$4 AND acknowledged_at IS NULL`), delay.Milliseconds(), d.EventID, d.Destination, d.Attempts))
}

// ParkRelayDelivery preserves the signed payload and leaves the delivery
// unacknowledged. A later exact positive OK can still win a racing refusal.
func (s *ParityCILedger) ParkRelayDelivery(ctx context.Context, d RelayDelivery) (bool, error) {
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET attempts=attempts+1,error_code='relay_policy_refused'
 WHERE event_id=$1 AND destination=$2 AND attempts=$3 AND acknowledged_at IS NULL`), d.EventID, d.Destination, d.Attempts))
}

// CooldownRelayDestination applies a relay's rate limit to all its remaining
// deliveries, without treating refusal as acknowledgement or changing bytes.
func (s *ParityCILedger) CooldownRelayDestination(ctx context.Context, destination string, delay time.Duration) error {
	c := s.claims
	_, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_outbox SET next_attempt_at=DB_NOW+$1,error_code='relay_rate_limited'
 WHERE destination=$2 AND event_id IS NOT NULL AND acknowledged_at IS NULL
 AND (error_code IS NULL OR error_code<>'relay_policy_refused') AND next_attempt_at<DB_NOW+$1`), delay.Milliseconds(), destination)
	return err
}
