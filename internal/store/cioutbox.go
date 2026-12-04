// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"errors"
	"time"
)

// RelayDelivery is one persisted record for one required destination. Relay
// resend can be concurrent after a driver failure; it carries the same bytes.
type RelayDelivery struct {
	ParityCIPublish
	Attempts int64
}

// DueRelayDeliveries reads from the shared CI ledger, whose coordinator and
// publisher identities are deployment-bound. It never regenerates payloads.
func (s *ParityCILedger) DueRelayDeliveries(ctx context.Context, limit int) ([]RelayDelivery, error) {
	if limit <= 0 || limit > 128 {
		return nil, errors.New("CI delivery batch must be between 1 and 128")
	}
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT event_id,destination,payload,attempts FROM ci_outbox WHERE event_id IS NOT NULL AND acknowledged_at IS NULL AND next_attempt_at<=DB_NOW ORDER BY next_attempt_at,event_id,destination LIMIT $1`), limit)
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
