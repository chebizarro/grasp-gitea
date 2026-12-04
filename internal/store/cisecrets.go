// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"errors"
)

type CISecretOperation struct {
	Name, KeyID string
	Ciphertext  []byte
	Remove      bool
}

type CISecretReceipt struct {
	Coordinate, EventID, Author, AdvertisementID string
	CreatedAt                                    int64 // UTC milliseconds
}

// ApplySecretFrontier commits all independently newer operations from an
// already authorized, authenticated secret update. Only encrypted values and
// remove markers cross this boundary. Sorted mutations avoid deadlocks between
// concurrent updates to overlapping names in Postgres.
func (s *ParityCILedger) ApplySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation) (int, error) {
	if receipt.Coordinate == "" || receipt.EventID == "" || receipt.Author == "" || receipt.AdvertisementID == "" || receipt.CreatedAt < 0 || len(operations) == 0 || len(operations) > 100 {
		return 0, errors.New("invalid CI secret receipt")
	}
	previous := ""
	for _, op := range operations {
		if op.Name <= previous || (op.Remove && (op.KeyID != "" || len(op.Ciphertext) != 0)) || (!op.Remove && (op.KeyID == "" || len(op.Ciphertext) == 0)) {
			return 0, errors.New("invalid CI secret operation")
		}
		previous = op.Name
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	applied := 0
	for _, op := range operations {
		var ct, keyID any
		if !op.Remove {
			ct, keyID = op.Ciphertext, op.KeyID
		}
		result, err := tx.ExecContext(ctx, c.query(`INSERT INTO ci_secret_frontier (coordinate,name,ciphertext,removed,key_id,author,created_at,event_id,advertisement_id)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		 ON CONFLICT (coordinate,name) DO UPDATE SET ciphertext=excluded.ciphertext,removed=excluded.removed,key_id=excluded.key_id,
		 author=excluded.author,created_at=excluded.created_at,event_id=excluded.event_id,advertisement_id=excluded.advertisement_id
		 WHERE excluded.created_at>ci_secret_frontier.created_at OR (excluded.created_at=ci_secret_frontier.created_at AND excluded.event_id<ci_secret_frontier.event_id)`),
			receipt.Coordinate, op.Name, ct, op.Remove, keyID, receipt.Author, receipt.CreatedAt, receipt.EventID, receipt.AdvertisementID)
		changed, err := ciChanged(result, err)
		if err != nil {
			return 0, err
		}
		if changed {
			applied++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return applied, nil
}
