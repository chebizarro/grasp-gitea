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
var ErrCIBoundScope = errors.New("CI secret scope requires sealing")

func (s *ParityCILedger) ApplySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation) (int, error) {
	return s.applySecretFrontier(ctx, receipt, operations, false)
}

func (s *ParityCILedger) ApplyOrdinarySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation) (int, error) {
	return s.applySecretFrontier(ctx, receipt, operations, true)
}

func (s *ParityCILedger) applySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation, ordinary bool) (int, error) {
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
	if c.sqlite {
		// Enter the SQLite writer transaction before reading the binding.
		if _, err := tx.ExecContext(ctx, `UPDATE ci_secret_frontier SET removed=removed WHERE 1=0`); err != nil {
			return 0, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "parity-ci-secret:"+receipt.Coordinate); err != nil {
			return 0, err
		}
	}
	if ordinary {
		var bound bool
		if err := tx.QueryRowContext(ctx, c.query(`SELECT EXISTS(SELECT 1 FROM ci_secret_frontier WHERE coordinate=$1 AND name='WORKFLOW_SECRETS_DECRYPTION_BUNKER' AND NOT removed)`), receipt.Coordinate).Scan(&bound); err != nil {
			return 0, err
		}
		if bound {
			return 0, ErrCIBoundScope
		}
		for _, op := range operations {
			if op.Name == "WORKFLOW_SECRETS_DECRYPTION_BUNKER" {
				return 0, ErrCIBoundScope
			}
		}
	}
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

type CISecretValue struct {
	CISecretReceipt
	CISecretOperation
}

func (s *ParityCILedger) SecretFrontier(ctx context.Context, coordinate string) ([]CISecretValue, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT name,ciphertext,removed,COALESCE(key_id,''),author,created_at,event_id,advertisement_id
 FROM ci_secret_frontier WHERE coordinate=$1`), coordinate)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var values []CISecretValue
	for rows.Next() {
		v := CISecretValue{CISecretReceipt: CISecretReceipt{Coordinate: coordinate}}
		if err := rows.Scan(&v.Name, &v.Ciphertext, &v.Remove, &v.KeyID, &v.Author, &v.CreatedAt, &v.EventID, &v.AdvertisementID); err != nil {
			return nil, err
		}
		values = append(values, v)
	}
	return values, rows.Err()
}
