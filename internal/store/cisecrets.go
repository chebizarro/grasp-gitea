// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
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
	return s.applySecretFrontier(ctx, receipt, operations, false, nil, nil)
}

func (s *ParityCILedger) ApplyOrdinarySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation) (int, error) {
	return s.applySecretFrontier(ctx, receipt, operations, true, nil, nil)
}

// ErrCISecretFrontierChanged means a concurrent update won the writer slot
// after this update prepared its encrypted values from a snapshot.
var ErrCISecretFrontierChanged = errors.New("CI secret frontier changed")

// ApplySealedSecretFrontier compares the exact snapshot used for preparation
// and atomically commits the new operations and ciphertext-only rewrites.
// Rewrites retain the original ordering and inventory receipts.
func (s *ParityCILedger) ApplySealedSecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation, snapshot []CISecretValue, rewrites []CISecretOperation) (int, error) {
	if snapshot == nil {
		snapshot = []CISecretValue{}
	}
	return s.applySecretFrontier(ctx, receipt, operations, false, snapshot, rewrites)
}

func (s *ParityCILedger) applySecretFrontier(ctx context.Context, receipt CISecretReceipt, operations []CISecretOperation, ordinary bool, snapshot []CISecretValue, rewrites []CISecretOperation) (int, error) {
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
	// SQLiteStore uses sqliteStoreDSN's immediate transaction mode.
	if err := s.lockSecretScope(ctx, tx, receipt.Coordinate); err != nil {
		return 0, err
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
	if snapshot != nil {
		current, err := s.readSecretFrontier(ctx, tx, receipt.Coordinate)
		if err != nil {
			return 0, err
		}
		if !slices.EqualFunc(snapshot, current, func(a, b CISecretValue) bool {
			return a.CISecretReceipt == b.CISecretReceipt && a.Name == b.Name && a.Remove == b.Remove &&
				a.KeyID == b.KeyID && bytes.Equal(a.Ciphertext, b.Ciphertext)
		}) {
			return 0, ErrCISecretFrontierChanged
		}
	}
	for _, op := range rewrites {
		if op.Remove || op.KeyID == "" || len(op.Ciphertext) == 0 {
			return 0, errors.New("invalid CI secret rewrite")
		}
		result, err := tx.ExecContext(ctx, c.query(`UPDATE ci_secret_frontier SET key_id=$1,ciphertext=$2 WHERE coordinate=$3 AND name=$4 AND NOT removed`),
			op.KeyID, op.Ciphertext, receipt.Coordinate, op.Name)
		changed, err := ciChanged(result, err)
		if err != nil {
			return 0, err
		}
		if !changed {
			return 0, ErrCISecretFrontierChanged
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
	if c.sqlite && (len(rewrites) > 0 || slices.ContainsFunc(operations, func(op CISecretOperation) bool { return op.Name == "WORKFLOW_SECRETS_DECRYPTION_BUNKER" && !op.Remove })) {
		// Once committed, scrub superseded WAL frames. This cannot sanitize
		// snapshots/backups, and a busy reader can prevent truncation.
		if err := s.ScrubCISecretWAL(context.WithoutCancel(ctx)); err != nil {
			return applied, err
		}
	}
	return applied, nil
}

type CISecretValue struct {
	CISecretReceipt
	CISecretOperation
}

func (s *ParityCILedger) SecretFrontier(ctx context.Context, coordinate string) ([]CISecretValue, error) {
	return s.readSecretFrontier(ctx, s.claims.db, coordinate)
}

func (s *ParityCILedger) readSecretFrontier(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, coordinate string) ([]CISecretValue, error) {
	rows, err := q.QueryContext(ctx, s.claims.query(`SELECT name,ciphertext,removed,COALESCE(key_id,''),author,created_at,event_id,advertisement_id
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
	slices.SortFunc(values, func(a, b CISecretValue) int { return strings.Compare(a.Name, b.Name) })
	return values, rows.Err()
}

func (s *ParityCILedger) lockSecretScope(ctx context.Context, tx *sql.Tx, coordinate string) error {
	if s.claims.sqlite {
		return nil
	} // BEGIN IMMEDIATE already owns the writer slot.
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "parity-ci-secret:"+coordinate)
	return err
}

// CISecretRevision fingerprints the ordered encrypted rows, never plaintext.
// Including the stored representation detects reseals that preserve receipts.
func CISecretRevision(rows []CISecretValue) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	for _, row := range rows {
		_ = enc.Encode(row)
	}
	return hex.EncodeToString(h.Sum(nil))
}

var ErrCINixStaleGrant = errors.New("stale unsent CI secret grant invalidated")
var ErrCINixSecretSendDenied = errors.New("CI secret grant has no current publication authority")

// PublishNixSecretGrant fences the actual bounded relay send against scope
// commits. A durable intent precedes I/O: a crash or an ambiguous ACK must
// not turn a possibly delivered allocation into a fresh executable attempt.
func (s *ParityCILedger) nixSecretGrant(ctx context.Context, lease ParityCILease, allocation, token string, intent bool, send func() error) error {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, true)
	if err != nil {
		return err
	}
	if !ok {
		return ErrCINixSecretSendDenied
	}
	var coordinate, revision, job, firstToken string
	var firstFence int64
	var possiblySent int
	var acknowledged bool
	err = tx.QueryRowContext(ctx, c.query(`SELECT r.coordinate,g.revision,a.job_id,g.possibly_sent,g.first_token,g.first_fence,a.acknowledged_at IS NOT NULL
 FROM ci_nix_secret_grants g JOIN ci_allocations a ON a.allocation_id=g.allocation_id
 JOIN ci_runs r ON r.run_id=a.run_id
 WHERE g.allocation_id=$1 AND a.run_id=$2 AND a.accepted_result_id IS NULL AND a.cancellation_state='none'`), allocation, lease.RunID).Scan(&coordinate, &revision, &job, &possiblySent, &firstToken, &firstFence, &acknowledged)
	if errors.Is(err, sql.ErrNoRows) || acknowledged {
		return ErrCINixSecretSendDenied
	}
	if err != nil {
		return err
	}
	if err = s.lockSecretScope(ctx, tx, coordinate); err != nil {
		return err
	}
	rows, err := s.readSecretFrontier(ctx, tx, coordinate)
	if err != nil {
		return err
	}
	ours := token != "" && firstToken == token && firstFence == lease.Fence
	if revision != CISecretRevision(rows) {
		if possiblySent != 0 && !ours {
			return ErrCINixSecretSendDenied
		}
		if _, err = tx.ExecContext(ctx, c.query(`DELETE FROM ci_nix_secret_grants WHERE allocation_id=$1`), allocation); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, c.query(`DELETE FROM ci_allocations WHERE allocation_id=$1`), allocation); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, c.query(`DELETE FROM ci_groups WHERE run_id=$1 AND job_id=$2`), lease.RunID, job); err != nil {
			return err
		}
		ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state='pending' WHERE run_id=$1 AND job_id=$2 AND state='allocated'`), lease.RunID, job))
		if err != nil {
			return err
		}
		if !ok {
			return ErrCINixSecretSendDenied
		}
		if err = tx.Commit(); err != nil {
			return err
		}
		return ErrCINixStaleGrant
	}
	if intent {
		if firstToken != "" && firstFence == lease.Fence {
			return ErrCINixSecretSendDenied
		}
		if possiblySent != 0 {
			return nil
		}
		if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_nix_secret_grants SET possibly_sent=1,first_token=$2,first_fence=$3 WHERE allocation_id=$1`), allocation, token, lease.Fence); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if send == nil {
		return nil
	}
	return send() // Scope lock remains held until the bounded send returns.
}

func (s *ParityCILedger) CheckNixSecretGrant(ctx context.Context, lease ParityCILease, allocation string) error {
	return s.nixSecretGrant(ctx, lease, allocation, "", false, nil)
}

func (s *ParityCILedger) PublishNixSecretGrant(ctx context.Context, lease ParityCILease, allocation string, send func() error) error {
	token := rand.Text()
	if err := s.nixSecretGrant(ctx, lease, allocation, token, true, nil); err != nil {
		return err
	}
	attempted := false
	err := s.nixSecretGrant(ctx, lease, allocation, token, false, func() error {
		attempted = true
		return send()
	})
	// Only the owner of this launch token can prove it did not enter the
	// wire callback. A dead process leaves the conservative durable intent.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	c := s.claims
	if attempted {
		_, _ = c.db.ExecContext(cleanup, c.query(`UPDATE ci_nix_secret_grants SET first_token='',first_fence=0 WHERE allocation_id=$1 AND first_token=$2`), allocation, token)
	} else {
		tx, beginErr := c.db.BeginTx(cleanup, nil)
		if beginErr == nil {
			defer tx.Rollback()
			if owned, _ := s.lockNixRun(cleanup, tx, lease, true); owned {
				if _, clearErr := tx.ExecContext(cleanup, c.query(`UPDATE ci_nix_secret_grants SET possibly_sent=0,first_token='',first_fence=0 WHERE allocation_id=$1 AND first_token=$2`), allocation, token); clearErr == nil {
					_ = tx.Commit()
				}
			}
		}
	}
	return err
}

func (s *ParityCILedger) MarkNixSecretStartupFailure(ctx context.Context, lease ParityCILease) error {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, true)
	if err != nil {
		return err
	}
	if !ok {
		return ErrCINixSecretSendDenied
	}
	set := `json_set(binding_doc,char(36)||'.nix_secret_startup_failure',json('true'))`
	if !c.sqlite {
		set = `jsonb_set(binding_doc::jsonb,'{nix_secret_startup_failure}','true'::jsonb)::text`
	}
	if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=`+set+` WHERE run_id=$1`), lease.RunID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *ParityCILedger) ScrubCISecretWAL(ctx context.Context) error {
	if !s.claims.sqlite {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var busy, frames, copied int
	if err := s.claims.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &frames, &copied); err != nil || busy != 0 {
		return errors.New("CI secret SQLite WAL truncation incomplete")
	}
	return nil
}
