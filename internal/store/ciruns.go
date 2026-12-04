// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ParityCILedger scopes all mutations to one coordinator. Legacy rows use the
// empty coordinator key and are not visible to this ledger.
type ParityCILedger struct {
	claims      *CIClaims
	coordinator string
}

func (s *SQLiteStore) ParityCILedger(coordinator string) (*ParityCILedger, error) {
	return newParityCILedger(s.CIClaims(), coordinator)
}
func (s *PostgresStore) ParityCILedger(coordinator string) (*ParityCILedger, error) {
	return newParityCILedger(s.CIClaims(), coordinator)
}
func newParityCILedger(claims *CIClaims, coordinator string) (*ParityCILedger, error) {
	if coordinator == "" {
		return nil, errors.New("parity ledger requires a coordinator identity")
	}
	return &ParityCILedger{claims: claims, coordinator: coordinator}, nil
}

type ParityCIRun struct {
	RunID, ClaimKey, Coordinate, TriggerID, Commit, WorkflowPath, WorkflowSHA256 string
	Family, Backend, Binding, Plan                                               string
}

type ParityCIRunSnapshot struct {
	ParityCIRun
	State           string
	Revision, Fence int64
}

func (s *ParityCILedger) Run(ctx context.Context, runID string) (ParityCIRunSnapshot, bool, error) {
	c := s.claims
	var r ParityCIRunSnapshot
	r.RunID = runID
	err := c.db.QueryRowContext(ctx, c.query(`SELECT claim_key,coordinate,trigger_id,"commit",workflow_path,workflow_sha256,family,backend,binding_doc,plan_doc,state,revision,fence
	FROM ci_runs WHERE run_id=$1 AND coordinator_pubkey=$2`), runID, s.coordinator).Scan(&r.ClaimKey, &r.Coordinate, &r.TriggerID, &r.Commit, &r.WorkflowPath, &r.WorkflowSHA256, &r.Family, &r.Backend, &r.Binding, &r.Plan, &r.State, &r.Revision, &r.Fence)
	if errors.Is(err, sql.ErrNoRows) {
		return ParityCIRunSnapshot{}, false, nil
	}
	return r, err == nil, err
}

type ParityCILease struct {
	RunID           string
	Revision, Fence int64
}

type ParityCIPublish struct {
	EventID, Destination string
	Payload              []byte
}

// Queue deduplicates logical admission and commits any initial publications
// alongside the run. All payloads must be built before entering the store.
func (s *ParityCILedger) Queue(ctx context.Context, run ParityCIRun, publish []ParityCIPublish) (bool, error) {
	return s.QueueWithStatus(ctx, run, publish, nil)
}

type CIStatusIntent struct {
	Destination string
	Payload     []byte
}

func (s *ParityCILedger) QueueWithStatus(ctx context.Context, run ParityCIRun, publish []ParityCIPublish, status *CIStatusIntent) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	inserted, err := ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_runs
	 (run_id,claim_key,coordinator_pubkey,coordinate,trigger_id,"commit",workflow_path,workflow_sha256,family,backend,state,binding_doc,plan_doc,queued_at)
	 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued',$11,$12,DB_NOW) ON CONFLICT DO NOTHING`),
		run.RunID, run.ClaimKey, s.coordinator, run.Coordinate, run.TriggerID, run.Commit, run.WorkflowPath, run.WorkflowSHA256, run.Family, run.Backend, run.Binding, run.Plan))
	if err != nil || !inserted {
		return false, err
	}
	if err := s.insertPublications(ctx, tx, publish); err != nil {
		return false, err
	}
	if err := s.insertCITransitionStatus(ctx, tx, run.RunID, 0, status); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// Claim grants launch permission exactly once, via queued -> active. A lease
// recovery never returns an active row to queued.
func (s *ParityCILedger) Claim(ctx context.Context, runID string, revision int64, duration time.Duration) (ParityCILease, bool, error) {
	return s.lease(ctx, runID, revision, duration, false)
}

// Recover obtains observation ownership only. If the effect was active when
// its executor disappeared, the durable state is interrupted, not retryable.
func (s *ParityCILedger) Recover(ctx context.Context, runID string, revision int64, duration time.Duration) (ParityCILease, bool, error) {
	return s.lease(ctx, runID, revision, duration, true)
}

func (s *ParityCILedger) lease(ctx context.Context, runID string, revision int64, duration time.Duration, recovery bool) (ParityCILease, bool, error) {
	lease := ParityCILease{RunID: runID}
	if duration.Milliseconds() <= 0 {
		return lease, false, errors.New("positive CI lease duration required")
	}
	state := `state='active',started_at=DB_NOW`
	eligible := `state='queued' AND lease_owner IS NULL`
	if recovery {
		state = `state=CASE WHEN state='active' THEN 'interrupted' ELSE state END`
		eligible = `((state IN ('active','cancelling','interrupted','finalizing') AND lease_until<=DB_NOW)
		OR (state='cancelling' AND started_at IS NULL AND lease_owner IS NULL))`
	}
	c := s.claims
	err := c.db.QueryRowContext(ctx, c.query(`UPDATE ci_runs SET `+state+`,revision=revision+1,fence=fence+1,lease_owner=$1,lease_until=DB_NOW+$2
	 WHERE run_id=$3 AND revision=$4 AND coordinator_pubkey=$5 AND `+eligible+` RETURNING revision,fence`), c.owner, duration.Milliseconds(), runID, revision, s.coordinator).Scan(&lease.Revision, &lease.Fence)
	if errors.Is(err, sql.ErrNoRows) {
		return lease, false, nil
	}
	return lease, err == nil, err
}

// RefreshLease lets the original owner observe externally accepted controls
// without changing its fence or acquiring permission to launch another effect.
func (s *ParityCILedger) RefreshLease(ctx context.Context, lease ParityCILease) (current ParityCILease, state, binding string, ok bool, err error) {
	c := s.claims
	current = lease
	err = c.db.QueryRowContext(ctx, c.query(`SELECT revision,state,binding_doc FROM ci_runs WHERE run_id=$1 AND coordinator_pubkey=$2 AND fence=$3 AND lease_owner=$4 AND lease_until>DB_NOW`), lease.RunID, s.coordinator, lease.Fence, c.owner).Scan(&current.Revision, &state, &binding)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
		return
	}
	ok = err == nil
	return
}

func (s *ParityCILedger) Renew(ctx context.Context, lease ParityCILease, duration time.Duration) (bool, error) {
	if duration.Milliseconds() <= 0 {
		return false, errors.New("positive CI lease duration required")
	}
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET lease_until=DB_NOW+$1 WHERE run_id=$2 AND revision=$3 AND fence=$4 AND coordinator_pubkey=$5 AND lease_owner=$6 AND lease_until>DB_NOW`), duration.Milliseconds(), lease.RunID, lease.Revision, lease.Fence, s.coordinator, c.owner))
}

// Conclude atomically freezes terminal state and queues exact signed bytes.
// Cancel acceptance supersedes any old active token by advancing revision.
func (s *ParityCILedger) Conclude(ctx context.Context, lease ParityCILease, conclusion string, publish []ParityCIPublish) (bool, error) {
	return s.ConcludeWithStatus(ctx, lease, conclusion, publish, nil)
}
func (s *ParityCILedger) ConcludeWithStatus(ctx context.Context, lease ParityCILease, conclusion string, publish []ParityCIPublish, status *CIStatusIntent) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	changed, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET state='concluded',revision=revision+1,concluded_at=DB_NOW,conclusion=$1,lease_owner=NULL,lease_until=NULL
	 WHERE run_id=$2 AND revision=$3 AND fence=$4 AND coordinator_pubkey=$5 AND lease_owner=$6 AND lease_until>DB_NOW
	 AND state IN ('active','cancelling','interrupted','finalizing') AND (state!='cancelling' OR $7='cancelled')`),
		conclusion, lease.RunID, lease.Revision, lease.Fence, s.coordinator, c.owner, conclusion))
	if err != nil || !changed {
		return false, err
	}
	if err := s.insertPublications(ctx, tx, publish); err != nil {
		return false, err
	}
	if err := s.insertCITransitionStatus(ctx, tx, lease.RunID, lease.Revision+1, status); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *ParityCILedger) insertPublications(ctx context.Context, tx *sql.Tx, publications []ParityCIPublish) error {
	for _, p := range publications {
		if p.EventID == "" || p.Destination == "" || len(p.Payload) == 0 {
			return errors.New("incomplete CI publication")
		}
		_, err := tx.ExecContext(ctx, s.claims.query(`INSERT INTO ci_outbox (event_id,destination,payload,next_attempt_at) VALUES ($1,$2,$3,DB_NOW)`), p.EventID, p.Destination, p.Payload)
		if err != nil {
			return fmt.Errorf("queue CI publication: %w", err)
		}
	}
	return nil
}

// AllocationEvidence returns only allocations belonging to this coordinator.
func (s *ParityCILedger) AllocationEvidence(ctx context.Context, id string) ([]byte, error) {
	var raw []byte
	c := s.claims
	err := c.db.QueryRowContext(ctx, c.query(`SELECT a.raw_allocation FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id
 WHERE a.allocation_id=$1 AND r.coordinator_pubkey=$2`), id, s.coordinator).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return raw, err
}

// RecordObservedJob retains early or late observations without advancing run
// state. A backend must validate job identity before accepting terminal proof.
func (s *ParityCILedger) RecordObservedJob(ctx context.Context, id, run, job, signer, relay string, raw []byte) error {
	c := s.claims
	_, err := c.db.ExecContext(ctx, c.query(`INSERT INTO ci_evidence(event_id,run_id,job_id,evidence_type,signer,raw_event,observed_relay,accepted_at)
 VALUES($1,$2,$3,'observed',$4,$5,$6,DB_NOW) ON CONFLICT(event_id) DO NOTHING`), id, run, job, signer, raw, relay)
	return err
}

// ObservedJobIDs associates retained observations with a now-admitted run.
// The results are candidates, not authorized terminal job evidence.
func (s *ParityCILedger) ObservedJobIDs(ctx context.Context, run string) ([]string, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT e.event_id FROM ci_evidence e JOIN ci_runs r ON r.run_id=e.run_id WHERE r.run_id=$1 AND r.coordinator_pubkey=$2 AND e.evidence_type='observed' ORDER BY e.event_id`), run, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		result = append(result, id)
	}
	return result, rows.Err()
}

// CoordinatorIdentity is the public actor to which this ledger is bound.
func (s *ParityCILedger) CoordinatorIdentity() string { return s.coordinator }
