// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fiatjaf.com/nostr"
	"fmt"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"time"
)

// ParityCILedger scopes all mutations to one coordinator. Legacy rows use the
// empty coordinator key and are not visible to this ledger.
type ParityCILedger struct {
	claims          *CIClaims
	coordinator     string
	omitNixDelivery bool
}

// WithoutNixDeliveries is a dequeue-only view; paused rows stay durable.
func (s *ParityCILedger) WithoutNixDeliveries() *ParityCILedger {
	view := *s
	view.omitNixDelivery = true
	return &view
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

func (s *ParityCILedger) QueueWithStatus(ctx context.Context, run ParityCIRun, publish []ParityCIPublish, status *CIStatusIntent, jobs ...string) (bool, error) {
	return s.queueWithGraph(ctx, run, publish, status, jobs, nil)
}

// CIPlanEdge binds a consumer to one immutable prerequisite run/job/step.
// Job and step are empty for a whole-workflow gate.
type CIPlanEdge struct {
	Job, Name, Run, PrerequisiteJob, Step, Evidence string
}

func (s *ParityCILedger) QueueNixWithGraph(ctx context.Context, run ParityCIRun, publish []ParityCIPublish, status *CIStatusIntent, jobs []string, edges []CIPlanEdge) (bool, error) {
	if run.Backend != "nix" || run.Family != "nix" || len(jobs) == 0 || len(jobs) > 256 || len(edges) > 8192 {
		return false, errors.New("invalid Nix CI plan graph bounds")
	}
	return s.queueWithGraph(ctx, run, publish, status, jobs, edges)
}

func (s *ParityCILedger) queueWithGraph(ctx context.Context, run ParityCIRun, publish []ParityCIPublish, status *CIStatusIntent, jobs []string, edges []CIPlanEdge) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	binding, err := s.bindStatusGeneration(ctx, tx, run)
	if err != nil {
		return false, err
	}
	inserted, err := ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_runs
	 (run_id,claim_key,coordinator_pubkey,coordinate,trigger_id,"commit",workflow_path,workflow_sha256,family,backend,state,binding_doc,plan_doc,queued_at)
	 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'queued',$11,$12,DB_NOW) ON CONFLICT DO NOTHING`),
		run.RunID, run.ClaimKey, s.coordinator, run.Coordinate, run.TriggerID, run.Commit, run.WorkflowPath, run.WorkflowSHA256, run.Family, run.Backend, binding, run.Plan))
	if err != nil || !inserted {
		return false, err
	}
	if run.Backend == "nix" {
		ok, err := s.nixPRSupersession(ctx, tx, run)
		if err != nil || !ok {
			return false, err
		}
		if err := s.nixReuseMatch(ctx, tx, run); err != nil {
			return false, err
		}
	}
	if err := s.insertPublications(ctx, tx, publish); err != nil {
		return false, err
	}
	for _, job := range jobs {
		if job == "" {
			return false, errors.New("empty CI job id")
		}
		if _, err := tx.ExecContext(ctx, c.query(`INSERT INTO ci_jobs(run_id,job_id,state,versioned_job_doc) VALUES($1,$2,'pending','{"schema_version":1}')`), run.RunID, job); err != nil {
			return false, err
		}
	}
	if (run.Backend == "nix" || run.Backend == "act-local") && len(publish) > 0 {
		if err := s.setNixProgress(ctx, tx, run.RunID, publish); err != nil {
			return false, err
		}
	}
	if run.Backend == "nix" {
		if err := s.retainNixJobs(ctx, tx, run); err != nil {
			return false, err
		}
	}
	if err := s.insertNixEdges(ctx, tx, run, jobs, edges); err != nil {
		return false, err
	}
	if err := s.insertCITransitionStatus(ctx, tx, run.RunID, 0, status); err != nil {
		return false, err
	}
	if run.Backend == "nix" {
		if err := s.notifyNix(ctx, tx); err != nil {
			return false, err
		}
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
		eligible = `((state IN ('active','cancelling','interrupted','finalizing') AND (lease_until<=DB_NOW OR (backend='nix' AND state IN ('active','cancelling') AND lease_until IS NULL)))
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
	if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$1 AND prerequisite_job_id IS NULL AND frozen_evidence IS NULL`), lease.RunID); err != nil {
		return false, err
	}
	if err := s.insertCITransitionStatus(ctx, tx, lease.RunID, lease.Revision+1, status); err != nil {
		return false, err
	}
	if err := s.notifyNix(ctx, tx); err != nil {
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
	snapshot, found, err := s.Run(ctx, run)
	if err != nil || !found {
		return nil, err
	}
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT e.raw_event,e.job_id FROM ci_evidence e JOIN ci_jobs j ON j.run_id=e.run_id AND j.job_id=e.job_id
      WHERE e.run_id=$1 AND e.evidence_type='observed' ORDER BY e.event_id`), run)
	if err != nil {
		return nil, err
	}
	type candidate struct {
		raw []byte
		job string
	}
	var candidates []candidate
	for rows.Next() {
		var candidate candidate
		if err := rows.Scan(&candidate.raw, &candidate.job); err != nil {
			rows.Close()
			return nil, err
		}
		candidates = append(candidates, candidate)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	var ids []string
	for _, candidate := range candidates {
		var ev nostr.Event
		if json.Unmarshal(candidate.raw, &ev) != nil {
			continue
		}
		_, allocIDs := wire.JobRoutes(ev)
		var allocation *nostr.Event
		switch snapshot.Family {
		case "act":
			if len(allocIDs) != 0 {
				continue
			}
		case "nix":
			if len(allocIDs) != 1 {
				continue
			}
			var raw []byte
			err := c.db.QueryRowContext(ctx, c.query(`SELECT raw_allocation FROM ci_allocations WHERE allocation_id=$1 AND run_id=$2 AND job_id=$3`), allocIDs[0].Hex(), run, candidate.job).Scan(&raw)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			allocation = new(nostr.Event)
			if json.Unmarshal(raw, allocation) != nil {
				continue
			}
		default:
			continue
		}
		b, err := wire.ParseJobBinding(&ev, allocation, ev.CreatedAt)
		if err != nil || b.Coordinator != s.coordinator || b.RunID != run || b.Job != candidate.job || b.Repository != snapshot.Coordinate ||
			b.Commit != snapshot.Commit || b.Workflow != snapshot.WorkflowPath || b.WorkflowSHA256 != snapshot.WorkflowSHA256 {
			continue
		}
		ids = append(ids, ev.ID.Hex())
	}
	return ids, nil
}

// CoordinatorIdentity is the public actor to which this ledger is bound.
func (s *ParityCILedger) CoordinatorIdentity() string { return s.coordinator }

// RetainedWorkflowResult reads the exact signed bytes persisted by terminal
// publication, not an event supplied by the restart request's relay.
func (s *ParityCILedger) RetainedWorkflowResult(ctx context.Context, id string) ([]byte, error) {
	var raw []byte
	err := s.claims.db.QueryRowContext(ctx, s.claims.query(`SELECT payload FROM ci_outbox WHERE event_id=$1 ORDER BY destination LIMIT 1`), id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return raw, err
}
