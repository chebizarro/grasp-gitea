package store

import (
	"context"
	"errors"
)

// QueueActWithGraph uses the existing CI tables and commits the graph,
// queued progress and Gitea intent together, before any launch is possible.
func (s *ParityCILedger) QueueActWithGraph(ctx context.Context, run ParityCIRun, publish []ParityCIPublish, status *CIStatusIntent, jobs []string, edges []CIPlanEdge) (bool, error) {
	if run.Family != "act" || run.Backend != "act-local" || len(jobs) == 0 || len(jobs) > 128 || len(edges) > 8192 {
		return false, errors.New("invalid Act CI plan graph bounds")
	}
	for _, edge := range edges {
		if (edge.Run != "" && edge.Run != run.RunID) || edge.PrerequisiteJob == "" || edge.Step != "" || edge.Evidence != "" {
			return false, errors.New("Act edges must bind declared jobs of this run")
		}
	}
	return s.queueWithGraph(ctx, run, publish, status, jobs, edges)
}

// ActJobReceipt is the exact persisted terminal event for one declared job.
// Remote worker claims must not enter via this local-authority path.
type ActJobReceipt struct {
	Job, EventID, Author, State, Relay string
	Raw                                []byte
}

// RecordActJob atomically freezes first terminal evidence and the exact relay
// outbox payload while the launch owner's fence is live. No allocation row or
// allocation quote is created for act.
func (s *ParityCILedger) RecordActJob(ctx context.Context, lease ParityCILease, r ActJobReceipt, publish []ParityCIPublish) (bool, error) {
	// A local run starts with fence zero. Its sole queued-to-active Claim
	// advances that fence to one. A recovery fence never grants permission
	// to manufacture a receipt; a pre-start cancellation may recover at
	// fence one, so started_at must also be checked in the guarded write.
	if lease.Fence != 1 {
		return false, nil
	}
	if r.Job == "" || r.EventID == "" || r.Author == "" || r.Relay == "" || len(r.Raw) == 0 || len(publish) == 0 {
		return false, errors.New("incomplete Act execution receipt")
	}
	switch r.State {
	case "accepted", "skipped", "failed", "cancelled":
	default:
		return false, errors.New("invalid terminal Act job state")
	}
	for _, p := range publish {
		if p.EventID != r.EventID || string(p.Payload) != string(r.Raw) {
			return false, errors.New("Act outbox payload differs from retained receipt")
		}
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	won, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND revision=$2 AND fence=$3 AND coordinator_pubkey=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND backend='act-local' AND started_at IS NOT NULL AND state IN ('active','cancelling')`), lease.RunID, lease.Revision, lease.Fence, s.coordinator, c.owner))
	if err != nil || !won {
		return false, err
	}
	won, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET result_id=$1,state=$2 WHERE run_id=$3 AND job_id=$4 AND result_id IS NULL AND state IN ('pending','running')`), r.EventID, r.State, lease.RunID, r.Job))
	if err != nil || !won {
		return false, err
	}
	if won, err = ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_evidence(event_id,run_id,job_id,attempt,evidence_type,signer,raw_event,observed_relay,accepted_at) VALUES($1,$2,$3,1,'terminal',$4,$5,$6,DB_NOW) ON CONFLICT(event_id) DO UPDATE SET evidence_type='terminal',attempt=1 WHERE ci_evidence.run_id=EXCLUDED.run_id AND ci_evidence.job_id=EXCLUDED.job_id AND ci_evidence.raw_event=EXCLUDED.raw_event`), r.EventID, lease.RunID, r.Job, r.Author, r.Raw, r.Relay)); err != nil || !won {
		return false, err
	}
	if err = s.insertPublications(ctx, tx, publish); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$2 AND prerequisite_job_id=$3 AND frozen_evidence IS NULL`), r.EventID, lease.RunID, r.Job); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (s *ParityCILedger) ActJobReceipts(ctx context.Context, runID string) ([]ActJobReceipt, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT j.job_id,e.event_id,e.signer,j.state,e.observed_relay,e.raw_event FROM ci_jobs j JOIN ci_runs r ON j.run_id=r.run_id JOIN ci_evidence e ON e.event_id=j.result_id AND e.run_id=j.run_id AND e.job_id=j.job_id WHERE r.run_id=$1 AND r.coordinator_pubkey=$2 AND r.backend='act-local' AND e.evidence_type='terminal' ORDER BY j.job_id`), runID, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var receipts []ActJobReceipt
	for rows.Next() {
		var r ActJobReceipt
		if err := rows.Scan(&r.Job, &r.EventID, &r.Author, &r.State, &r.Relay, &r.Raw); err != nil {
			return nil, err
		}
		receipts = append(receipts, r)
	}
	return receipts, rows.Err()
}
