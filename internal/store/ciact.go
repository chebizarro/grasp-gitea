package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"fiatjaf.com/nostr"
)

// MatchActStateHistory only exposes committed repository-state events, not
// Git objects that arrived via a PR or state candidates that never became visible.
func (s *SQLiteStore) MatchActStateHistory(ctx context.Context, coordinate string, match func(nostr.Event) bool) (bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT raw_event FROM repo_admission WHERE coordinate=? AND kind=30618 AND accepted_seq IS NOT NULL AND phase NOT IN ('rejected','expired') ORDER BY accepted_seq DESC`, coordinate)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return false, err
		}
		var ev nostr.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return false, err
		}
		if match(ev) {
			return true, nil
		}
	}
	return false, rows.Err()
}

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

// FreezeActRequest records the authorization selected at launch. Recovery
// cannot replace it with a more recent request after the effect.
func (s *ParityCILedger) FreezeActRequest(ctx context.Context, l ParityCILease, request *ParityCIControl) error {
	if request == nil {
		return nil
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw string
	err = tx.QueryRowContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND coordinator_pubkey=$2 AND backend='act-local' AND revision=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND state='active' RETURNING binding_doc`), l.RunID, s.coordinator, l.Revision, l.Fence, c.owner).Scan(&raw)
	if err != nil {
		return err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &doc); err != nil || doc == nil {
		return errors.New("invalid act request binding")
	}
	if _, exists := doc["act_request"]; exists {
		return errors.New("act request already bound")
	}
	doc["act_request"], err = json.Marshal(request)
	if err != nil {
		return err
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=$1 WHERE run_id=$2`), string(b), l.RunID); err != nil {
		return err
	}
	return tx.Commit()
}

// ReserveActCell serializes the right to start the next cell against durable
// cancellation. Recovery never obtains this right. No external operation is
// performed while the transaction is held.
func (s *ParityCILedger) ReserveActCell(ctx context.Context, l ParityCILease, job string) (bool, error) {
	if l.Fence != 1 {
		return false, nil
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND revision=$2 AND fence=$3 AND coordinator_pubkey=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND backend='act-local' AND state='active' AND started_at IS NOT NULL`), l.RunID, l.Revision, l.Fence, s.coordinator, c.owner))
	if err != nil || !ok {
		return false, err
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state='running' WHERE run_id=$1 AND job_id=$2 AND state IN ('pending','running') AND result_id IS NULL`), l.RunID, job))
	if err != nil || !ok {
		return false, err
	}
	return true, tx.Commit()
}

var ErrCIActLaunchDenied = errors.New("act cell was not started: launch lease is no longer active")

type ActSandbox struct {
	Name, Engine, Endpoint, Ledger, RunID string
	Prepared                              bool `json:",omitempty"`
}
type actSandboxDocument struct {
	SchemaVersion int        `json:"schema_version"`
	Sandbox       ActSandbox `json:"act_sandbox"`
	Consumed      bool       `json:"consumed,omitempty"`
}

// StageActSandbox persists recovery identity before creating a container.
func (s *ParityCILedger) StageActSandbox(ctx context.Context, l ParityCILease, job string, sandbox ActSandbox) error {
	if l.Fence != 1 || sandbox.Prepared || sandbox.Name == "" || sandbox.Engine == "" || sandbox.Endpoint == "" || sandbox.Ledger != s.coordinator || sandbox.RunID != l.RunID {
		return errors.New("invalid act sandbox binding")
	}
	raw, err := json.Marshal(actSandboxDocument{SchemaVersion: 1, Sandbox: sandbox})
	if err != nil {
		return err
	}
	return s.writeActSandbox(ctx, l, job, `{"schema_version":1}`, string(raw))
}

// PrepareActSandbox records a definite create response. Without that response,
// a negative inspect cannot rule out a create still in flight on the daemon.
func (s *ParityCILedger) PrepareActSandbox(ctx context.Context, l ParityCILease, job string, sandbox ActSandbox) error {
	if !sandbox.Prepared {
		return errors.New("act sandbox creation is not confirmed")
	}
	staged := sandbox
	staged.Prepared = false
	old, err := json.Marshal(actSandboxDocument{SchemaVersion: 1, Sandbox: staged})
	if err != nil {
		return err
	}
	next, err := json.Marshal(actSandboxDocument{SchemaVersion: 1, Sandbox: sandbox})
	if err != nil {
		return err
	}
	return s.writeActSandbox(ctx, l, job, string(old), string(next))
}

func (s *ParityCILedger) ConsumeActSandbox(ctx context.Context, l ParityCILease, job string, sandbox ActSandbox) error {
	if !sandbox.Prepared {
		return ErrCIActLaunchDenied
	}
	old, err := json.Marshal(actSandboxDocument{SchemaVersion: 1, Sandbox: sandbox})
	if err != nil {
		return err
	}
	next, err := json.Marshal(actSandboxDocument{SchemaVersion: 1, Sandbox: sandbox, Consumed: true})
	if err != nil {
		return err
	}
	return s.writeActSandbox(ctx, l, job, string(old), string(next))
}

func (s *ParityCILedger) writeActSandbox(ctx context.Context, l ParityCILease, job, old, next string) error {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND coordinator_pubkey=$2 AND revision=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND state='active' AND backend='act-local'`), l.RunID, s.coordinator, l.Revision, l.Fence, c.owner))
	if err != nil {
		return err
	}
	if !ok {
		return ErrCIActLaunchDenied
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET versioned_job_doc=$1 WHERE run_id=$2 AND job_id=$3 AND versioned_job_doc=$4 AND result_id IS NULL`), next, l.RunID, job, old))
	if err != nil {
		return err
	}
	if !ok {
		return ErrCIActLaunchDenied
	}
	return tx.Commit()
}

func (s *ParityCILedger) ClearActSandbox(ctx context.Context, l ParityCILease, job string) error {
	c := s.claims
	ok, err := ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_jobs SET versioned_job_doc='{"schema_version":1}' WHERE run_id=$1 AND job_id=$2 AND EXISTS(SELECT 1 FROM ci_runs WHERE run_id=$1 AND coordinator_pubkey=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND backend='act-local')`), l.RunID, job, s.coordinator, l.Fence, c.owner))
	if err != nil {
		return err
	}
	if !ok {
		return ErrCIActLaunchDenied
	}
	return nil
}

func (s *ParityCILedger) ActSandboxes(ctx context.Context, l ParityCILease) (map[string]ActSandbox, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT job_id,versioned_job_doc FROM ci_jobs j JOIN ci_runs r ON j.run_id=r.run_id WHERE r.run_id=$1 AND r.coordinator_pubkey=$2 AND r.fence=$3 AND r.lease_owner=$4 AND r.lease_until>DB_NOW AND r.backend='act-local'`), l.RunID, s.coordinator, l.Fence, c.owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ActSandbox{}
	for rows.Next() {
		var job, raw string
		if err := rows.Scan(&job, &raw); err != nil {
			return nil, err
		}
		var item struct {
			Sandbox ActSandbox `json:"act_sandbox"`
		}
		if err := json.Unmarshal([]byte(raw), &item); err != nil {
			return nil, err
		}
		if item.Sandbox.Name != "" {
			out[job] = item.Sandbox
		}
	}
	return out, rows.Err()
}

// StartActSecretCell fences a local secret grant at process start. ReserveActCell
// must already have durably owned the effect. The coordinate lock is shared
// with frontier writes, so a seal committed first invalidates this grant. Hold
// the lock only through start, never for Docker execution or teardown.
func (s *ParityCILedger) StartActSecretCell(ctx context.Context, l ParityCILease, job, revision string, start func() error) error {
	if l.Fence != 1 || job == "" || start == nil {
		return ErrCISecretFrontierChanged
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var coordinate string
	err = tx.QueryRowContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND revision=$2 AND fence=$3 AND coordinator_pubkey=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND backend='act-local' AND state='active' AND EXISTS(SELECT 1 FROM ci_jobs WHERE run_id=$1 AND job_id=$6 AND state='running' AND result_id IS NULL) RETURNING coordinate`), l.RunID, l.Revision, l.Fence, s.coordinator, c.owner, job).Scan(&coordinate)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCIActLaunchDenied
	}
	if err != nil {
		return err
	}
	if revision != "" {
		if err := s.lockSecretScope(ctx, tx, coordinate); err != nil {
			return err
		}
		frontier, err := s.readSecretFrontier(ctx, tx, coordinate)
		if err != nil {
			return err
		}
		if CISecretRevision(frontier) != revision {
			return ErrCISecretFrontierChanged
		}
	}
	// Taking the scope lock can outlast this lease while its row lock
	// prevents the heartbeat from renewing it. Use a new DB clock read.
	var live bool
	if err := tx.QueryRowContext(ctx, c.query(`SELECT lease_until>DB_NOW FROM ci_runs WHERE run_id=$1`), l.RunID).Scan(&live); err != nil {
		return err
	}
	if !live {
		return ErrCIActLaunchDenied
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return start()
}

// ActProgress retains the exact 39842 and its monotonic clock before delivery.
func (s *ParityCILedger) ActProgress(ctx context.Context, l ParityCILease, out []ParityCIPublish) error {
	if len(out) == 0 {
		return nil
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND coordinator_pubkey=$2 AND backend='act-local' AND revision=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND state='active'`), l.RunID, s.coordinator, l.Revision, l.Fence, c.owner))
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("act progress lost its launch lease")
	}
	if err := s.setNixProgress(ctx, tx, l.RunID, out); err != nil {
		return err
	}
	if err := s.insertPublications(ctx, tx, out); err != nil {
		return err
	}
	return tx.Commit()
}

// PostponeAct defers queued handoff checks without creating an execution
// claim. A newer revision or a launch winner supersedes the retry.
func (s *ParityCILedger) PostponeAct(ctx context.Context, r ParityCIRunSnapshot, delay time.Duration) error {
	if delay <= 0 {
		return errors.New("positive act retry delay required")
	}
	c := s.claims
	_, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_jobs SET wait_until=DB_NOW+$1 WHERE run_id=$2 AND state='pending' AND EXISTS(SELECT 1 FROM ci_runs WHERE run_id=$2 AND coordinator_pubkey=$3 AND backend='act-local' AND revision=$4 AND state='queued')`), delay.Milliseconds(), r.RunID, s.coordinator, r.Revision)
	return err
}

// ActDue finds queued local work and lost launch owners, not relays.
func (s *ParityCILedger) ActDue(ctx context.Context) ([]string, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT run_id FROM ci_runs WHERE coordinator_pubkey=$1 AND backend='act-local' AND concluded_at IS NULL AND ((state='queued' AND NOT EXISTS(SELECT 1 FROM ci_jobs WHERE ci_jobs.run_id=ci_runs.run_id AND wait_until>DB_NOW)) OR (state IN ('active','cancelling','interrupted') AND (lease_until<=DB_NOW OR (state='cancelling' AND started_at IS NULL AND lease_owner IS NULL)))) ORDER BY queued_at,run_id LIMIT 16`), s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// InterruptAct retains unknown outcome instead of minting a fictitious exit.
func (s *ParityCILedger) InterruptAct(ctx context.Context, l ParityCILease, status *CIStatusIntent) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET state='interrupted',concluded_at=DB_NOW,lease_owner=NULL,lease_until=NULL,revision=revision+1 WHERE run_id=$1 AND coordinator_pubkey=$2 AND backend='act-local' AND revision=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW AND concluded_at IS NULL AND state IN ('interrupted','cancelling')`), l.RunID, s.coordinator, l.Revision, l.Fence, c.owner))
	if err != nil || !ok {
		return false, err
	}
	if err := s.insertCITransitionStatus(ctx, tx, l.RunID, l.Revision+1, status); err != nil {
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
