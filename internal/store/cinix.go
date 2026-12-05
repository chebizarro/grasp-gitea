package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

var ErrCINixCapacityBusy = errors.New("CI Nix provider capacity busy")

func (s *ParityCILedger) insertNixEdges(ctx context.Context, tx *sql.Tx, run ParityCIRun, jobs []string, edges []CIPlanEdge) error {
	if len(edges) == 0 {
		return nil
	}
	c := s.claims
	foreign := map[string]bool{}
	local := map[string]bool{}
	for _, id := range jobs {
		local[id] = true
	}
	for _, edge := range edges {
		if edge.Run != "" && edge.Run != run.RunID {
			foreign[edge.Run] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(foreign)) {
		// Match scope and lock the prerequisite before reading its frozen evidence.
		// Otherwise a result could commit just before the indexed edge is inserted.
		ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND coordinator_pubkey=$2 AND coordinate=$3 AND backend='nix'`), id, s.coordinator, run.Coordinate))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("unbound Nix prerequisite run")
		}
	}
	for _, edge := range edges {
		if edge.Run == "" {
			edge.Run = run.RunID
		}
		if !local[edge.Job] || edge.Name == "" || edge.Step != "" && edge.PrerequisiteJob == "" || edge.Run == run.RunID && !local[edge.PrerequisiteJob] {
			return fmt.Errorf("invalid Nix CI plan edge")
		}
		var frozen sql.NullString
		if foreign[edge.Run] {
			var err error
			switch {
			case edge.PrerequisiteJob == "":
				err = tx.QueryRowContext(ctx, c.query(`SELECT CASE WHEN state='concluded' THEN run_id ELSE NULL END FROM ci_runs WHERE run_id=$1`), edge.Run).Scan(&frozen)
			case edge.Step != "":
				err = tx.QueryRowContext(ctx, c.query(`SELECT COALESCE((SELECT e.event_id FROM ci_ready_evidence e WHERE e.run_id=$1 AND e.job_id=$2 AND e.step_id=$3 ORDER BY e.attempt DESC LIMIT 1),j.result_id) FROM ci_jobs j WHERE j.run_id=$1 AND j.job_id=$2`), edge.Run, edge.PrerequisiteJob, edge.Step).Scan(&frozen)
			default:
				err = tx.QueryRowContext(ctx, c.query(`SELECT result_id FROM ci_jobs WHERE run_id=$1 AND job_id=$2`), edge.Run, edge.PrerequisiteJob).Scan(&frozen)
			}
			if err != nil {
				return err
			}
		}
		if edge.Evidence != "" {
			if !foreign[edge.Run] {
				return fmt.Errorf("cannot reuse evidence on a fresh Nix edge")
			}
			frozen = sql.NullString{String: edge.Evidence, Valid: true}
		}
		if _, err := tx.ExecContext(ctx, c.query(`INSERT INTO ci_edges(run_id,job_id,dependency_name,prerequisite_run_id,prerequisite_job_id,prerequisite_step_id,frozen_evidence) VALUES($1,$2,$3,$4,NULLIF($5,''),NULLIF($6,''),$7)`), run.RunID, edge.Job, edge.Name, edge.Run, edge.PrerequisiteJob, edge.Step, frozen); err != nil {
			return err
		}
	}
	return nil
}

type CINixAllocation struct {
	ID, RunID, JobID, Provider, AdvertisementID        string
	Attempt                                            int64
	Raw, Advertisement                                 []byte
	InboxRelays, ResultRelays                          []string
	StartDeadline, CompletionDeadline, CleanupDeadline time.Time
	AcceptedResult, ObservedRelay, Cancellation        string
	Acknowledged                                       bool
}

func (s *ParityCILedger) lockNixRun(ctx context.Context, tx *sql.Tx, lease ParityCILease, activeOnly bool) (bool, error) {
	c := s.claims
	states := "state IN ('active','interrupted','cancelling','finalizing')"
	if activeOnly {
		states = "state='active'"
	}
	// A real write acquires the SQLite writer lock before reading capacity and
	// serializes PostgreSQL changes against cancellation of this same run.
	return ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET fence=fence WHERE run_id=$1 AND revision=$2 AND fence=$3 AND lease_owner=$4 AND coordinator_pubkey=$5 AND lease_until>DB_NOW AND backend='nix' AND `+states), lease.RunID, lease.Revision, lease.Fence, c.owner, s.coordinator))
}

// ResumeNixRun resumes the remote scheduler after Recover transferred the
// observation fence. Existing signed allocations are unchanged and pending
// jobs still have to reserve through their own atomic transition.
func (s *ParityCILedger) ResumeNixRun(ctx context.Context, lease ParityCILease) (bool, error) {
	c := s.claims
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET state='active' WHERE run_id=$1 AND revision=$2 AND fence=$3 AND lease_owner=$4 AND coordinator_pubkey=$5 AND lease_until>DB_NOW AND backend='nix' AND state='interrupted'`), lease.RunID, lease.Revision, lease.Fence, c.owner, s.coordinator))
}

// ReserveNixAllocation grants one attempt only while the caller holds the
// active fence. Capacity and immutable bytes commit in the same transaction.
func (s *ParityCILedger) ReserveNixAllocation(ctx context.Context, lease ParityCILease, raw, advertisement []byte, completion, cleanup time.Time) (bool, error) {
	return s.ReserveNixGroupAllocation(ctx, lease, raw, advertisement, completion, cleanup, "")
}

var ErrCINixGroupBusy = errors.New("Nix concurrency group is protected by an outstanding allocation")

func (s *ParityCILedger) ReserveNixGroupAllocation(ctx context.Context, lease ParityCILease, raw, advertisement []byte, completion, cleanup time.Time, group string, request ...*ParityCIControl) (bool, error) {
	return s.reserveNixGroupAllocation(ctx, lease, raw, advertisement, completion, cleanup, group, "", request...)
}

func (s *ParityCILedger) ReserveNixSecretAllocation(ctx context.Context, lease ParityCILease, raw, advertisement []byte, completion, cleanup time.Time, group string, request *ParityCIControl, revision string) (bool, error) {
	if revision == "" {
		return false, errors.New("missing CI secret frontier revision")
	}
	return s.reserveNixGroupAllocation(ctx, lease, raw, advertisement, completion, cleanup, group, revision, request)
}

func (s *ParityCILedger) reserveNixGroupAllocation(ctx context.Context, lease ParityCILease, raw, advertisement []byte, completion, cleanup time.Time, group, revision string, request ...*ParityCIControl) (bool, error) {
	var alloc, ad nostr.Event
	if json.Unmarshal(raw, &alloc) != nil || json.Unmarshal(advertisement, &ad) != nil || alloc.PubKey.Hex() != s.coordinator || len(raw) > 256<<10 || len(advertisement) > 64<<10 {
		return false, fmt.Errorf("invalid CI Nix allocation identity")
	}
	binding, err := wire.ParseAllocationBinding(&alloc, &ad, nostr.Now())
	if err != nil {
		return false, err
	}
	offer, err := wire.ParseAdvertisement(&ad, alloc.CreatedAt)
	if err != nil || offer.Isolation != "hardware-vm" || offer.Available == 0 {
		return false, fmt.Errorf("ineligible CI Nix offering")
	}
	if completion.Before(binding.Expires.Time()) || cleanup.Before(completion) {
		return false, fmt.Errorf("invalid CI Nix deadlines")
	}
	inboxes, err := json.Marshal(binding.InboxRelays)
	if err != nil {
		return false, err
	}
	results, err := json.Marshal(binding.ResultRelays)
	if err != nil {
		return false, err
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, true)
	if err != nil || !ok {
		return false, err
	}
	if len(request) > 0 {
		var bindingDoc string
		if err := tx.QueryRowContext(ctx, c.query(`SELECT binding_doc FROM ci_runs WHERE run_id=$1`), lease.RunID).Scan(&bindingDoc); err != nil {
			return false, err
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal([]byte(bindingDoc), &doc) != nil || doc == nil {
			return false, fmt.Errorf("invalid Nix run binding")
		}
		if _, exists := doc["nix_request"]; !exists {
			doc["nix_request"], _ = json.Marshal(request[0])
			raw, err := json.Marshal(doc)
			if err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=$1 WHERE run_id=$2`), string(raw), lease.RunID); err != nil {
				return false, err
			}
		}
	}
	if binding.Workflow != "39842:"+s.coordinator+":"+lease.RunID {
		return false, fmt.Errorf("allocation run does not match lease")
	}
	if !c.sqlite {
		// Guard shared offering capacity, including reservations from different
		// signed revisions of the same provider-local offering.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "grasp-ci:nix-provider:"+ad.PubKey.Hex()); err != nil {
			return false, err
		}
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state='allocated' WHERE run_id=$1 AND job_id=$2 AND state='pending'
  AND NOT EXISTS(SELECT 1 FROM ci_edges e WHERE e.run_id=$1 AND e.job_id=$2 AND e.frozen_evidence IS NULL)`), lease.RunID, binding.Job))
	if err != nil || !ok {
		return false, err
	}
	if group != "" {
		owned, err := ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_groups(coordinator_pubkey,coordinate,group_name,run_id,job_id,owner_order) SELECT coordinator_pubkey,coordinate,$1,run_id,$2,queued_at FROM ci_runs WHERE run_id=$3 ON CONFLICT DO NOTHING`), group, binding.Job, lease.RunID))
		if err != nil {
			return false, err
		}
		if !owned {
			return false, ErrCINixGroupBusy
		}
	}
	count, err := s.countOfferingReservations(ctx, tx, binding.Provider, offer.Offering)
	if err != nil {
		return false, err
	}
	if count >= offer.Available {
		return false, ErrCINixCapacityBusy
	}
	var attempt int64
	err = tx.QueryRowContext(ctx, c.query(`SELECT COALESCE(MAX(attempt),0)+1 FROM ci_allocations WHERE run_id=$1 AND job_id=$2`), lease.RunID, binding.Job).Scan(&attempt)
	if err != nil {
		return false, err
	}
	var duplicate int
	err = tx.QueryRowContext(ctx, c.query(`SELECT COUNT(*) FROM ci_allocations WHERE run_id=$1 AND job_id=$2 AND advertisement_id=$3`), lease.RunID, binding.Job, ad.ID.Hex()).Scan(&duplicate)
	if err != nil {
		return false, err
	}
	if duplicate > 0 {
		return false, fmt.Errorf("attempt reused an offering revision")
	}
	_, err = tx.ExecContext(ctx, c.query(`INSERT INTO ci_allocations(allocation_id,run_id,job_id,attempt,provider,advertisement_id,raw_advertisement,raw_allocation,inbox_relays,result_relays,start_deadline,completion_deadline,cleanup_deadline,cancellation_state,capacity_reserved)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'none',1)`), alloc.ID.Hex(), lease.RunID, binding.Job, attempt, binding.Provider, ad.ID.Hex(), advertisement, raw, string(inboxes), string(results), binding.Expires.Time().UnixMilli(), completion.UnixMilli(), cleanup.UnixMilli())
	if err != nil {
		return false, err
	}
	if revision != "" {
		if _, err := tx.ExecContext(ctx, c.query(`INSERT INTO ci_nix_secret_grants(allocation_id,revision,possibly_sent) VALUES($1,$2,0)`), alloc.ID.Hex(), revision); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *ParityCILedger) countOfferingReservations(ctx context.Context, tx *sql.Tx, provider, offering string) (uint64, error) {
	const limit = 4096
	c := s.claims
	rows, err := tx.QueryContext(ctx, c.query(`SELECT raw_advertisement FROM ci_allocations WHERE provider=$1 AND capacity_reserved>0 AND accepted_result_id IS NULL AND cleanup_deadline>DB_NOW LIMIT 4097`), provider)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count uint64
	for i := 0; rows.Next(); i++ {
		if i >= limit {
			return 0, ErrCINixCapacityBusy
		}
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return 0, err
		}
		var ev nostr.Event
		if json.Unmarshal(raw, &ev) != nil {
			return 0, fmt.Errorf("invalid retained offering")
		}
		for _, tag := range ev.Tags {
			if len(tag) > 1 && tag[0] == "d" && tag[1] == offering {
				count++
				break
			}
		}
	}
	return count, rows.Err()
}

// QueueNixCancellation freezes the exact proof and delivery destinations. A
// forced escalation supersedes the ordinary intent but does not prove cleanup.
func (s *ParityCILedger) QueueNixCancellation(ctx context.Context, lease ParityCILease, id string, raw []byte) (bool, error) {
	var ev nostr.Event
	if json.Unmarshal(raw, &ev) != nil || ev.PubKey.Hex() != s.coordinator || (ev.Kind != wire.AllocationCancel && ev.Kind != wire.AllocationForce) {
		return false, fmt.Errorf("invalid Nix cancellation event")
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, false)
	if err != nil || !ok {
		return false, err
	}
	var state, prior, inboxJSON string
	var alloc, adRaw []byte
	err = tx.QueryRowContext(ctx, c.query(`SELECT r.state,a.cancellation_state,a.inbox_relays,a.raw_allocation,a.raw_advertisement FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id WHERE a.run_id=$1 AND a.allocation_id=$2 AND a.accepted_result_id IS NULL`), lease.RunID, id).Scan(&state, &prior, &inboxJSON, &alloc, &adRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || (state != "cancelling" && prior != "requested") {
		return false, err
	}
	var ad nostr.Event
	if json.Unmarshal(adRaw, &ad) != nil {
		return false, fmt.Errorf("invalid retained Nix offering")
	}
	if _, proof, err := wire.ParseAllocationCancellation(&ev, &ad); err != nil || string(proof) != string(alloc) {
		return false, fmt.Errorf("Nix cancellation proof differs from retained allocation")
	}
	mode := "ordinary"
	if ev.Kind == wire.AllocationForce {
		mode = "forced"
	}
	if prior == mode || prior == "forced" {
		return false, nil
	}
	var endpoints []string
	if err := json.Unmarshal([]byte(inboxJSON), &endpoints); err != nil {
		return false, err
	}
	publications := make([]ParityCIPublish, 0, len(endpoints))
	for _, endpoint := range endpoints {
		publications = append(publications, ParityCIPublish{EventID: ev.ID.Hex(), Destination: endpoint, Payload: raw})
	}
	if err := s.insertPublications(ctx, tx, publications); err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, c.query(`UPDATE ci_allocations SET cancellation_state=$1 WHERE allocation_id=$2`), mode, id)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// NixAllocations includes old attempts for late exact evidence attribution.
// It does not recover launch permission or extend a deadline.
func (s *ParityCILedger) NixAllocations(ctx context.Context, runID string) ([]CINixAllocation, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT a.allocation_id,a.job_id,a.attempt,a.provider,a.advertisement_id,a.raw_advertisement,a.raw_allocation,a.inbox_relays,a.result_relays,a.start_deadline,a.completion_deadline,a.cleanup_deadline,COALESCE(a.accepted_result_id,''),COALESCE(a.observed_relay,''),a.acknowledged_at IS NOT NULL,a.cancellation_state
 FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id WHERE r.run_id=$1 AND r.coordinator_pubkey=$2 AND r.backend='nix' ORDER BY a.job_id,a.attempt`), runID, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []CINixAllocation
	for rows.Next() {
		row := CINixAllocation{RunID: runID}
		var inboxes, relays string
		var start, end, cleanup int64
		if err := rows.Scan(&row.ID, &row.JobID, &row.Attempt, &row.Provider, &row.AdvertisementID, &row.Advertisement, &row.Raw, &inboxes, &relays, &start, &end, &cleanup, &row.AcceptedResult, &row.ObservedRelay, &row.Acknowledged, &row.Cancellation); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(inboxes), &row.InboxRelays); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(relays), &row.ResultRelays); err != nil {
			return nil, err
		}
		row.StartDeadline, row.CompletionDeadline, row.CleanupDeadline = time.UnixMilli(start), time.UnixMilli(end), time.UnixMilli(cleanup)
		result = append(result, row)
	}
	return result, rows.Err()
}

// LatestNixProgress retrieves the exact last accepted progress separately
// from the expiration of its relay snapshot. It only supplies continuity
// validation on restart, not a new live observation.
func (s *ParityCILedger) LatestNixProgress(ctx context.Context, runID, allocation string) (raw []byte, endpoint string, err error) {
	c := s.claims
	timestamp := `CAST(json_extract(CAST(e.raw_event AS TEXT),char(36)||'.created_at') AS INTEGER)`
	if !c.sqlite {
		timestamp = `CAST(convert_from(e.raw_event,'UTF8')::jsonb->>'created_at' AS BIGINT)`
	}
	err = c.db.QueryRowContext(ctx, c.query(`SELECT e.raw_event,e.observed_relay FROM ci_evidence e JOIN ci_runs r ON r.run_id=e.run_id WHERE e.run_id=$1 AND e.allocation_id=$2 AND r.coordinator_pubkey=$3 AND e.evidence_type='progress' ORDER BY `+timestamp+` DESC,e.event_id LIMIT 1`), runID, allocation, s.coordinator).Scan(&raw, &endpoint)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

type CINixEvidence struct {
	Allocation, ID, Signer, Relay string
	Raw                           []byte
	Terminal, Retry               bool
	Conclusion                    string
	ReadySteps                    []string
}

// AcceptNixEvidence is called only after exact allocation/ad validation.
// Evidence and newly ready edge bindings commit together. This entry point
// requires the observation owner and is not a post-conclusion intake path.
func (s *ParityCILedger) AcceptNixEvidence(ctx context.Context, lease ParityCILease, e CINixEvidence) (bool, error) {
	if e.Allocation == "" || e.ID == "" || e.Signer == "" || e.Relay == "" || len(e.Raw) == 0 || len(e.ReadySteps) > 32 {
		return false, fmt.Errorf("invalid CI Nix evidence")
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, false)
	if err != nil || !ok {
		return false, err
	}
	var job string
	var attempt int64
	var existing sql.NullString
	err = tx.QueryRowContext(ctx, c.query(`SELECT job_id,attempt,accepted_result_id FROM ci_allocations WHERE allocation_id=$1 AND run_id=$2 AND provider=$3`), e.Allocation, lease.RunID, e.Signer).Scan(&job, &attempt, &existing)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || existing.Valid {
		return false, err
	}
	evidenceType := "progress"
	if e.Terminal {
		evidenceType = "terminal"
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_evidence(event_id,run_id,job_id,attempt,allocation_id,evidence_type,signer,raw_event,observed_relay,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,DB_NOW) ON CONFLICT(event_id) DO UPDATE SET attempt=excluded.attempt,allocation_id=excluded.allocation_id,evidence_type=excluded.evidence_type,raw_event=excluded.raw_event,observed_relay=excluded.observed_relay,accepted_at=excluded.accepted_at WHERE ci_evidence.evidence_type='observed' AND ci_evidence.run_id=excluded.run_id AND ci_evidence.job_id=excluded.job_id AND ci_evidence.signer=excluded.signer`), e.ID, lease.RunID, job, attempt, e.Allocation, evidenceType, e.Signer, e.Raw, e.Relay))
	if err != nil || !ok {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_allocations SET acknowledged_at=COALESCE(acknowledged_at,DB_NOW) WHERE allocation_id=$1`), e.Allocation); err != nil {
		return false, err
	}
	var liveAttempt int64
	var liveState, cancelState string
	if err := tx.QueryRowContext(ctx, c.query(`SELECT j.state,a.cancellation_state,(SELECT MAX(attempt) FROM ci_allocations WHERE run_id=$1 AND job_id=$2) FROM ci_jobs j JOIN ci_allocations a ON a.allocation_id=$3 WHERE j.run_id=$1 AND j.job_id=$2`), lease.RunID, job, e.Allocation).Scan(&liveState, &cancelState, &liveAttempt); err != nil {
		return false, err
	}
	live := attempt == liveAttempt && (liveState == "allocated" || liveState == "running" || liveState == "uncertain")
	if !live && !e.Terminal {
		return true, tx.Commit()
	}
	if !live || liveState == "uncertain" && !e.Terminal {
		e.ReadySteps = nil
	}
	for _, step := range e.ReadySteps {
		inserted, err := ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_ready_evidence(run_id,job_id,attempt,step_id,event_id) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`), lease.RunID, job, attempt, step, e.ID))
		if err != nil {
			return false, err
		}
		if !inserted {
			continue
		}
		if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$2 AND prerequisite_job_id=$3 AND prerequisite_step_id=$4 AND frozen_evidence IS NULL`), e.ID, lease.RunID, job, step); err != nil {
			return false, err
		}
	}
	if e.Terminal {
		if !live {
			if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_allocations SET accepted_result_id=$1,observed_relay=$2,capacity_reserved=0 WHERE allocation_id=$3`), e.ID, e.Relay, e.Allocation); err != nil {
				return false, err
			}
			if _, err := tx.ExecContext(ctx, c.query(`DELETE FROM ci_groups WHERE coordinator_pubkey=$1 AND run_id=$2 AND job_id=$3 AND NOT EXISTS(SELECT 1 FROM ci_allocations WHERE run_id=$2 AND job_id=$3 AND accepted_result_id IS NULL)`), s.coordinator, lease.RunID, job); err != nil {
				return false, err
			}
			if err := s.notifyNix(ctx, tx); err != nil {
				return false, err
			}
			return true, tx.Commit()
		}
		if cancelState != "none" {
			e.Retry = false
		}
		if _, err = tx.ExecContext(ctx, c.query(`DELETE FROM ci_groups WHERE coordinator_pubkey=$1 AND run_id=$2 AND job_id=$3 AND NOT EXISTS (SELECT 1 FROM ci_allocations WHERE run_id=$2 AND job_id=$3 AND attempt>$4)`), s.coordinator, lease.RunID, job, attempt); err != nil {
			return false, err
		}
		if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_allocations SET accepted_result_id=$1,observed_relay=$2,capacity_reserved=0 WHERE allocation_id=$3`), e.ID, e.Relay, e.Allocation); err != nil {
			return false, err
		}
		state := "failed"
		switch e.Conclusion {
		case "success", "neutral":
			state = "accepted"
		case "cancelled":
			state = "cancelled"
		case "skipped":
			state = "skipped"
		}
		if e.Retry {
			state = "pending"
		}
		if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state=$1,result_id=CASE WHEN $1='pending' THEN NULL ELSE $2 END WHERE run_id=$3 AND job_id=$4 AND state IN ('allocated','running','uncertain') AND NOT EXISTS (SELECT 1 FROM ci_allocations WHERE run_id=$3 AND job_id=$4 AND attempt>$5)`), state, e.ID, lease.RunID, job, attempt); err != nil {
			return false, err
		}
		if !e.Retry {
			if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$2 AND prerequisite_job_id=$3 AND frozen_evidence IS NULL`), e.ID, lease.RunID, job); err != nil {
				return false, err
			}
		}
	} else if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state='running' WHERE run_id=$1 AND job_id=$2 AND state='allocated'`), lease.RunID, job); err != nil {
		return false, err
	}
	if e.Terminal || len(e.ReadySteps) > 0 {
		if err := s.notifyNix(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// NixReadyJobs returns only unallocated jobs whose indexed dependencies have
// acquired evidence. The caller evaluates outcome gates separately from data.
func (s *ParityCILedger) NixReadyJobs(ctx context.Context, runID string, limit int) ([]string, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT j.job_id FROM ci_jobs j JOIN ci_runs r ON r.run_id=j.run_id
 WHERE j.run_id=$1 AND r.coordinator_pubkey=$2 AND r.backend='nix' AND r.state='active' AND j.state='pending'
 AND NOT EXISTS(SELECT 1 FROM ci_edges e WHERE e.run_id=j.run_id AND e.job_id=j.job_id AND e.frozen_evidence IS NULL) ORDER BY j.job_id LIMIT $3`), runID, s.coordinator, min(256, max(1, limit)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []string
	for rows.Next() {
		var job string
		if err := rows.Scan(&job); err != nil {
			return nil, err
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// RecordNixReceipt records a positive relay OK without treating it as an
// execution start, terminal result, or release of reserved capacity.
func (s *ParityCILedger) RecordNixReceipt(ctx context.Context, lease ParityCILease, allocation, endpoint string) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, lease, false)
	if err != nil || !ok {
		return false, err
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, c.query(`UPDATE ci_allocations SET acknowledged_at=COALESCE(acknowledged_at,DB_NOW) WHERE allocation_id=$1 AND run_id=$2 RETURNING raw_allocation`), allocation, lease.RunID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, c.query(`INSERT INTO ci_outbox(event_id,destination,payload,next_attempt_at,acknowledged_at) VALUES($1,$2,$3,DB_NOW,DB_NOW) ON CONFLICT DO NOTHING`), allocation, endpoint, raw)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
