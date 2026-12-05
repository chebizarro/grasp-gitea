package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"fiatjaf.com/nostr"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
)

// PreviousNixState returns the previous committed view of this exact
// coordinate and author, including replaced journal entries.
func (s *SQLiteStore) PreviousNixState(ctx context.Context, coordinate, eventID string) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `SELECT prior.raw_event FROM repo_admission prior JOIN repo_admission cur ON cur.event_id=? AND cur.coordinate=prior.coordinate WHERE prior.coordinate=? AND prior.kind=30618 AND prior.accepted_seq<cur.accepted_seq AND json_extract(CAST(prior.raw_event AS TEXT),'$.pubkey')=json_extract(CAST(cur.raw_event AS TEXT),'$.pubkey') ORDER BY prior.created_at DESC,prior.event_id LIMIT 1`, eventID, coordinate).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return raw, err
}

func (s *SQLiteStore) PreviousNixIssueActivity(ctx context.Context, coordinate, current, root string) (int, error) {
	var kind int
	err := s.db.QueryRowContext(ctx, `SELECT prior.kind FROM repo_admission prior JOIN repo_admission cur ON cur.event_id=? AND cur.coordinate=prior.coordinate WHERE prior.coordinate=? AND prior.kind IN (1630,1631,1632) AND prior.accepted_seq<cur.accepted_seq AND EXISTS(SELECT 1 FROM json_each(CAST(prior.raw_event AS TEXT),'$.tags') tag WHERE json_extract(tag.value,'$[0]') IN ('e','E') AND json_extract(tag.value,'$[1]')=?) ORDER BY prior.created_at DESC,prior.event_id LIMIT 1`, current, coordinate, root).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return kind, err
}

// Retained job rows refer to immutable evidence in the exact concluded source.
// No provider event is copied, re-signed or reassigned to the restart run.
func (s *ParityCILedger) retainNixJobs(ctx context.Context, tx *sql.Tx, run ParityCIRun) error {
	var plan struct {
		Source string            `json:"restart_run"`
		Jobs   map[string]string `json:"retained_jobs"`
	}
	if json.Unmarshal([]byte(run.Plan), &plan) != nil || len(plan.Jobs) > 256 {
		return errors.New("invalid Nix restart retention plan")
	}
	c := s.claims
	for job, id := range plan.Jobs {
		if id == "" || plan.Source == "" || plan.Source == run.RunID {
			return errors.New("invalid retained Nix evidence identity")
		}
		ok, err := ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state=(SELECT state FROM ci_jobs WHERE run_id=$1 AND job_id=$2),result_id=$3 WHERE run_id=$4 AND job_id=$2 AND EXISTS(SELECT 1 FROM ci_jobs prior JOIN ci_runs r ON r.run_id=prior.run_id WHERE prior.run_id=$1 AND prior.job_id=$2 AND prior.result_id=$3 AND r.state='concluded' AND r.coordinator_pubkey=$5 AND r.coordinate=$6 AND r.backend='nix')`), plan.Source, job, id, run.RunID, s.coordinator, run.Coordinate))
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("retained Nix result does not match exact source job")
		}
	}
	return nil
}

func (s *ParityCILedger) NixRestartEdges(ctx context.Context, run string) ([]CIPlanEdge, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT e.job_id,e.dependency_name,e.prerequisite_run_id,COALESCE(e.prerequisite_job_id,''),COALESCE(e.prerequisite_step_id,''),COALESCE(e.frozen_evidence,'') FROM ci_edges e JOIN ci_runs r ON r.run_id=e.run_id WHERE e.run_id=$1 AND r.coordinator_pubkey=$2 AND r.state='concluded' AND r.backend='nix' ORDER BY e.job_id,e.dependency_name`), run, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var edges []CIPlanEdge
	for rows.Next() {
		var e CIPlanEdge
		if err := rows.Scan(&e.Job, &e.Name, &e.Run, &e.PrerequisiteJob, &e.Step, &e.Evidence); err != nil {
			return nil, err
		}
		edges = append(edges, e)
	}
	return edges, rows.Err()
}

type NixReuseMatch struct{ RunID string }

func (e *NixReuseMatch) Error() string { return "Nix invocation joined compatible durable work" }

func (s *ParityCILedger) nixReuseMatch(ctx context.Context, tx *sql.Tx, run ParityCIRun) error {
	var doc struct {
		Key string `json:"nix_reuse"`
	}
	if json.Unmarshal([]byte(run.Binding), &doc) != nil {
		return errors.New("invalid Nix reuse binding")
	}
	if doc.Key == "" {
		return nil
	}
	c := s.claims
	field := `json_extract(binding_doc,char(36)||'.nix_reuse')`
	if !c.sqlite {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "grasp-ci:nix-reuse:"+s.coordinator+":"+doc.Key); err != nil {
			return err
		}
		field = `binding_doc::jsonb->>'nix_reuse'`
	}
	var id string
	err := tx.QueryRowContext(ctx, c.query(`SELECT run_id FROM ci_runs WHERE coordinator_pubkey=$1 AND coordinate=$2 AND backend='nix' AND run_id!=$3 AND `+field+`=$4 ORDER BY queued_at DESC,run_id LIMIT 1`), s.coordinator, run.Coordinate, run.RunID, doc.Key).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return &NixReuseMatch{RunID: id}
}

// nixPRSupersession compares authored revision order, not arrival order. The
// queued graph and durable cancellation intents commit together, and the
// old owner's allocation/group records remain intact until provider evidence.
func (s *ParityCILedger) nixPRSupersession(ctx context.Context, tx *sql.Tx, run ParityCIRun) (bool, error) {
	type boundary struct {
		Root    string                      `json:"pr_root"`
		Release string                      `json:"release_address"`
		Trigger struct{ Event nostr.Event } `json:"trigger"`
	}
	type policy struct {
		Supersede bool `json:"supersede_pr"`
	}
	var b boundary
	var p policy
	if json.Unmarshal([]byte(run.Binding), &b) != nil || json.Unmarshal([]byte(run.Plan), &p) != nil {
		return false, errors.New("invalid Nix supersession binding")
	}
	c := s.claims
	if b.Release != "" {
		field := `json_extract(binding_doc,char(36)||'.release_address')`
		if !c.sqlite {
			if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "grasp-ci:nix-release:"+s.coordinator+":"+run.Coordinate+":"+b.Release); err != nil {
				return false, err
			}
			field = `binding_doc::jsonb->>'release_address'`
		}
		var conflict bool
		err := tx.QueryRowContext(ctx, c.query(`SELECT EXISTS(SELECT 1 FROM ci_runs WHERE coordinator_pubkey=$1 AND coordinate=$2 AND backend='nix' AND trigger_id!=$3 AND `+field+`=$4)`), s.coordinator, run.Coordinate, run.TriggerID, b.Release).Scan(&conflict)
		if err != nil || conflict {
			return false, err
		}
	}
	if b.Root == "" {
		return true, nil
	}
	root := `json_extract(binding_doc,char(36)||'.pr_root')`
	if !c.sqlite {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "grasp-ci:nix-pr:"+s.coordinator+":"+run.Coordinate+":"+run.WorkflowPath+":"+b.Root); err != nil {
			return false, err
		}
		root = `binding_doc::jsonb->>'pr_root'`
	}
	rows, err := tx.QueryContext(ctx, c.query(`SELECT run_id,binding_doc,plan_doc,state FROM ci_runs WHERE coordinator_pubkey=$1 AND coordinate=$2 AND workflow_path=$3 AND backend='nix' AND run_id!=$4 AND `+root+`=$5`), s.coordinator, run.Coordinate, run.WorkflowPath, run.RunID, b.Root)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	type candidate struct{ id, doc string }
	var older []candidate
	for rows.Next() {
		var id, doc, spec, state string
		var past boundary
		var opts policy
		if err := rows.Scan(&id, &doc, &spec, &state); err != nil {
			return false, err
		}
		if json.Unmarshal([]byte(doc), &past) != nil || json.Unmarshal([]byte(spec), &opts) != nil {
			return false, errors.New("invalid retained PR supersession binding")
		}
		if past.Trigger.Event.CreatedAt > b.Trigger.Event.CreatedAt || past.Trigger.Event.CreatedAt == b.Trigger.Event.CreatedAt && past.Trigger.Event.ID.Hex() < b.Trigger.Event.ID.Hex() {
			return false, nil
		}
		if p.Supersede && opts.Supersede && past.Trigger.Event.ID != b.Trigger.Event.ID && state != "concluded" && state != "cancelling" {
			older = append(older, candidate{id, doc})
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if err := rows.Close(); err != nil {
		return false, err
	}
	for _, old := range older {
		// A concurrent terminal transition wins; a separate live workflow that
		// still references this run protects it from automatic cancellation.
		var current string
		err := tx.QueryRowContext(ctx, c.query(`UPDATE ci_runs SET revision=revision+1,state='cancelling' WHERE run_id=$1 AND state IN ('queued','active','interrupted') AND NOT EXISTS(SELECT 1 FROM ci_edges e JOIN ci_runs consumer ON consumer.run_id=e.run_id WHERE e.prerequisite_run_id=$1 AND e.run_id!=$1 AND consumer.state NOT IN ('concluded','cancelling')) RETURNING binding_doc`), old.id).Scan(&current)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return false, err
		}
		var doc map[string]json.RawMessage
		if json.Unmarshal([]byte(current), &doc) != nil || doc == nil {
			return false, errors.New("invalid cancelled Nix binding")
		}
		doc["cancel_kind"] = json.RawMessage("9846")
		doc["nix_superseded_by"], _ = json.Marshal(b.Trigger.Event.ID.Hex())
		raw, err := json.Marshal(doc)
		if err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=$1 WHERE run_id=$2`), string(raw), old.id); err != nil {
			return false, err
		}
	}
	return true, nil
}

// RequestNixGroupCancellation stops only the incumbent allocation, never
// transfers the group. The exact signed result remains the release barrier.
func (s *ParityCILedger) RequestNixGroupCancellation(ctx context.Context, l ParityCILease, group string) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, l, true)
	if err != nil || !ok {
		return false, err
	}
	result, err := tx.ExecContext(ctx, c.query(`UPDATE ci_allocations SET cancellation_state='requested' WHERE accepted_result_id IS NULL AND cancellation_state='none' AND EXISTS(SELECT 1 FROM ci_groups g JOIN ci_runs requester ON requester.coordinate=g.coordinate WHERE requester.run_id=$1 AND requester.coordinator_pubkey=g.coordinator_pubkey AND g.coordinator_pubkey=$2 AND g.group_name=$3 AND g.run_id!=$1 AND g.run_id=ci_allocations.run_id AND g.job_id=ci_allocations.job_id AND (g.owner_order<requester.queued_at OR g.owner_order=requester.queued_at AND g.run_id<requester.run_id))`), l.RunID, s.coordinator, group)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 0 {
		if err := s.notifyNix(ctx, tx); err != nil {
			return false, err
		}
	}
	return n != 0, tx.Commit()
}

func (s *ParityCILedger) NixAllocationMaySend(ctx context.Context, run, id string) (bool, error) {
	c := s.claims
	var ok bool
	err := c.db.QueryRowContext(ctx, c.query(`SELECT EXISTS(SELECT 1 FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id WHERE a.run_id=$1 AND a.allocation_id=$2 AND r.coordinator_pubkey=$3 AND r.state IN ('active','interrupted') AND a.cancellation_state='none' AND a.accepted_result_id IS NULL)`), run, id, s.coordinator).Scan(&ok)
	return ok, err
}

type CINixLateOwner struct {
	RunID, AllocationID, Provider string
	Relays                        []string
}

func (s *ParityCILedger) NixLateOwners(ctx context.Context, limit int) ([]CINixLateOwner, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT a.run_id,a.allocation_id,a.provider,a.result_relays FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id WHERE r.coordinator_pubkey=$1 AND r.state='concluded' AND r.backend='nix' AND a.accepted_result_id IS NULL ORDER BY a.cleanup_deadline,a.allocation_id LIMIT $2`), s.coordinator, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []CINixLateOwner
	for rows.Next() {
		var key CINixLateOwner
		var raw string
		if err := rows.Scan(&key.RunID, &key.AllocationID, &key.Provider, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &key.Relays); err != nil {
			return nil, err
		}
		ids = append(ids, key)
	}
	return ids, rows.Err()
}

// AcceptLateNixResult records cleanup evidence for a concluded run. It never
// changes published conclusions, job evidence, or previously released edges.
func (s *ParityCILedger) AcceptLateNixResult(ctx context.Context, run string, e CINixEvidence) (bool, error) {
	if !e.Terminal || e.ID == "" || e.Signer == "" || len(e.Raw) == 0 {
		return false, errors.New("invalid late Nix result")
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var job string
	var attempt int64
	err = tx.QueryRowContext(ctx, c.query(`UPDATE ci_allocations SET accepted_result_id=$1,observed_relay=$2,capacity_reserved=0 WHERE allocation_id=$3 AND run_id=$4 AND provider=$5 AND accepted_result_id IS NULL AND EXISTS(SELECT 1 FROM ci_runs WHERE run_id=$4 AND coordinator_pubkey=$6 AND backend='nix' AND state='concluded') RETURNING job_id,attempt`), e.ID, e.Relay, e.Allocation, run, e.Signer, s.coordinator).Scan(&job, &attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	accepted, err := ciChanged(tx.ExecContext(ctx, c.query(`INSERT INTO ci_evidence(event_id,run_id,job_id,attempt,allocation_id,evidence_type,signer,raw_event,observed_relay,accepted_at) VALUES($1,$2,$3,$4,$5,'terminal',$6,$7,$8,DB_NOW) ON CONFLICT(event_id) DO UPDATE SET attempt=excluded.attempt,allocation_id=excluded.allocation_id,evidence_type=excluded.evidence_type,raw_event=excluded.raw_event,observed_relay=excluded.observed_relay,accepted_at=excluded.accepted_at WHERE ci_evidence.evidence_type='observed' AND ci_evidence.run_id=excluded.run_id AND ci_evidence.job_id=excluded.job_id AND ci_evidence.signer=excluded.signer`), e.ID, run, job, attempt, e.Allocation, e.Signer, e.Raw, e.Relay))
	if err != nil || !accepted {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, c.query(`DELETE FROM ci_groups WHERE coordinator_pubkey=$1 AND run_id=$2 AND job_id=$3 AND NOT EXISTS (SELECT 1 FROM ci_allocations WHERE run_id=$2 AND job_id=$3 AND accepted_result_id IS NULL)`), s.coordinator, run, job); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// NixCapacitySnapshot is advisory for deterministic ordering only. Reservation
// repeats the capacity check under its transaction and provider lock.
func (s *ParityCILedger) NixCapacitySnapshot(ctx context.Context) (map[[2]string]uint64, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT a.provider,a.raw_advertisement FROM ci_allocations a JOIN ci_runs r ON r.run_id=a.run_id WHERE r.coordinator_pubkey=$1 AND a.capacity_reserved>0 AND a.accepted_result_id IS NULL AND a.cleanup_deadline>DB_NOW LIMIT 16385`), s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	slots := map[[2]string]uint64{}
	for n := 0; rows.Next(); n++ {
		if n >= 16384 {
			return nil, ErrCINixCapacityBusy
		}
		var provider string
		var raw []byte
		if err := rows.Scan(&provider, &raw); err != nil {
			return nil, err
		}
		var ad nostr.Event
		if json.Unmarshal(raw, &ad) != nil {
			return nil, errors.New("invalid retained Nix capacity advertisement")
		}
		for _, tag := range ad.Tags {
			if len(tag) > 1 && tag[0] == "d" {
				slots[[2]string{provider, tag[1]}]++
				break
			}
		}
	}
	return slots, rows.Err()
}

type CINixJob struct {
	ID, State, ResultID string
	WaitUntil           time.Time
}

type CINixGate struct {
	Name, Step, Evidence, WorkflowConclusion string
}

type CINixProof struct {
	Raw, Allocation, Advertisement []byte
	Relay                          string
}

// WatchNixCommits wakes shared schedulers on PostgreSQL's commit channel.
// Single-process SQLite uses the coordinator's local wake generation instead.
func (s *ParityCILedger) WatchNixCommits(ctx context.Context, wake func()) error {
	if s.claims.sqlite {
		return nil
	}
	conn, err := s.claims.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `LISTEN grasp_ci_nix_commit`); err != nil {
		return err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		_, _ = conn.ExecContext(cleanup, `UNLISTEN grasp_ci_nix_commit`)
	}()
	wake() // close the subscription-before-load gap
	return conn.Raw(func(driver any) error {
		pg, ok := driver.(*stdlib.Conn)
		if !ok {
			return errors.New("Nix commit listener requires the PostgreSQL pgx driver")
		}
		for ctx.Err() == nil {
			notice, err := pg.Conn().WaitForNotification(ctx)
			if err != nil {
				return err
			}
			if notice.Payload == s.coordinator {
				wake()
			}
		}
		return context.Cause(ctx)
	})
}

func (s *ParityCILedger) notifyNix(ctx context.Context, tx *sql.Tx) error {
	if s.claims.sqlite {
		return nil
	}
	_, err := tx.ExecContext(ctx, `SELECT pg_notify('grasp_ci_nix_commit',$1)`, s.coordinator)
	return err
}

func (s *ParityCILedger) NixRunnable(ctx context.Context, limit int, parked ...string) ([]string, error) {
	c := s.claims
	excluded, err := json.Marshal(parked)
	if err != nil {
		return nil, err
	}
	if len(parked) == 0 {
		excluded = []byte("[]")
	}
	values := `SELECT value FROM json_each($3)`
	if !c.sqlite {
		values = `SELECT jsonb_array_elements_text(CAST($3 AS jsonb))`
	}
	park := nixParkField(c.sqlite)
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT run_id FROM ci_runs WHERE coordinator_pubkey=$1 AND backend='nix' AND (state='queued' OR state IN ('active','interrupted','cancelling','finalizing') AND (lease_until IS NULL OR lease_until<=DB_NOW)) AND (state!='active' OR `+park+`=0 OR `+park+` BETWEEN 1 AND DB_NOW) AND run_id NOT IN (`+values+`) ORDER BY queued_at,run_id LIMIT $2`), s.coordinator, limit, string(excluded))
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

// ParkNixRun releases only scheduler ownership. No allocation is rolled back
// or made retryable; its exact bytes remain independently recoverable.
func nixParkField(sqlite bool) string {
	if sqlite {
		return `COALESCE(CAST(json_extract(binding_doc,char(36)||'.nix_park_until') AS INTEGER),0)`
	}
	return `COALESCE(CAST(binding_doc::jsonb->>'nix_park_until' AS BIGINT),0)`
}
func (s *ParityCILedger) ParkNixRun(ctx context.Context, l ParityCILease, until time.Time) (bool, error) {
	c := s.claims
	ms := int64(-1)
	if !until.IsZero() {
		ms = until.UnixMilli()
	}
	set := `json_set(binding_doc,char(36)||'.nix_park_until',$6)`
	if !c.sqlite {
		set = `jsonb_set(binding_doc::jsonb,'{nix_park_until}',to_jsonb(CAST($6 AS BIGINT)))::text`
	}
	return ciChanged(c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET lease_owner=NULL,lease_until=NULL,binding_doc=`+set+` WHERE run_id=$1 AND coordinator_pubkey=$2 AND backend='nix' AND state='active' AND revision=$3 AND fence=$4 AND lease_owner=$5 AND lease_until>DB_NOW`), l.RunID, s.coordinator, l.Revision, l.Fence, c.owner, ms))
}

// ReleaseNixLease shortens the relinquished fence's deadline on graceful
// shutdown. It cannot change job attempts or release protected ownership.
func (s *ParityCILedger) ReleaseNixLease(ctx context.Context, l ParityCILease) error {
	c := s.claims
	_, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET lease_until=DB_NOW WHERE run_id=$1 AND coordinator_pubkey=$2 AND backend='nix' AND fence=$3 AND lease_owner=$4`), l.RunID, s.coordinator, l.Fence, c.owner)
	return err
}

func (s *ParityCILedger) WakeNixParked(ctx context.Context) error {
	c := s.claims
	set := `json_set(binding_doc,char(36)||'.nix_park_until',0)`
	if !c.sqlite {
		set = `jsonb_set(binding_doc::jsonb,'{nix_park_until}','0'::jsonb)::text`
	}
	_, err := c.db.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=`+set+` WHERE coordinator_pubkey=$1 AND backend='nix' AND lease_owner IS NULL AND state='active' AND `+nixParkField(c.sqlite)+`!=0`), s.coordinator)
	return err
}

func (s *ParityCILedger) NixJobs(ctx context.Context, run string) ([]CINixJob, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT j.job_id,j.state,COALESCE(j.result_id,''),j.wait_until FROM ci_jobs j JOIN ci_runs r ON r.run_id=j.run_id WHERE j.run_id=$1 AND r.coordinator_pubkey=$2 AND r.backend='nix' ORDER BY j.job_id`), run, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var jobs []CINixJob
	for rows.Next() {
		var j CINixJob
		var wait sql.NullInt64
		if err := rows.Scan(&j.ID, &j.State, &j.ResultID, &wait); err != nil {
			return nil, err
		}
		if wait.Valid {
			j.WaitUntil = time.UnixMilli(wait.Int64)
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

func (s *ParityCILedger) NixWait(ctx context.Context, l ParityCILease, job string, deadline time.Time) (time.Time, error) {
	c := s.claims
	var ms int64
	err := c.db.QueryRowContext(ctx, c.query(`UPDATE ci_jobs SET wait_until=COALESCE(wait_until,$1) WHERE run_id=$2 AND job_id=$3 AND state='pending' AND EXISTS(SELECT 1 FROM ci_runs WHERE run_id=$2 AND coordinator_pubkey=$4 AND fence=$5 AND revision=$6 AND lease_owner=$7 AND lease_until>DB_NOW AND state='active') RETURNING wait_until`), deadline.UnixMilli(), l.RunID, job, s.coordinator, l.Fence, l.Revision, c.owner).Scan(&ms)
	return time.UnixMilli(ms), err
}

func (s *ParityCILedger) NixGates(ctx context.Context, run, job string) ([]CINixGate, error) {
	c := s.claims
	rows, err := c.db.QueryContext(ctx, c.query(`SELECT e.dependency_name,COALESCE(e.prerequisite_step_id,''),COALESCE(e.frozen_evidence,''),CASE WHEN e.prerequisite_job_id IS NULL AND r.state='concluded' THEN COALESCE(r.conclusion,'') ELSE '' END FROM ci_edges e JOIN ci_runs r ON r.run_id=e.prerequisite_run_id WHERE e.run_id=$1 AND e.job_id=$2 AND r.coordinator_pubkey=$3 ORDER BY e.dependency_name`), run, job, s.coordinator)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var gates []CINixGate
	for rows.Next() {
		var g CINixGate
		if err := rows.Scan(&g.Name, &g.Step, &g.Evidence, &g.WorkflowConclusion); err != nil {
			return nil, err
		}
		gates = append(gates, g)
	}
	return gates, rows.Err()
}

func (s *ParityCILedger) NixProof(ctx context.Context, id string) (CINixProof, error) {
	c := s.claims
	var p CINixProof
	err := c.db.QueryRowContext(ctx, c.query(`SELECT e.raw_event,e.observed_relay,a.raw_allocation,a.raw_advertisement FROM ci_evidence e JOIN ci_runs r ON r.run_id=e.run_id LEFT JOIN ci_allocations a ON a.allocation_id=e.allocation_id WHERE e.event_id=$1 AND r.coordinator_pubkey=$2`), id, s.coordinator).Scan(&p.Raw, &p.Relay, &p.Allocation, &p.Advertisement)
	return p, err
}

// MarkNixTimeout never forges a provider result. A pure allocation may be
// retried without releasing its exact, independently observable ownership.
func (s *ParityCILedger) MarkNixTimeout(ctx context.Context, l ParityCILease, job, allocation string, retry bool) (bool, error) {
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, l, retry)
	if err != nil || !ok {
		return false, err
	}
	if retry {
		var raw []byte
		if err := tx.QueryRowContext(ctx, c.query(`SELECT raw_allocation FROM ci_allocations WHERE allocation_id=$1 AND run_id=$2 AND job_id=$3 AND accepted_result_id IS NULL`), allocation, l.RunID, job).Scan(&raw); err != nil {
			return false, err
		}
		var ev nostr.Event
		if json.Unmarshal(raw, &ev) != nil {
			return false, errors.New("invalid timeout allocation")
		}
		pure := false
		for _, tag := range ev.Tags {
			if len(tag) > 1 && tag[0] == "nix" && tag[1] == "build" {
				pure = true
			}
		}
		if !pure {
			return false, errors.New("ambiguous effectful allocation cannot be retried")
		}
	}
	state := "uncertain"
	if retry {
		state = "pending"
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state=$1 WHERE run_id=$2 AND job_id=$3 AND state IN ('allocated','running') AND EXISTS(SELECT 1 FROM ci_allocations WHERE allocation_id=$4 AND run_id=$2 AND job_id=$3 AND accepted_result_id IS NULL)`), state, l.RunID, job, allocation))
	if err != nil || !ok {
		return false, err
	}
	if !retry {
		if _, err := tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$2 AND prerequisite_job_id=$3 AND frozen_evidence IS NULL`), "uncertain:"+allocation, l.RunID, job); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// FinishNixJob records a coordinator diagnostic, not provider execution proof.
// Uncertain allocations and reservations are retained for later observation.
func (s *ParityCILedger) FinishNixJob(ctx context.Context, l ParityCILease, job, state string, out []ParityCIPublish) (bool, error) {
	if len(out) == 0 || (state != "skipped" && state != "failed" && state != "cancelled" && state != "uncertain") {
		return false, errors.New("invalid Nix job diagnostic")
	}
	var event nostr.Event
	if json.Unmarshal(out[0].Payload, &event) != nil || event.PubKey.Hex() != s.coordinator || event.Kind != wire.JobResult || !event.CheckID() || !event.VerifySignature() {
		return false, errors.New("invalid signed Nix diagnostic")
	}
	c := s.claims
	tx, err := c.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, l, false)
	if err != nil || !ok {
		return false, err
	}
	ok, err = ciChanged(tx.ExecContext(ctx, c.query(`UPDATE ci_jobs SET state=$1,result_id=$2 WHERE run_id=$3 AND job_id=$4 AND (state='pending' OR $1='uncertain' AND state IN ('allocated','running'))`), state, event.ID.Hex(), l.RunID, job))
	if err != nil || !ok {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, c.query(`INSERT INTO ci_evidence(event_id,run_id,job_id,evidence_type,signer,raw_event,observed_relay,accepted_at) VALUES($1,$2,$3,'diagnostic',$4,$5,$6,DB_NOW)`), event.ID.Hex(), l.RunID, job, s.coordinator, out[0].Payload, out[0].Destination); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, c.query(`UPDATE ci_edges SET frozen_evidence=$1 WHERE prerequisite_run_id=$2 AND prerequisite_job_id=$3 AND frozen_evidence IS NULL`), event.ID.Hex(), l.RunID, job); err != nil {
		return false, err
	}
	if err = s.insertPublications(ctx, tx, out); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// NixProgressTimestamp is metadata from the same transaction as the signed
// progress bytes; a recovered owner must not publish an older revision.
func NixProgressTimestamp(binding string) nostr.Timestamp {
	var doc struct {
		At nostr.Timestamp `json:"nix_progress_at"`
	}
	_ = json.Unmarshal([]byte(binding), &doc)
	return doc.At
}

func (s *ParityCILedger) setNixProgress(ctx context.Context, tx *sql.Tx, run string, out []ParityCIPublish) error {
	if len(out) == 0 {
		return nil
	}
	var ev nostr.Event
	if json.Unmarshal(out[0].Payload, &ev) != nil || ev.Kind != wire.WorkflowProgress {
		return errors.New("invalid Nix progress publication")
	}
	c := s.claims
	var binding string
	if err := tx.QueryRowContext(ctx, c.query(`SELECT binding_doc FROM ci_runs WHERE run_id=$1`), run).Scan(&binding); err != nil {
		return err
	}
	if NixProgressTimestamp(binding) >= ev.CreatedAt {
		return errors.New("Nix progress revision did not advance")
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal([]byte(binding), &doc) != nil || doc == nil {
		return errors.New("invalid Nix progress binding")
	}
	doc["nix_progress_at"], _ = json.Marshal(ev.CreatedAt)
	encoded, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, c.query(`UPDATE ci_runs SET binding_doc=$1 WHERE run_id=$2`), string(encoded), run)
	return err
}

func (s *ParityCILedger) NixProgress(ctx context.Context, l ParityCILease, out []ParityCIPublish) error {
	if len(out) == 0 {
		return nil
	}
	tx, err := s.claims.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ok, err := s.lockNixRun(ctx, tx, l, false)
	if err != nil {
		return err
	}
	if !ok {
		return sql.ErrNoRows
	}
	if err := s.setNixProgress(ctx, tx, l.RunID, out); err != nil {
		return err
	}
	if err := s.insertPublications(ctx, tx, out); err != nil {
		return err
	}
	return tx.Commit()
}
