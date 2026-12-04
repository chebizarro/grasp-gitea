package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

func TestStaleNixAttemptCannotChangeReplacementOrEdge(t *testing.T) {
	ctx := t.Context()
	db, err := Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate().Public().Hex()
	ledger, err := db.ParityCILedger(key)
	if err != nil {
		t.Fatal(err)
	}
	r := ParityCIRun{RunID: "run", ClaimKey: "claim", Backend: "nix", Family: "nix", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := ledger.QueueNixWithGraph(ctx, r, nil, nil, []string{"up", "down"}, []CIPlanEdge{{Job: "down", Name: "up#step", PrerequisiteJob: "up", Step: "step"}}); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	l, ok, err := ledger.Claim(ctx, r.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE ci_jobs SET state='allocated' WHERE job_id='up'`); err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"old", "new"} {
		if _, err := db.db.ExecContext(ctx, `INSERT INTO ci_allocations(allocation_id,run_id,job_id,attempt,provider,advertisement_id,raw_advertisement,raw_allocation,inbox_relays,result_relays,start_deadline,cancellation_state) VALUES(?,'run','up',?,'provider','offer',X'00',X'00','[]','[]',1,'none')`, id, i+1); err != nil {
			t.Fatal(err)
		}
	}
	for n, terminal := range []bool{false, true} {
		e := CINixEvidence{Allocation: "old", ID: fmt.Sprint(n), Signer: "provider", Relay: "wss://relay.example/", Raw: []byte("validated-proof"), ReadySteps: []string{"step"}, Terminal: terminal, Conclusion: "success"}
		if ok, err := ledger.AcceptNixEvidence(ctx, l, e); err != nil || !ok {
			t.Fatalf("stale custody: %v %v", ok, err)
		}
		var state string
		var frozen bool
		if err := db.db.QueryRowContext(ctx, `SELECT state FROM ci_jobs WHERE job_id='up'`).Scan(&state); err != nil || state != "allocated" {
			t.Fatalf("stale event changed replacement: %v %v", state, err)
		}
		if err := db.db.QueryRowContext(ctx, `SELECT frozen_evidence IS NOT NULL FROM ci_edges WHERE job_id='down'`).Scan(&frozen); err != nil || frozen {
			t.Fatalf("stale evidence froze edge: %v %v", frozen, err)
		}
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE ci_jobs SET state='uncertain' WHERE job_id='up'`); err != nil {
		t.Fatal(err)
	}
	e := CINixEvidence{Allocation: "new", ID: "current-terminal", Signer: "provider", Relay: "wss://relay.example/", Raw: []byte("validated"), ReadySteps: []string{"step"}, Terminal: true, Conclusion: "success"}
	if ok, err := ledger.AcceptNixEvidence(ctx, l, e); err != nil || !ok {
		t.Fatalf("current terminal: %v %v", ok, err)
	}
	var ready string
	if err := db.db.QueryRowContext(ctx, `SELECT event_id FROM ci_ready_evidence WHERE run_id='run' AND job_id='up' AND attempt=2 AND step_id='step'`).Scan(&ready); err != nil || ready != e.ID {
		t.Fatalf("current terminal readiness missing: %q %v", ready, err)
	}
}

func TestDisabledNixDeliveryLeavesEffectsDurable(t *testing.T) {
	ctx := t.Context()
	db, err := Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	ledger, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	run := strings.Repeat("a", 64)
	r := ParityCIRun{RunID: run, ClaimKey: run, Backend: "nix", Family: "nix", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
	if ok, err := ledger.Queue(ctx, r, nil); err != nil || !ok {
		t.Fatalf("queue: %v %v", ok, err)
	}
	intent := []byte(`{"state":"pending"}`)
	if ok, err := ledger.QueueCIStatus(ctx, run, 0, "gitea", intent); err != nil || !ok {
		t.Fatalf("status: %v %v", ok, err)
	}
	for _, event := range []nostr.Event{{Kind: 9849}, {Kind: 9842, Tags: nostr.Tags{{"r", run}}}, {Kind: 39842, Tags: nostr.Tags{{"d", run}}}, {Kind: 9841, Tags: nostr.Tags{{"q", "39842:" + key.Public().Hex() + ":" + run}}}, {Kind: 19843}} {
		event.CreatedAt = nostr.Now()
		if err := event.Sign(key); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		if err := ledger.QueueRelayPublications(ctx, []ParityCIPublish{{EventID: event.ID.Hex(), Destination: "wss://relay.example/", Payload: b}}); err != nil {
			t.Fatal(err)
		}
	}
	paused := ledger.WithoutNixDeliveries()
	if got, err := paused.DueCIStatuses(ctx, 12); err != nil || len(got) != 0 {
		t.Fatalf("Nix status escaped: %v %v", got, err)
	}
	if got, err := paused.DueRelayDeliveries(ctx, 12); err != nil || len(got) != 1 {
		t.Fatalf("wrong paused relay batch: %d %v", len(got), err)
	} else if ok, err := paused.AckRelayDelivery(ctx, got[0]); err != nil || !ok {
		t.Fatalf("ack non-Nix: %v %v", ok, err)
	}
	if _, ok, err := paused.NextRelayDelivery(ctx); err != nil || ok {
		t.Fatalf("paused Nix items still drive delivery wakes: %v %v", ok, err)
	}
	if got, err := ledger.DueRelayDeliveries(ctx, 12); err != nil || len(got) != 4 {
		t.Fatalf("paused Nix wire effects lost: %d %v", len(got), err)
	}
	if got, err := ledger.DueCIStatuses(ctx, 12); err != nil || len(got) != 1 {
		t.Fatalf("paused Nix status lost: %v %v", got, err)
	}
}

func TestNixPRSupersessionCancelsAndRecoversParkedRevision(t *testing.T) {
	ctx := t.Context()
	db, err := Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coord, author := nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(coord.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	repository := "30617:" + coord.Public().Hex() + ":example"
	root := strings.Repeat("a", 64)
	fixture := func(seq byte, at nostr.Timestamp) ParityCIRun {
		t.Helper()
		event := nostr.Event{Kind: 1619, CreatedAt: at, Tags: nostr.Tags{{"E", root}, {"a", repository}, {"c", strings.Repeat(string(seq), 40)}}}
		if err := event.Sign(author); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string]any{"schema_version": 1, "pr_root": root, "trigger": map[string]any{"Event": event}})
		if err != nil {
			t.Fatal(err)
		}
		id := strings.Repeat(string(seq), 64)
		return ParityCIRun{RunID: id, ClaimKey: id, Coordinate: repository, TriggerID: event.ID.Hex(), Commit: strings.Repeat(string(seq), 40), WorkflowPath: ".grasp/nix/workflows/ci.yaml", WorkflowSHA256: strings.Repeat("a", 64), Family: "nix", Backend: "nix", Binding: string(raw), Plan: `{"schema_version":1,"supersede_pr":true}`}
	}
	now := nostr.Now()
	older, newer, stale := fixture('b', now-2), fixture('c', now-1), fixture('d', now-3)
	queue := func(r ParityCIRun, want bool) {
		t.Helper()
		if got, err := ledger.QueueNixWithGraph(ctx, r, nil, nil, []string{"job"}, nil); err != nil || got != want {
			t.Fatalf("queue=%v want %v: %v", got, want, err)
		}
	}
	queue(older, true)
	lease, ok, err := ledger.Claim(ctx, older.RunID, 0, time.Minute)
	if err != nil || !ok {
		t.Fatalf("claim old: %v %v", ok, err)
	}
	if ok, err := ledger.ParkNixRun(ctx, lease, time.Now().Add(time.Minute)); err != nil || !ok {
		t.Fatalf("park old: %v %v", ok, err)
	}
	queue(newer, true)
	queue(stale, false)
	prior, ok, err := ledger.Run(ctx, older.RunID)
	if err != nil || !ok || prior.State != "cancelling" {
		t.Fatalf("supersession did not mark old revision: %s %v", prior.State, err)
	}
	if _, ok, err := ledger.Recover(ctx, older.RunID, prior.Revision, time.Minute); err != nil || !ok {
		t.Fatalf("parked cancellation cannot recover: %v %v", ok, err)
	}
}

func TestNixLedgerFencedReservationAndReadyEdges(t *testing.T) {
	ctx := t.Context()
	db, err := Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	provider, coord, recipient := nostr.Generate(), nostr.Generate(), nostr.Generate()
	coordinator := coord.Public()
	actor := provider.Public()
	a, err := db.ParityCILedger(coordinator.Hex())
	if err != nil {
		t.Fatal(err)
	}
	b, err := db.ParityCILedger(coordinator.Hex())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := nixprovider.NewCatalog([]nostr.PubKey{actor}, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := nostr.Now()
	endpoint := "wss://relay.example/"
	repository := "30617:" + coordinator.Hex() + ":repo"
	comm := strings.Repeat("a", 40)
	path := ".grasp/nix/workflows/test.yaml"
	hash := strings.Repeat("b", 64)
	makeAllocation := func(run string, revision nostr.Timestamp) nixprovider.SignedAllocation {
		t.Helper()
		ev := nostr.Event{Kind: wire.ProviderOffering, CreatedAt: revision, Tags: nostr.Tags{{"d", "vm"}, {"W", "nix"}, {"S", "nix:x86_64-linux"}, {"allocation-key", "nip44-v2", recipient.Public().Hex(), endpoint}, {"isolation", "hardware-vm"}, {"capacity", "1", "1"}, {"expiration", fmt.Sprint(revision + 1800)}}}
		if err := ev.Sign(provider); err != nil {
			t.Fatal(err)
		}
		if changed, err := catalog.Observe(ctx, ev, endpoint, now); err != nil || !changed {
			t.Fatalf("add advertisement: %v %v", changed, err)
		}
		offer := catalog.Candidates(now, nixprovider.Selection{System: "x86_64-linux"}, nil)[0]
		signed, err := nixprovider.BuildAllocation(now, offer, nixprovider.AllocationRequest{Coordinator: coordinator, Run: run, JobID: "test", Job: &workflow.Job{System: "x86_64-linux", Steps: workflow.Steps{{ID: "test", Run: "test"}}}, Timeout: 60, Common: nostr.Tags{{"a", repository}, {"c", comm}, {"w", path, hash}, {"o", "push"}, {"r", "refs/heads/main"}}, Clones: []string{"https://git.example/repo.git"}, ResultRelays: []string{endpoint}, LatestStart: now + 60}, func(e *nostr.Event) error { return e.Sign(coord) })
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	makeRun := func(ledger *ParityCILedger, id string) ParityCILease {
		t.Helper()
		run := ParityCIRun{RunID: id, ClaimKey: id, Coordinate: repository, TriggerID: strings.Repeat("a", 64), Commit: comm, WorkflowPath: path, WorkflowSHA256: hash, Backend: "nix", Family: "nix", Binding: `{"schema_version":1}`, Plan: `{"schema_version":1}`}
		if ok, err := ledger.QueueNixWithGraph(ctx, run, nil, nil, []string{"test", "next"}, []CIPlanEdge{{Job: "next", Name: "test#test", PrerequisiteJob: "test", Step: "test"}}); err != nil || !ok {
			t.Fatalf("queue: %v %v", ok, err)
		}
		claim, ok, err := ledger.Claim(ctx, id, 0, time.Minute)
		if err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		return claim
	}
	one, two := makeRun(a, strings.Repeat("1", 64)), makeRun(b, strings.Repeat("2", 64))
	first, second := makeAllocation(one.RunID, now-2), makeAllocation(two.RunID, now-1)
	reserve := func(ledger *ParityCILedger, lease ParityCILease, allocation nixprovider.SignedAllocation) (bool, error) {
		return ledger.ReserveNixAllocation(ctx, lease, allocation.Raw, allocation.Advertisement, (now + 120).Time(), (now + 150).Time())
	}
	type attempt struct {
		ledger     *ParityCILedger
		lease      ParityCILease
		allocation nixprovider.SignedAllocation
	}
	type outcome struct {
		attempt
		ok  bool
		err error
	}
	ch := make(chan outcome, 2)
	for _, v := range []attempt{{a, one, first}, {b, two, second}} {
		go func() { ok, err := reserve(v.ledger, v.lease, v.allocation); ch <- outcome{v, ok, err} }()
	}
	var owner, blocked attempt
	for range 2 {
		v := <-ch
		if v.ok && v.err == nil {
			if owner.ledger != nil {
				t.Fatal("capacity double claimed")
			}
			owner = v.attempt
		} else if errors.Is(v.err, ErrCINixCapacityBusy) {
			blocked = v.attempt
		} else {
			t.Fatalf("unexpected capacity attempt: %v %v", v.ok, v.err)
		}
	}
	if owner.ledger == nil || blocked.ledger == nil {
		t.Fatal("capacity did not serialize across ad rotations")
	}
	if ok, err := owner.ledger.RecordNixReceipt(ctx, owner.lease, owner.allocation.ID.Hex(), endpoint); err != nil || !ok {
		t.Fatalf("receive: %v %v", ok, err)
	}
	ready, err := owner.ledger.NixReadyJobs(ctx, owner.lease.RunID, 10)
	if err != nil || len(ready) != 0 {
		t.Fatalf("relay ACK released a step: %v %v", ready, err)
	}
	if _, err := db.db.ExecContext(ctx, `UPDATE ci_runs SET lease_until=1 WHERE run_id=?`, owner.lease.RunID); err != nil {
		t.Fatal(err)
	}
	current, ok, err := blocked.ledger.Recover(ctx, owner.lease.RunID, owner.lease.Revision, time.Minute)
	if err != nil || !ok {
		t.Fatalf("recover: %v %v", ok, err)
	}
	history, err := blocked.ledger.NixAllocations(ctx, owner.lease.RunID)
	if err != nil || len(history) != 1 || !bytes.Equal(history[0].Raw, owner.allocation.Raw) || !history[0].Acknowledged {
		t.Fatalf("recovery lost exact bytes or receipt: %v %v", len(history), err)
	}
	var e nostr.Event
	if err := json.Unmarshal(history[0].Raw, &e); err != nil {
		t.Fatal(err)
	}
	var tags nostr.Tags
	for _, tag := range e.Tags {
		switch tag[0] {
		case "a", "c", "w", "o", "r", "job":
			tags = append(tags, tag)
		case "q":
			if strings.HasPrefix(tag[1], "39842:") {
				tags = append(tags, tag)
			}
		}
	}
	tags = append(tags, nostr.Tag{"q", e.ID.Hex(), endpoint, coordinator.Hex(), "job-allocation"}, nostr.Tag{"conclusion", "success"}, nostr.Tag{"started_at", fmt.Sprint(now)}, nostr.Tag{"step", "test", "Test", "0", "10", "success"})
	result := nostr.Event{Kind: wire.JobResult, CreatedAt: now, Tags: tags}
	if err := result.Sign(provider); err != nil {
		t.Fatal(err)
	}
	obs, err := nixprovider.NewValidator().Validate(ctx, owner.allocation, result, endpoint, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	// The accepted feed may reach the ledger before the exact subscription.
	if err := blocked.ledger.RecordObservedJob(ctx, result.ID.Hex(), current.RunID, "test", result.PubKey.Hex(), endpoint, raw); err != nil {
		t.Fatal(err)
	}
	evidence := CINixEvidence{Allocation: e.ID.Hex(), ID: result.ID.Hex(), Signer: result.PubKey.Hex(), Relay: endpoint, Raw: raw, Terminal: true, Conclusion: obs.Binding.Conclusion, ReadySteps: []string{"test"}}
	if ok, err := owner.ledger.AcceptNixEvidence(ctx, owner.lease, evidence); err != nil || ok {
		t.Fatalf("stale fence retained result: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.AcceptNixEvidence(ctx, current, evidence); err != nil || !ok {
		t.Fatalf("recovery rejected valid result: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.AcceptNixEvidence(ctx, current, evidence); err != nil || ok {
		t.Fatalf("replayed terminal result: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.ReserveNixGroupAllocation(ctx, blocked.lease, blocked.allocation.Raw, blocked.allocation.Advertisement, (now + 120).Time(), (now + 150).Time(), "protected"); err != nil || !ok {
		t.Fatalf("completion did not free capacity: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.ResumeNixRun(ctx, current); err != nil || !ok {
		t.Fatalf("resume remote scheduler: %v %v", ok, err)
	}
	if jobs, err := blocked.ledger.NixReadyJobs(ctx, current.RunID, 10); err != nil || len(jobs) != 1 || jobs[0] != "next" {
		t.Fatalf("scheduler lost the thawed job: %v %v", jobs, err)
	}
	var frozen string
	if err := db.db.QueryRowContext(ctx, `SELECT frozen_evidence FROM ci_edges WHERE run_id=? AND job_id='next'`, owner.lease.RunID).Scan(&frozen); err != nil || frozen != result.ID.Hex() {
		t.Fatalf("step evidence not frozen atomically: %q %v", frozen, err)
	}
	for _, kind := range []nostr.Kind{wire.WorkflowCancel, wire.WorkflowForce} {
		lease, _, _, ok, err := blocked.ledger.RefreshLease(ctx, blocked.lease)
		if err != nil || !ok {
			t.Fatalf("refresh cancellation lease: %v %v", ok, err)
		}
		control := nostr.Event{Kind: kind, CreatedAt: now, Tags: nostr.Tags{{"p", coordinator.Hex()}, {"a", repository}, {"r", lease.RunID}}}
		if err := control.Sign(coord); err != nil {
			t.Fatal(err)
		}
		if _, err := wire.ParseControl(&control); err != nil {
			t.Fatal(err)
		}
		controlRaw, err := json.Marshal(control)
		if err != nil {
			t.Fatal(err)
		}
		if added, err := blocked.ledger.CancelRun(ctx, lease.RunID, lease.Revision, ParityCIControl{EventID: control.ID.Hex(), Coordinate: repository, Author: coordinator.Hex(), Kind: int(kind), CreatedAt: now.Time().UnixMilli(), SourceRelay: endpoint, RawEvent: controlRaw}); err != nil || !added {
			t.Fatalf("cancel run: %v %v", added, err)
		}
		lease, _, _, ok, err = blocked.ledger.RefreshLease(ctx, blocked.lease)
		if err != nil || !ok {
			t.Fatalf("refresh cancelling lease: %v %v", ok, err)
		}
		cancel, err := nixprovider.BuildCancellation(blocked.allocation, now, kind == wire.WorkflowForce, func(e *nostr.Event) error { return e.Sign(coord) })
		if err != nil {
			t.Fatal(err)
		}
		cancelRaw, err := json.Marshal(cancel)
		if err != nil {
			t.Fatal(err)
		}
		if added, err := blocked.ledger.QueueNixCancellation(ctx, lease, blocked.allocation.ID.Hex(), cancelRaw); err != nil || !added {
			t.Fatalf("queue cancellation: %v %v", added, err)
		}
		var queued []byte
		if err := db.db.QueryRowContext(ctx, `SELECT payload FROM ci_outbox WHERE event_id=? AND destination=?`, cancel.ID.Hex(), endpoint).Scan(&queued); err != nil || !bytes.Equal(queued, cancelRaw) {
			t.Fatalf("cancellation outbox changed signed bytes: %v", err)
		}
	}
	var mode string
	var reserved int
	if err := db.db.QueryRowContext(ctx, `SELECT cancellation_state,capacity_reserved FROM ci_allocations WHERE allocation_id=?`, blocked.allocation.ID.Hex()).Scan(&mode, &reserved); err != nil || mode != "forced" || reserved != 1 {
		t.Fatalf("cancellation intent falsely established cleanup: %s %d %v", mode, reserved, err)
	}
	lease, _, _, ok, err := blocked.ledger.RefreshLease(ctx, blocked.lease)
	if err != nil || !ok {
		t.Fatalf("cleanup refresh: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.MarkNixTimeout(ctx, lease, "test", blocked.allocation.ID.Hex(), false); err != nil || !ok {
		t.Fatalf("mark ambiguous: %v %v", ok, err)
	}
	if ok, err := blocked.ledger.Conclude(ctx, lease, "cancelled", nil); err != nil || !ok {
		t.Fatalf("conclude ambiguous: %v %v", ok, err)
	}
	var groupOwner string
	if err := db.db.QueryRowContext(ctx, `SELECT run_id FROM ci_groups WHERE group_name='protected'`).Scan(&groupOwner); err != nil || groupOwner != lease.RunID {
		t.Fatalf("missing protected owner: %q %v", groupOwner, err)
	}
	var pendingAlloc nostr.Event
	if err := json.Unmarshal(blocked.allocation.Raw, &pendingAlloc); err != nil {
		t.Fatal(err)
	}
	var lateTags nostr.Tags
	for _, tag := range pendingAlloc.Tags {
		switch tag[0] {
		case "a", "c", "w", "o", "r", "job":
			lateTags = append(lateTags, tag)
		case "q":
			if strings.HasPrefix(tag[1], "39842:") {
				lateTags = append(lateTags, tag)
			}
		}
	}
	lateTags = append(lateTags, nostr.Tag{"q", pendingAlloc.ID.Hex(), endpoint, coordinator.Hex(), "job-allocation"}, nostr.Tag{"conclusion", "cancelled"}, nostr.Tag{"started_at", fmt.Sprint(now)})
	late := nostr.Event{Kind: wire.JobResult, CreatedAt: now, Tags: lateTags}
	if err := late.Sign(provider); err != nil {
		t.Fatal(err)
	}
	if _, err := nixprovider.NewValidator().Validate(ctx, blocked.allocation, late, endpoint, now, nil); err != nil {
		t.Fatal(err)
	}
	lateRaw, err := json.Marshal(late)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := blocked.ledger.AcceptLateNixResult(ctx, lease.RunID, CINixEvidence{Allocation: pendingAlloc.ID.Hex(), ID: late.ID.Hex(), Signer: late.PubKey.Hex(), Relay: endpoint, Raw: lateRaw, Terminal: true, Conclusion: "cancelled"}); err != nil || !ok {
		t.Fatalf("accept late cleanup: %v %v", ok, err)
	}
	var count int
	if err := db.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ci_groups WHERE group_name='protected'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("signed cleanup did not release group: %d %v", count, err)
	}
	if run, _, err := blocked.ledger.Run(ctx, lease.RunID); err != nil || run.State != "concluded" {
		t.Fatalf("late result reopened concluded run: %v %v", run.State, err)
	}
}
