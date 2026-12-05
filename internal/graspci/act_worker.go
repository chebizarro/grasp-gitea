package graspci

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ActWorker executes only under DriveQueued's durable launch claim. Recovered
// attempts must be handled by a separate receipt-only path, never Execute.
// Startup must supply both current authorization and a credential-free source.
type ActAuthorization struct {
	Allowed, ConfirmedMaintainer bool
	Request                      *store.ParityCIControl
}

type ActWorker struct {
	RequestRequired bool
	Ledger          *store.ParityCILedger
	Publisher       NixWorkflowPublisher
	ActKey          nostr.PubKey
	SignAct         func(*nostr.Event) error
	Lane            func(selector string) (config.ActExecutorLane, bool)
	Acting          func(context.Context, NixPlanBinding)
	Release         func(context.Context, NixPlanBinding, *RunSecretKeys, []string) (map[string][]byte, error)
	RunGuarded      func(context.Context, config.ActExecutorLane, string, string, workflow.ActCell, []byte, map[string][]byte, ActLaunch) (ActInvocationEvidence, error)
	Run             func(context.Context, config.ActExecutorLane, string, string, workflow.ActCell, []byte) (ActInvocationEvidence, error)
	Source          func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error)
	Authorize       func(context.Context, NixPlanBinding) (ActAuthorization, error)
}

func clearActSecretValues(values map[string][]byte) {
	for _, value := range values {
		clear(value)
	}
}
func actSecretValuesComplete(names []string, values map[string][]byte) bool {
	for _, name := range names {
		if !actSecretValueValid(values[name]) {
			return false
		}
	}
	return true
}

func actHandoffAllowed(prBound, requiresSecrets bool, lane config.ActExecutorLane, frozen, current ActAuthorization) bool {
	if !current.Allowed || (requiresSecrets && (prBound || !current.ConfirmedMaintainer)) || (prBound && !current.ConfirmedMaintainer && lane.Isolation != "hardware-vm") {
		return false
	}
	if frozen.Request == nil || current.Request == nil {
		return frozen.Request == nil && current.Request == nil
	}
	return frozen.Request.EventID == current.Request.EventID
}

func (w *ActWorker) terminalAct(ctx context.Context, b NixPlanBinding, lease store.ParityCILease, conclusion string, request *store.ParityCIControl, quotes nostr.Tags) (ExecutionResult, error) {
	_, _, binding, ok, err := w.Ledger.RefreshLease(ctx, lease)
	if err != nil || !ok {
		return ExecutionResult{}, errors.New("act terminal progress lost its lease")
	}
	last := store.NixProgressTimestamp(binding)
	if last >= nostr.Now() {
		if last > nostr.Now()+1 {
			return ExecutionResult{}, errors.New("act progress clock is ahead of the execution clock")
		}
		timer := time.NewTimer(time.Until(time.Unix(int64(last)+1, 0)))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ExecutionResult{}, ctx.Err()
		case <-timer.C:
		}
	}
	return w.Publisher.Terminal(b, lease.RunID, conclusion, request, quotes, last)
}

func (w *ActWorker) PrepareQueued(_ context.Context, _ Trigger, intent WorkflowIntent, runID string) ([]store.ParityCIPublish, error) {
	var b NixPlanBinding
	if intent.Backend != "act-local" || json.Unmarshal(intent.Binding, &b) != nil {
		return nil, errors.New("invalid queued act binding")
	}
	var doc ActPlanDocument
	if err := json.Unmarshal(intent.Plan, &doc); err != nil {
		return nil, err
	}
	if doc.RefusedRestart {
		return nil, nil
	} // publish only terminal diagnostics, never queued execution
	return w.Publisher.Progress(b, runID, "queued", "", nil, nil, 0)
}

func (w *ActWorker) refuseRestart(ctx context.Context, b NixPlanBinding, lease store.ParityCILease, p *workflow.ActPlan) (ExecutionResult, error) {
	if b.Trigger.Manual == nil || b.Trigger.Manual.RestartResult == "" {
		return ExecutionResult{}, errors.New("unbound act restart refusal")
	}
	var quotes nostr.Tags
	for _, job := range p.Jobs {
		if key := b.Trigger.Manual.RestartJob; key != "" && key != job.ID {
			continue
		}
		ev, err := SignActRestartRefusal(b.Common, w.Publisher.Key, lease.RunID, b.ResultRelays[0], job.ID, nostr.Now(), w.Publisher.Sign)
		if err != nil {
			return ExecutionResult{}, err
		}
		pub, err := nixPublications(ev, b.ResultRelays)
		if err != nil {
			return ExecutionResult{}, err
		}
		stored, err := w.Ledger.RecordActJob(ctx, lease, store.ActJobReceipt{Job: job.ID, EventID: ev.ID.Hex(), Author: ev.PubKey.Hex(), State: "failed", Relay: b.ResultRelays[0], Raw: pub[0].Payload}, pub)
		if err != nil || !stored {
			return ExecutionResult{}, errors.New("act restart diagnostic could not be persisted")
		}
		quotes = append(quotes, nostr.Tag{"q", ev.ID.Hex(), b.ResultRelays[0], ev.PubKey.Hex(), job.ID, "startup_failure"})
	}
	if len(quotes) == 0 {
		return ExecutionResult{}, errors.New("act restart diagnostic names no declared jobs")
	}
	return w.terminalAct(ctx, b, lease, "startup_failure", nil, quotes)
}

func (w *ActWorker) Execute(ctx context.Context, r store.ParityCIRunSnapshot, lease store.ParityCILease) (ExecutionResult, error) {
	if w.Ledger == nil || w.Lane == nil || (w.Run == nil && w.RunGuarded == nil) || w.Source == nil || w.Authorize == nil || lease.Fence != 1 || r.Backend != "act-local" {
		return ExecutionResult{}, errors.New("act worker lacks a local launch binding")
	}
	var b NixPlanBinding
	var doc ActPlanDocument
	if json.Unmarshal([]byte(r.Binding), &b) != nil || b.Version != 1 || len(b.ResultRelays) == 0 || json.Unmarshal([]byte(r.Plan), &doc) != nil || doc.SchemaVersion != 1 || fmt.Sprintf("%x", sha256.Sum256(doc.Source)) != r.WorkflowSHA256 {
		return ExecutionResult{}, errors.New("invalid retained act workflow")
	}
	plan, err := workflow.ParseAct(doc.Source)
	if err != nil {
		return ExecutionResult{}, err
	}
	auth, err := w.Authorize(ctx, b)
	if err != nil {
		return ExecutionResult{}, err
	}
	if !auth.Allowed {
		return ExecutionResult{}, errors.New("act authorization changed before handoff")
	}
	if doc.RefusedRestart {
		return w.refuseRestart(ctx, b, lease, plan)
	}
	if err := w.Ledger.FreezeActRequest(ctx, lease, auth.Request); err != nil {
		return ExecutionResult{}, err
	}
	// Resolve and bound all selectors before starting any cell.
	scratch := 32 << 20
	secretNames := map[string]bool{}
	for _, job := range plan.Jobs {
		for _, cell := range job.Cells {
			lane, ok := w.Lane("act:" + cell.Label)
			if !ok || (b.PRBound && !auth.ConfirmedMaintainer && lane.Isolation != "hardware-vm") {
				return w.terminalAct(ctx, b, lease, "startup_failure", auth.Request, nil)
			}
			scratch = min(scratch, int(lane.Resources.ScratchMiB)<<19)
			for _, name := range cell.SecretNames() {
				secretNames[name] = true
			}
		}
	}
	source, err := w.Source(ctx, r, scratch)
	if err != nil {
		return ExecutionResult{}, err
	}
	if len(secretNames) > 0 && (b.PRBound || !auth.ConfirmedMaintainer || w.Release == nil || w.RunGuarded == nil) {
		return w.terminalAct(ctx, b, lease, "startup_failure", auth.Request, nil)
	}
	life, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		progressStarted := false
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-t.C:
			}
			active, state, binding, ok, e := w.Ledger.RefreshLease(life, lease)
			if e != nil || !ok || state == "cancelling" {
				stop()
				return
			}
			last := store.NixProgressTimestamp(binding)
			if !progressStarted || nostr.Now()-last >= 900 {
				out, err := w.Publisher.Progress(b, r.RunID, "in_progress", "", auth.Request, nil, last)
				if err != nil {
					stop()
					return
				}
				if len(out) > 0 {
					if err := w.Ledger.ActProgress(life, active, out); err != nil {
						stop()
						return
					}
					progressStarted = true
				}
			}
			ok, e = w.Ledger.Renew(life, active, time.Minute)
			if e != nil || !ok {
				stop()
				return
			}
		}
	}()
	defer func() { stop(); <-done }()
	keys := &RunSecretKeys{}
	defer keys.Close()
	var preflightRevision string
	if len(secretNames) > 0 {
		names := slices.Sorted(maps.Keys(secretNames))
		values, err := w.Release(life, b, keys, names)
		complete := actSecretValuesComplete(names, values)
		clearActSecretValues(values)
		preflightRevision = keys.revisions[r.Coordinate]
		if err != nil || !complete || preflightRevision == "" || life.Err() != nil {
			keys.Close()
			stop()
			<-done
			_, state, _, owned, leaseErr := w.Ledger.RefreshLease(ctx, lease)
			if leaseErr != nil || !owned {
				return ExecutionResult{}, ErrSecretStartupFailure
			}
			if state == "cancelling" {
				return w.terminalAct(ctx, b, lease, "cancelled", auth.Request, nil)
			}
			return w.terminalAct(ctx, b, lease, "startup_failure", auth.Request, nil)
		}
	}
	if w.Acting != nil && life.Err() == nil {
		w.Acting(life, b)
	}
	var quotes nostr.Tags
	_, out, err := executeActPlan(life, plan, func(jobCtx context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		_, state, _, ok, err := w.Ledger.RefreshLease(ctx, lease)
		if err == nil && ok && state == "cancelling" {
			return ActInvocationEvidence{}, errActStoppedAtBoundary
		}
		if err != nil || !ok || state != "active" {
			return ActInvocationEvidence{}, errors.New("act lease is no longer launchable")
		}
		current, err := w.Authorize(jobCtx, b)
		if err != nil || !current.Allowed {
			return ActInvocationEvidence{}, errors.New("act authorization changed before cell launch")
		}
		lane, ok := w.Lane("act:" + cell.Label)
		if !ok || (b.PRBound && !current.ConfirmedMaintainer && lane.Isolation != "hardware-vm") {
			return ActInvocationEvidence{}, errors.New("act lane is not eligible at cell launch")
		}
		var values map[string][]byte
		if names := cell.SecretNames(); len(names) > 0 {
			if b.PRBound || !current.ConfirmedMaintainer {
				return ActInvocationEvidence{}, ErrSecretStartupFailure
			}
			frontier, err := w.Ledger.SecretFrontier(jobCtx, r.Coordinate)
			if err != nil || store.CISecretRevision(frontier) != preflightRevision {
				return ActInvocationEvidence{}, ErrSecretStartupFailure
			}
			values, err = w.Release(jobCtx, b, keys, names)
			defer clearActSecretValues(values)
			if err != nil || !actSecretValuesComplete(names, values) || keys.revisions[r.Coordinate] != preflightRevision {
				return ActInvocationEvidence{}, ErrSecretStartupFailure
			}
		}
		reserve := func(launch context.Context, start func() error) error {
			current, err := w.Authorize(launch, b)
			if err != nil || !actHandoffAllowed(b.PRBound, len(values) > 0, lane, auth, current) {
				return errors.New("act authorization changed at launch boundary")
			}
			ok, err := w.Ledger.ReserveActCell(launch, lease, id)
			if err != nil {
				return err
			}
			if !ok {
				return errActStoppedAtBoundary
			}
			if preflightRevision != "" {
				err := w.Ledger.StartActSecretCell(launch, lease, id, preflightRevision, start)
				if errors.Is(err, store.ErrCISecretFrontierChanged) {
					return ErrSecretStartupFailure
				}
				return err
			}
			return start()
		}
		if w.RunGuarded != nil {
			return w.RunGuarded(jobCtx, lane, id, doc.Event, cell, source, values, reserve)
		}
		if err := reserve(jobCtx, func() error { return nil }); err != nil {
			return ActInvocationEvidence{}, err
		}
		return w.Run(jobCtx, lane, id, doc.Event, cell, source)
	}, func(job ActJobEvidence) error {
		active, state, _, ok, err := w.Ledger.RefreshLease(ctx, lease)
		if err != nil || !ok {
			return errors.New("act receipt lost its launch fence")
		}
		if job.Conclusion == "cancelled" && state != "cancelling" {
			return errors.New("act teardown lacks accepted cancellation control")
		}
		now := nostr.Now()
		var ev nostr.Event
		if job.Conclusion == "skipped" {
			ev, err = SignActSkippedJob(b.Common, w.Publisher.Key, r.RunID, b.ResultRelays[0], job, now, w.Publisher.Sign)
		} else {
			ev, err = SignActJobResult(b.Common, w.Publisher.Key, w.ActKey, r.RunID, b.ResultRelays[0], job, now, w.SignAct)
		}
		if err != nil {
			return err
		}
		pub, err := nixPublications(ev, b.ResultRelays)
		if err != nil {
			return err
		}
		state = "accepted"
		switch job.Conclusion {
		case "failure", "timed_out":
			state = "failed"
		case "skipped", "cancelled":
			state = job.Conclusion
		}
		ok, err = w.Ledger.RecordActJob(ctx, active, store.ActJobReceipt{Job: job.Job, EventID: ev.ID.Hex(), Author: ev.PubKey.Hex(), State: state, Relay: b.ResultRelays[0], Raw: pub[0].Payload}, pub)
		if err != nil || !ok {
			return errors.New("act job receipt was not committed")
		}
		quotes = append(quotes, nostr.Tag{"q", ev.ID.Hex(), b.ResultRelays[0], ev.PubKey.Hex(), job.Job, job.Conclusion})
		return nil
	})
	keys.Close()
	stop()
	<-done
	_, state, _, ok, readErr := w.Ledger.RefreshLease(ctx, lease)
	if readErr == nil && ok && state == "active" && errors.Is(err, ErrSecretStartupFailure) {
		out = "startup_failure"
		err = nil
	}
	if readErr == nil && ok && state == "cancelling" && (err == nil || errors.Is(err, errActStoppedAtBoundary) || errors.Is(err, ErrSecretStartupFailure) || errors.Is(err, store.ErrCIActLaunchDenied)) {
		out = "cancelled"
		err = nil
	}
	if err != nil {
		return ExecutionResult{}, err
	}
	return w.terminalAct(ctx, b, lease, out, auth.Request, quotes)
}
