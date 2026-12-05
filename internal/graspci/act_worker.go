package graspci

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	Ledger    *store.ParityCILedger
	Publisher NixWorkflowPublisher
	ActKey    nostr.PubKey
	SignAct   func(*nostr.Event) error
	Lane      func(selector string) (config.ActExecutorLane, bool)
	Run       func(context.Context, config.ActExecutorLane, string, string, workflow.ActCell, []byte) (ActInvocationEvidence, error)
	Source    func(context.Context, store.ParityCIRunSnapshot, int) ([]byte, error)
	Authorize func(context.Context, NixPlanBinding) (ActAuthorization, error)
}

func (w *ActWorker) PrepareQueued(_ context.Context, _ Trigger, intent WorkflowIntent, runID string) ([]store.ParityCIPublish, error) {
	var b NixPlanBinding
	if intent.Backend != "act-local" || json.Unmarshal(intent.Binding, &b) != nil {
		return nil, errors.New("invalid queued act binding")
	}
	return w.Publisher.Progress(b, runID, "queued", "", nil, nil, 0)
}

func (w *ActWorker) Execute(ctx context.Context, r store.ParityCIRunSnapshot, lease store.ParityCILease) (ExecutionResult, error) {
	if w.Ledger == nil || w.Lane == nil || w.Run == nil || w.Source == nil || w.Authorize == nil || lease.Fence != 1 || r.Backend != "act-local" {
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
	// Resolve and bound all selectors before starting any cell.
	scratch := 32 << 20
	for _, job := range plan.Jobs {
		for _, cell := range job.Cells {
			lane, ok := w.Lane("act:" + cell.Label)
			if !ok || (b.PRBound && !auth.ConfirmedMaintainer && lane.Isolation != "hardware-vm") {
				return w.Publisher.Terminal(b, r.RunID, "startup_failure", auth.Request, nil, 0)
			}
			scratch = min(scratch, int(lane.Resources.ScratchMiB)<<19)
		}
	}
	source, err := w.Source(ctx, r, scratch)
	if err != nil {
		return ExecutionResult{}, err
	}
	life, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-life.Done():
				return
			case <-t.C:
			}
			active, state, _, ok, e := w.Ledger.RefreshLease(life, lease)
			if e != nil || !ok || state == "cancelling" {
				stop()
				return
			}
			ok, e = w.Ledger.Renew(life, active, time.Minute)
			if e != nil || !ok {
				stop()
				return
			}
		}
	}()
	defer func() { stop(); <-done }()
	var quotes nostr.Tags
	_, out, err := executeActPlan(life, plan, func(jobCtx context.Context, id string, cell workflow.ActCell) (ActInvocationEvidence, error) {
		_, state, _, ok, err := w.Ledger.RefreshLease(ctx, lease)
		if err != nil || !ok || state != "active" {
			return ActInvocationEvidence{}, errors.New("act lease is no longer launchable")
		}
		current, err := w.Authorize(ctx, b)
		if err != nil || !current.Allowed {
			return ActInvocationEvidence{}, errors.New("act authorization changed before cell launch")
		}
		lane, ok := w.Lane("act:" + cell.Label)
		if !ok || (b.PRBound && !current.ConfirmedMaintainer && lane.Isolation != "hardware-vm") {
			return ActInvocationEvidence{}, errors.New("act lane is not eligible at cell launch")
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
	if err != nil {
		return ExecutionResult{}, err
	}
	return w.Publisher.Terminal(b, r.RunID, out, auth.Request, quotes, 0)
}
