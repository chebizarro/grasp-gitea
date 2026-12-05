package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// RunActQueue reacts to local intake and periodically scans local durable
// work for other bridges' commits and expired leases. It does not poll relays.
func (w *ActWorker) RunActQueue(ctx context.Context, prefix string, wake <-chan struct{}, report func(error)) error {
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		ids, err := w.Ledger.ActDue(ctx)
		if err != nil {
			return err
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r, ok, err := w.Ledger.Run(ctx, id)
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			switch r.State {
			case "queued":
				_, err = DriveQueued(ctx, w.Ledger, id, prefix, func(ctx context.Context, r store.ParityCIRunSnapshot) error {
					var b NixPlanBinding
					if err := json.Unmarshal([]byte(r.Binding), &b); err != nil {
						return err
					}
					a, err := w.Authorize(ctx, b)
					if err != nil || (!a.Allowed && !a.PermanentDenial) {
						if postpone := w.Ledger.PostponeAct(ctx, r, time.Minute); postpone != nil {
							return postpone
						}
						if err != nil {
							return err
						}
						return errors.New("act handoff is temporarily blocked")
					}
					return nil
				}, w)
			case "active", "cancelling", "interrupted":
				err = w.recoverAct(ctx, r, prefix)
			}
			if err != nil && ctx.Err() == nil && report != nil {
				report(err)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wake:
		case <-tick.C:
		}
	}
	return ctx.Err()
}

// recoverAct has no reference to an execution function. It either validates
// retained complete receipts or records unknown outcome. A recorded cancel
// request does not by itself establish that an orphaned container stopped.
func (w *ActWorker) recoverAct(ctx context.Context, r store.ParityCIRunSnapshot, prefix string) error {
	l, ok, err := w.Ledger.Recover(ctx, r.RunID, r.Revision, time.Minute)
	if err != nil || !ok {
		return err
	}
	sandboxes, err := w.Ledger.ActSandboxes(ctx, l)
	if err != nil {
		return err
	}
	for job, sandbox := range sandboxes {
		if w.Reap == nil || sandbox.RunID != r.RunID || sandbox.Ledger != w.Ledger.CoordinatorIdentity() {
			return errors.New("act recovery cannot verify sandbox ownership")
		}
		reapCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err := w.Reap(reapCtx, sandbox)
		cancel()
		if err != nil {
			return err
		}
		if err := w.Ledger.ClearActSandbox(ctx, l, job); err != nil {
			return err
		}
	}
	if len(sandboxes) != 0 {
		status, err := statusIntent(r, prefix, "interrupted")
		if err != nil {
			return err
		}
		_, err = w.Ledger.InterruptAct(ctx, l, status)
		return err
	}
	var b NixPlanBinding
	var d ActPlanDocument
	if json.Unmarshal([]byte(r.Binding), &b) != nil || json.Unmarshal([]byte(r.Plan), &d) != nil || len(b.ResultRelays) == 0 {
		return errors.New("invalid act recovery binding")
	}
	plan, err := workflow.ParseAct(d.Source)
	if err != nil {
		return err
	}
	receipts, err := w.Ledger.ActJobReceipts(ctx, r.RunID)
	if err != nil {
		return err
	}
	conclusions := make(map[string]string, len(receipts))
	var quotes nostr.Tags
	observedCancellation := false
	for _, receipt := range receipts {
		var ev nostr.Event
		if err := json.Unmarshal(receipt.Raw, &ev); err != nil {
			return err
		}
		j, err := wire.ParseJobBinding(&ev, nil, nostr.Now())
		if err != nil || !ev.VerifySignature() || j.Coordinator != w.Publisher.Key.Hex() || j.RunID != r.RunID || j.Job != receipt.Job || j.Repository != r.Coordinate || j.Commit != r.Commit || j.Workflow != r.WorkflowPath || j.WorkflowSHA256 != r.WorkflowSHA256 || j.AllocID != "" {
			return errors.New("invalid retained act job receipt")
		}
		var conclusion string
		var notStarted bool
		for _, tag := range ev.Tags {
			if len(tag) > 1 && tag[0] == "exec-termination" && tag[1] == "not_started" {
				notStarted = true
			}
			if len(tag) > 1 && tag[0] == "conclusion" {
				conclusion = tag[1]
			}
		}
		coordinatorDiagnostic := conclusion == "skipped" || (d.RefusedRestart && conclusion == "startup_failure" && notStarted)
		if coordinatorDiagnostic && ev.PubKey != w.Publisher.Key || !coordinatorDiagnostic && ev.PubKey != w.ActKey {
			return errors.New("wrong retained act job signer")
		}
		conclusions[j.Job] = conclusion
		observedCancellation = observedCancellation || conclusion == "cancelled"
		quotes = append(quotes, nostr.Tag{"q", ev.ID.Hex(), b.ResultRelays[0], ev.PubKey.Hex(), j.Job, conclusion})
	}
	expected := len(plan.Jobs)
	if d.RefusedRestart && b.Trigger.Manual != nil && b.Trigger.Manual.RestartJob != "" {
		expected = 1
	}
	result := "skipped"
	if r.State == "cancelling" && (r.Fence == 0 || observedCancellation || len(conclusions) == expected) {
		result = "cancelled"
	} else if len(conclusions) != expected {
		status, err := statusIntent(r, prefix, "interrupted")
		if err != nil {
			return err
		}
		_, err = w.Ledger.InterruptAct(ctx, l, status)
		return err
	} else if d.RefusedRestart {
		for _, c := range conclusions {
			if c != "startup_failure" {
				return errors.New("invalid recovered act refusal")
			}
		}
		result = "startup_failure"
	} else {
		for _, job := range plan.Jobs {
			switch c := conclusions[job.ID]; c {
			case "cancelled", "timed_out":
				result = c
			case "failure":
				if result != "timed_out" && result != "cancelled" && !job.TolerateFailure {
					result = "failure"
				} else if result == "skipped" {
					result = "success"
				}
			case "success":
				if result == "skipped" {
					result = "success"
				}
			case "skipped":
			default:
				return errors.New("invalid recovered act job conclusion")
			}
		}
	}
	var frozen struct {
		Request *store.ParityCIControl `json:"act_request"`
	}
	if err := json.Unmarshal([]byte(r.Binding), &frozen); err != nil {
		return err
	}
	if w.RequestRequired && b.Trigger.Manual == nil && r.Fence != 0 && frozen.Request == nil {
		status, err := statusIntent(r, prefix, "interrupted")
		if err != nil {
			return err
		}
		_, err = w.Ledger.InterruptAct(ctx, l, status)
		return err
	}
	terminal, err := w.terminalAct(ctx, b, l, result, frozen.Request, quotes)
	if err != nil {
		return err
	}
	status, err := statusIntent(r, prefix, result)
	if err != nil {
		return err
	}
	_, err = w.Ledger.ConcludeWithStatus(ctx, l, result, terminal.Signed, status)
	return err
}
