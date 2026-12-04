package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"time"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// ExecutionBackend is an admission/observation boundary, not an executor
// provided by W10. Only the durable launch owner may call it.
type ExecutionBackend interface {
	Execute(context.Context, store.ParityCIRunSnapshot, store.ParityCILease) (ExecutionResult, error)
}

type ExecutionResult struct {
	Conclusion string
	Signed     []store.ParityCIPublish
}

// DriveQueued grants one local launch token. A failed or lost backend call is
// left active for observation recovery; it never returns to the launch queue.
func DriveQueued(ctx context.Context, ledger *store.ParityCILedger, runID, prefix string, authorize func(context.Context, store.ParityCIRunSnapshot) error, backend ExecutionBackend) (bool, error) {
	if backend == nil || authorize == nil {
		return false, errors.New("CI run has no execution backend or final handoff policy")
	}
	run, found, err := ledger.Run(ctx, runID)
	if err != nil || !found || run.State != "queued" {
		return false, err
	}
	if err := authorize(ctx, run); err != nil {
		return false, err
	}
	lease, claimed, err := ledger.Claim(ctx, runID, run.Revision, time.Minute)
	if err != nil || !claimed {
		return false, err
	}
	result, err := backend.Execute(ctx, run, lease)
	if err != nil && !(errors.Is(err, ErrSecretStartupFailure) && result.Conclusion == "startup_failure" && len(result.Signed) > 0) {
		return true, err
	}
	refreshed, state, _, ok, err := ledger.RefreshLease(ctx, lease)
	if err != nil {
		return true, err
	}
	if !ok {
		return true, errors.New("CI executor lost observation lease")
	}
	if state == "cancelling" && result.Conclusion != "cancelled" {
		// The backend may have finished before observing cancellation. The
		// aggregate must still reflect the accepted cancellation, and must be
		// signed only after observed backend completion.
		return true, errors.New("CI cancellation requires a fresh signed aggregate")
	}
	if err := validateTerminalPublications(ledger.CoordinatorIdentity(), runID, result); err != nil {
		return true, err
	}
	projected, err := statusIntent(run, prefix, result.Conclusion)
	if err != nil {
		return true, err
	}
	changed, err := ledger.ConcludeWithStatus(ctx, refreshed, result.Conclusion, result.Signed, projected)
	if err != nil {
		return true, err
	}
	if !changed {
		return true, errors.New("CI finalization lost its revision")
	}
	return true, nil
}

func validateTerminalPublications(coordinator, runID string, result ExecutionResult) error {
	var signedResult string
	for _, publish := range result.Signed {
		var ev nostr.Event
		if err := json.Unmarshal(publish.Payload, &ev); err != nil || ev.ID.Hex() != publish.EventID || !ev.CheckID() || !ev.VerifySignature() {
			return errors.New("invalid signed terminal publication")
		}
		if ev.Kind != wire.WorkflowResult && ev.Kind != wire.WorkflowProgress {
			continue
		}
		workflow, err := wire.ParseWorkflow(&ev, nostr.Now())
		if err != nil || ev.PubKey.Hex() != coordinator || workflow.RunID != runID || workflow.Status != "concluded" || workflow.Conclusion != result.Conclusion {
			return errors.New("terminal workflow publication differs from ledger binding")
		}
		if ev.Kind == wire.WorkflowResult {
			if signedResult != "" && signedResult != ev.ID.Hex() {
				return errors.New("multiple signed workflow results for one attempt")
			}
			signedResult = ev.ID.Hex()
		}
	}
	if signedResult == "" {
		return errors.New("missing signed workflow result")
	}
	return nil
}
