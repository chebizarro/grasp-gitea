package hiveci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/loom"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func (r *Runner) SetSharedClaims(claims *store.CIClaims) { r.sharedClaims = claims }

type sharedStatusDocument struct {
	Version int         `json:"schema_version"`
	Status  loom.Status `json:"status"`
}

func encodeSharedStatus(status loom.Status) string {
	// Status contains only scalar values and a time.Time (zero for this path).
	data, _ := json.Marshal(sharedStatusDocument{Version: 1, Status: status})
	return string(data)
}

func (r *Runner) runSharedLocal(ctx context.Context, mapping store.Mapping, ev *nostr.Event, trigger, commit, workflow string) error {
	if r.statusSink == nil {
		return errors.New("HiveCI status sink not configured")
	}
	ref := localStatusRef(mapping, ev, trigger, commit, workflow)
	status := loom.Status{Ref: ref, State: store.LoomStatusError,
		Description: "hive-ci: outcome unavailable after interrupted local execution",
		Context:     loom.Context(r.statusPrefix, workflow), Source: store.LoomSourceLocalRecovery,
		ProtocolEventID: ref.WorkflowRunID + ":recovery"}
	coordinate := mapping.Pubkey + ":" + mapping.RepoID
	won, err := r.sharedClaims.Claim(ctx, store.CIClaim{
		RunID: ref.WorkflowRunID, Key: store.LegacyCIKey(coordinate, ev.ID.Hex(), commit, workflow, trigger),
		Coordinate: coordinate, TriggerID: ev.ID.Hex(), Commit: commit, Workflow: workflow,
		Backend: "legacy-local", Document: encodeSharedStatus(status),
	})
	if err != nil {
		return fmt.Errorf("persist shared HiveCI execution claim: %w", err)
	}
	if !won {
		return nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	renew := func(ctx context.Context) error {
		ctx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		owned, err := r.sharedClaims.RenewLocal(ctx, ref.WorkflowRunID)
		if err == nil && !owned {
			err = errors.New("shared HiveCI execution lease lost")
		}
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(store.CIClaimLease / 3)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				if err := renew(runCtx); err != nil {
					r.logger.Warn("unable to renew shared HiveCI execution lease", "run", ref.WorkflowRunID, "error", err)
					cancel()
					return
				}
			}
		}
	}()
	pending, pendingErr := r.claimCommitStatus(runCtx, ref, "hive-ci: workflow queued")
	var reason string
	switch {
	case pendingErr != nil:
		pendingErr = fmt.Errorf("persist pending shared HiveCI status: %w", pendingErr)
		status.State, reason = store.LoomStatusError, "unable to persist pending status; act was not started"
	case !pending:
		// An existing legacy status is not permission to run again.
		pendingErr = errors.New("pending HiveCI status was already claimed")
		status.State, reason = store.LoomStatusError, "pending status already claimed; act was not started"
	default:
		var success bool
		success, reason = r.runWorkflow(runCtx, mapping, trigger, commit, workflow, renew)
		status.State = store.LoomStatusFailure
		if success {
			status.State = store.LoomStatusSuccess
		}
	}
	cancel()
	<-done
	status.Source, status.Description, status.ProtocolEventID = store.LoomSourceLocal, "hive-ci: "+reason, ref.WorkflowRunID+":terminal"
	r.mu.Lock()
	r.terminalRetries[ref.WorkflowRunID] = status
	r.mu.Unlock()
	finishCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer stop()
	owned, err := r.retainSharedTerminal(finishCtx, status)
	if err != nil {
		return errors.Join(pendingErr, err)
	}
	r.mu.Lock()
	delete(r.terminalRetries, ref.WorkflowRunID)
	r.mu.Unlock()
	if !owned {
		return pendingErr
	}
	return errors.Join(pendingErr, r.projectSharedStatus(finishCtx, status, 1))
}

func (r *Runner) retainSharedTerminal(ctx context.Context, status loom.Status) (bool, error) {
	conclusion := status.State
	if conclusion == store.LoomStatusError {
		conclusion = "startup_failure"
	}
	return r.sharedClaims.FinishLocal(ctx, status.Ref.WorkflowRunID, conclusion, encodeSharedStatus(status))
}

func (r *Runner) projectSharedStatus(ctx context.Context, status loom.Status, fence int64) error {
	if err := r.statusSink.Set(ctx, status); err != nil {
		return err
	}
	return r.sharedClaims.AckLocal(ctx, status.Ref.WorkflowRunID, fence)
}

func (r *Runner) projectSharedLocal(ctx context.Context) error {
	for {
		projections, err := r.sharedClaims.RecoverLocal(ctx)
		if err != nil {
			return fmt.Errorf("recover shared HiveCI claims: %w", err)
		}
		var failures error
		for _, p := range projections {
			var doc sharedStatusDocument
			if err := json.Unmarshal([]byte(p.Document), &doc); err != nil || doc.Version != 1 || doc.Status.Ref.WorkflowRunID != p.RunID {
				failures = errors.Join(failures, fmt.Errorf("invalid shared HiveCI status document for %s", p.RunID))
				continue
			}
			failures = errors.Join(failures, r.projectSharedStatus(ctx, doc.Status, p.Fence))
		}
		if failures != nil || len(projections) == 0 {
			return failures
		}
	}
}
