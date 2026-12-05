package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/loom"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func QueueGiteaStatus(ctx context.Context, l *store.ParityCILedger, run store.ParityCIRunSnapshot, prefix, conclusion string) (bool, error) {
	intent, err := statusIntent(run, prefix, conclusion)
	if err != nil {
		return false, err
	}
	if intent == nil {
		return false, nil
	}
	return l.QueueCIStatus(ctx, run.RunID, run.Revision, intent.Destination, intent.Payload)
}

func statusIntent(run store.ParityCIRunSnapshot, prefix, conclusion string) (*store.CIStatusIntent, error) {
	if run.Backend == "act-local" {
		var plan struct {
			RefusedRestart bool `json:"refused_restart"`
		}
		if json.Unmarshal([]byte(run.Plan), &plan) == nil && plan.RefusedRestart {
			return nil, nil
		}
	}
	projected := gitea.CommitStatus{Context: loom.Context(prefix, run.WorkflowPath), Description: conclusion}
	switch conclusion {
	case "":
		projected.State = "pending"
		projected.Description = run.State
	case "success", "neutral":
		projected.State = "success"
	case "failure":
		projected.State = "failure"
	case "timed_out", "cancelled", "startup_failure", "skipped":
		projected.State = "error"
	case "interrupted":
		projected.State = "error"
		projected.Description = "interrupted; execution outcome unknown"
	default:
		return nil, errors.New("invalid parity CI conclusion")
	}
	destination, _ := json.Marshal([]string{"gitea", run.Coordinate, run.Commit, projected.Context})
	payload, err := json.Marshal(projected)
	if err != nil {
		return nil, err
	}
	return &store.CIStatusIntent{Destination: string(destination), Payload: payload}, nil
}

// RunGiteaStatusOutbox retries pending status rows independently of relay OK.
// resolve uses the canonical coordinate to find current Gitea placement.
func RunGiteaStatusOutbox(ctx context.Context, l *store.ParityCILedger, writer loom.CommitStatusWriter, resolve func(context.Context, string) (owner, repo string, err error)) error {
	for ctx.Err() == nil {
		due, err := l.DueCIStatuses(ctx, 32)
		if err != nil {
			return err
		}
		for _, d := range due {
			if err := deliverGiteaStatus(ctx, l, writer, resolve, d); err != nil {
				return err
			}
		}
		if len(due) == 32 {
			continue
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
	return ctx.Err()
}
func deliverGiteaStatus(ctx context.Context, l *store.ParityCILedger, writer loom.CommitStatusWriter, resolve func(context.Context, string) (string, string, error), d store.CIStatusDelivery) error {
	var status gitea.CommitStatus
	if err := json.Unmarshal(d.Payload, &status); err != nil {
		return err
	}
	return l.DeliverCIStatus(ctx, d, loom.StatusRetryBackoff(int(d.Attempts)), func(ctx context.Context) error {
		owner, repo, err := resolve(ctx, d.Coordinate)
		if err != nil {
			return err
		}
		return writer.CreateCommitStatus(ctx, owner, repo, d.Commit, status)
	})
}
