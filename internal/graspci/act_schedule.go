package graspci

import (
	"context"
	"errors"
	"maps"

	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
)

// ActRunUnit must stop and reap the actual effect before reporting cancelled
// or timed_out. An error represents unavailable evidence, not job failure.
type ActRunUnit func(context.Context, string, workflow.ActCell) (ActInvocationEvidence, error)

type ActJobEvidence struct {
	Job, Conclusion, SkipReason string
	Cells                       []ActInvocationEvidence
}

// ExecuteActPlan consumes the bounded topological order. It is deliberately
// sequential: a failed fast cell can prevent further starts without racing
// another cell's acceptance or teardown.
func ExecuteActPlan(ctx context.Context, p *workflow.ActPlan, run ActRunUnit) ([]ActJobEvidence, string, error) {
	return executeActPlan(ctx, p, run, func(ActJobEvidence) error { return nil })
}

var errActStoppedAtBoundary = errors.New("act stopped between invocations")

func executeActPlan(ctx context.Context, p *workflow.ActPlan, run ActRunUnit, observe func(ActJobEvidence) error) ([]ActJobEvidence, string, error) {
	if p == nil || run == nil {
		return nil, "", errors.New("act execution requires a plan and an isolated runner")
	}
	type state struct{ failed, passed, conditionSkip bool }
	states := make(map[string]state, len(p.Jobs))
	results := make([]ActJobEvidence, 0, len(p.Jobs))
	aggregate := "skipped"
	for _, j := range p.Jobs {
		r := ActJobEvidence{Job: j.ID, Conclusion: "skipped"}
		ancestry := state{passed: true}
		for _, dep := range j.Needs {
			s := states[dep]
			ancestry.failed = ancestry.failed || s.failed
			ancestry.conditionSkip = ancestry.conditionSkip || s.conditionSkip
			ancestry.passed = ancestry.passed && s.passed
		}
		if err := ctx.Err(); err != nil && aggregate != "cancelled" {
			return results, "", errActStoppedAtBoundary
		}
		if aggregate == "cancelled" || !actCondition(j.Condition, ancestry.passed, ancestry.failed) {
			if aggregate != "cancelled" && (j.Condition != "success()" || ancestry.conditionSkip && !ancestry.failed) {
				r.SkipReason = "condition"
			}
			states[j.ID] = state{failed: ancestry.failed, conditionSkip: r.SkipReason == "condition"}
			if err := observe(r); err != nil {
				return results, "", err
			}
			results = append(results, r)
			continue
		}
		r.Conclusion = "success"
		for _, cell := range j.Cells {
			if ctx.Err() != nil {
				return results, "", errActStoppedAtBoundary
			}
			e, err := run(ctx, j.ID, cell)
			if err != nil {
				return results, "", err
			}
			if e.Job != j.ID || !maps.Equal(e.Matrix, cell.Matrix) {
				return results, "", errors.New("act runner returned evidence for another cell")
			}
			r.Cells = append(r.Cells, e)
			switch e.Conclusion {
			case "success":
			case "failure":
				if r.Conclusion != "timed_out" {
					r.Conclusion = "failure"
				}
			case "cancelled", "timed_out":
				r.Conclusion = e.Conclusion
			default:
				return results, "", errors.New("act runner returned an unsupported conclusion")
			}
			if r.Conclusion == "cancelled" || j.FailFast && (r.Conclusion == "timed_out" || r.Conclusion == "failure" && !j.TolerateFailure) {
				break
			}
		}
		switch r.Conclusion {
		case "cancelled", "timed_out":
			aggregate = r.Conclusion
		case "failure":
			if !j.TolerateFailure && aggregate != "timed_out" {
				aggregate = "failure"
			} else if aggregate == "skipped" {
				aggregate = "success"
			}
		case "success":
			if aggregate == "skipped" {
				aggregate = "success"
			}
		}
		states[j.ID] = state{
			passed: r.Conclusion == "success" || r.Conclusion == "failure" && j.TolerateFailure,
			failed: ancestry.failed || r.Conclusion == "timed_out" || r.Conclusion == "failure" && !j.TolerateFailure,
		}
		if err := observe(r); err != nil {
			return results, "", err
		}
		results = append(results, r)
	}
	return results, aggregate, nil
}

func actCondition(expr string, passed, failed bool) bool {
	switch expr {
	case "success()":
		return passed
	case "always()":
		return true
	case "failure()":
		return failed
	default:
		return false
	}
}
