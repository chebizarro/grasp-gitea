package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ActPlanner shares the repository/trigger resolver with the Nix coordinator;
// it does not share Nix grammar, policy, execution or retry rules.
type ActPlanner struct {
	Resolve func(context.Context, Trigger) ([]NixSource, error)
	Refused func(path string, reason error)
}

type ActPlanDocument struct {
	SchemaVersion  int    `json:"schema_version"`
	Source         []byte `json:"workflow_bytes"`
	Event          string `json:"act_event"`
	RefusedRestart bool   `json:"refused_restart,omitempty"`
	Ref            string `json:"verified_ref,omitempty"`
	Activity       string `json:"verified_activity,omitempty"`
}

func (p ActPlanner) Plan(ctx context.Context, t Trigger) ([]WorkflowIntent, error) {
	return p.plan(ctx, t, false)
}

// PlanRestart is invoked only after intake validates the retained aggregate
// and authorization. It records a diagnostic, never launches or reuses jobs.
func (p ActPlanner) PlanRestart(ctx context.Context, t Trigger, _ nostr.Event) ([]WorkflowIntent, error) {
	if t.Manual == nil || t.Manual.RestartResult == "" {
		return nil, errors.New("restart refusal requires a validated source binding")
	}
	return p.plan(ctx, t, true)
}

func actSourceAuthorized(t Trigger, s NixSource) bool {
	return s.Trusted || t.Manual == nil && s.PRBound && s.Trigger.Kind == workflow.PullRequest
}

func (p ActPlanner) plan(ctx context.Context, t Trigger, refuseRestart bool) ([]WorkflowIntent, error) {
	if p.Resolve == nil {
		return nil, errors.New("act planner has no admitted source resolver")
	}
	if !refuseRestart && t.Manual != nil && t.Manual.RestartResult != "" {
		return nil, errors.New("act restart requires retained prerequisite evidence")
	}
	sources, err := p.Resolve(ctx, t)
	if err != nil {
		return nil, err
	}
	var plans []WorkflowIntent
	for _, s := range sources {
		if !actSourceAuthorized(t, s) {
			continue
		}
		if len(s.ResultRelays) == 0 || len(s.Commits) == 0 || s.Commit != s.Commits[0] {
			continue
		}
		files, err := workflow.DiscoverAct(ctx, s.GitDir, s.Commit, func(path, reason string) { p.refuse(path, errors.New(reason)) })
		if err != nil {
			if errors.Is(err, workflow.ErrInvalidActSource) {
				p.refuse("", err)
				continue
			}
			return nil, err
		}
		for _, file := range files {
			if t.Manual != nil && (t.Manual.Workflow != file.Path || t.Manual.WorkflowSHA256 != file.SHA256) {
				continue
			}
			graph, err := workflow.ParseAct(file.Content)
			if err != nil {
				p.refuse(file.Path, err)
				continue
			}
			event := s.Trigger.Kind
			if t.Manual != nil {
				if s.PRBound {
					event = workflow.PullRequest
				} else if _, ok := graph.Triggers["workflow_dispatch"]; ok {
					event = "workflow_dispatch"
				} else {
					event = workflow.Push
				}
			} else {
				if f := graph.Triggers[event]; s.Trigger.ChangedFiles == nil && (len(f["paths"]) > 0 || len(f["paths-ignore"]) > 0) {
					p.refuse(file.Path, errors.New("changed path evidence unavailable"))
					continue
				}
				if !graph.Triggers.Matches(s.Trigger) {
					continue
				}
			}
			common := nostr.Tags{{"a", t.Coordinate.String(), s.ResultRelays[0]}}
			for _, commit := range s.Commits {
				common = append(common, nostr.Tag{"c", commit})
			}
			common = append(common, nostr.Tag{"w", file.Path, file.SHA256}, nostr.Tag{"o", s.Trigger.Kind})
			if s.Trigger.Ref != "" && !s.PRBound {
				common = append(common, nostr.Tag{"r", s.Trigger.Ref})
			}
			common = append(common, s.Thread...)
			binding, err := json.Marshal(NixPlanBinding{Version: 1, Trigger: t, Common: common, ResultRelays: s.ResultRelays, PRBound: s.PRBound})
			if err != nil {
				return nil, err
			}
			document, err := json.Marshal(ActPlanDocument{SchemaVersion: 1, Source: file.Content, Event: event, RefusedRestart: refuseRestart, Ref: s.Trigger.Ref, Activity: s.Trigger.Activity})
			if err != nil {
				return nil, err
			}
			ref := s.Trigger.Ref
			if s.PRBound {
				ref = ""
			}
			key, err := json.Marshal([]any{s.Trigger.Kind, ref, s.Trigger.Activity, s.Thread})
			if err != nil {
				return nil, err
			}
			intent := WorkflowIntent{Commit: s.Commit, Path: file.Path, SHA256: file.SHA256, Family: "act", Backend: "act-local", Binding: binding, Plan: document, TriggerBinding: string(key)}
			if refuseRestart {
				intent.RestartSource = t.Manual.RestartResult
			}
			for _, j := range graph.Jobs {
				if refuseRestart && t.Manual.RestartJob != "" && t.Manual.RestartJob != j.ID {
					continue
				}
				intent.Jobs = append(intent.Jobs, j.ID)
				if refuseRestart {
					continue
				}
				for _, need := range j.Needs {
					intent.Edges = append(intent.Edges, store.CIPlanEdge{Job: j.ID, Name: need, PrerequisiteJob: need})
				}
			}
			if len(intent.Jobs) > 0 {
				plans = append(plans, intent)
			}
		}
	}
	return plans, nil
}

func (p ActPlanner) refuse(path string, why error) {
	if p.Refused != nil {
		p.Refused(path, fmt.Errorf("act workflow refused: %w", why))
	}
}
