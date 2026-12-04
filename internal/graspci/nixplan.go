package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// NixSource is returned by an admission-backed resolver. It carries immutable
// Git and validated trigger context, never data taken from an unverified hint.
type NixSource struct {
	GitDir, Commit string
	Commits        []string
	Trigger        workflow.Trigger
	PRBound        bool
	// Thread holds verified PR bindings, or the signed issue/release context
	// tags derived from the accepted activity and repository binding.
	Thread               nostr.Tags
	Clones, ResultRelays []string
}

type NixPlanBinding struct {
	Version      int        `json:"schema_version"`
	Trigger      Trigger    `json:"trigger"`
	Common       nostr.Tags `json:"common"`
	Clones       []string   `json:"clones"`
	ResultRelays []string   `json:"result_relays"`
	PRBound      bool       `json:"pr_bound"`
}

type NixPlanDocument struct {
	Version   int                      `json:"schema_version"`
	Jobs      map[string]*workflow.Job `json:"jobs"`
	Reuse     string                   `json:"reuse"`
	Supersede bool                     `json:"supersede_pr"`
}

type NixPlanner struct {
	Coordinator nostr.PubKey
	Resolve     func(context.Context, Trigger) ([]NixSource, error)
}

func (p NixPlanner) Plan(ctx context.Context, t Trigger) ([]WorkflowIntent, error) {
	if p.Resolve == nil || p.Coordinator == (nostr.PubKey{}) {
		return nil, errors.New("Nix source resolver absent")
	}
	sources, err := p.Resolve(ctx, t)
	if err != nil {
		return nil, err
	}
	if len(sources) > 128 {
		return nil, errors.New("too many trigger source commits")
	}
	var plans []WorkflowIntent
	for _, source := range sources {
		next, err := p.planSource(ctx, t, source)
		if err != nil {
			return nil, err
		}
		plans = append(plans, next...)
		if len(plans) > 256 {
			return nil, errors.New("too many workflow invocations")
		}
	}
	return plans, nil
}

func (p NixPlanner) planSource(ctx context.Context, t Trigger, s NixSource) ([]WorkflowIntent, error) {
	files, err := workflow.Discover(ctx, s.GitDir, s.Commit)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	if len(s.Commits) == 0 {
		s.Commits = []string{s.Commit}
	}
	if s.Commit != s.Commits[0] || len(s.Clones) == 0 || len(s.ResultRelays) == 0 {
		return nil, errors.New("incomplete Nix source binding")
	}
	if peeled, err := workflow.PeelCommit(ctx, s.GitDir, s.Commits); err != nil || peeled != s.Commit {
		return nil, errors.New("workflow source did not peel to the bound commit")
	}
	destinations := make([]string, 0, len(s.ResultRelays))
	for _, endpoint := range s.ResultRelays {
		r, err := relay.NormalizeEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(destinations, r) {
			destinations = append(destinations, r)
		}
	}
	if t.Manual != nil && (!slices.Equal(t.Manual.Commits, s.Commits) || s.Trigger.Kind != workflow.Manual) {
		return nil, errors.New("manual source differs from signed commit context")
	}
	byName := map[string]workflow.File{}
	selected := map[string]bool{}
	var walk func(string) error
	walk = func(name string) error {
		if selected[name] {
			return nil
		}
		file, ok := byName[name]
		if !ok {
			return fmt.Errorf("missing source workflow %q", name)
		}
		selected[name] = true
		for _, need := range file.Workflow.NeedsWorkflows {
			if err := walk(need.File); err != nil {
				return err
			}
		}
		return nil
	}
	for _, f := range files {
		byName[path.Base(f.Path)] = f
	}
	for _, f := range files {
		matches := f.Workflow.On.Matches(s.Trigger)
		if t.Manual != nil {
			matches = f.Path == t.Manual.Workflow && f.SHA256 == t.Manual.WorkflowSHA256
		}
		if matches {
			if err := walk(path.Base(f.Path)); err != nil {
				return nil, err
			}
		}
	}
	names := slices.Sorted(maps.Keys(selected))
	runIDs := map[string]string{}
	intents := map[string]WorkflowIntent{}
	for _, name := range names {
		f := byName[name]
		w := f.Workflow
		common := nostr.Tags{{"a", t.Coordinate.String(), destinations[0]}}
		for _, c := range s.Commits {
			common = append(common, nostr.Tag{"c", c})
		}
		common = append(common, nostr.Tag{"w", f.Path, f.SHA256}, nostr.Tag{"o", s.Trigger.Kind})
		if s.Trigger.Ref != "" && s.Trigger.Kind != workflow.PullRequest {
			common = append(common, nostr.Tag{"r", s.Trigger.Ref})
		}
		common = append(common, s.Thread...)
		triggerKey, _ := json.Marshal([]any{s.Trigger.Kind, s.Trigger.Ref, s.Trigger.Activity, s.Thread})
		jobs := make(map[string]*workflow.Job, len(w.Jobs))
		for id, job := range w.Jobs {
			copy := *job
			jobs[id] = &copy
		}
		if t.Manual != nil && f.Path == t.Manual.Workflow {
			if err := applyNixManualOverrides(t.Event.Tags, jobs); err != nil {
				return nil, err
			}
		}
		binding, err := json.Marshal(NixPlanBinding{Version: 1, Trigger: t, Common: common, Clones: s.Clones, ResultRelays: destinations, PRBound: s.PRBound || s.Trigger.Kind == workflow.PullRequest || t.Manual != nil && t.Manual.PRRoot != ""})
		if err != nil {
			return nil, err
		}
		spec, err := json.Marshal(NixPlanDocument{Version: 1, Jobs: jobs, Reuse: w.Reuse, Supersede: w.Concurrency.CancelSupersededPRRuns == nil || *w.Concurrency.CancelSupersededPRRuns})
		if err != nil {
			return nil, err
		}
		intent := WorkflowIntent{Commit: s.Commit, Path: f.Path, SHA256: f.SHA256, Family: "nix", Backend: "nix", Binding: binding, Plan: spec, TriggerBinding: string(triggerKey), Jobs: slices.Sorted(maps.Keys(jobs))}
		intents[name] = intent
		runIDs[name] = WorkflowRunID(p.Coordinator, t, intent)
	}
	var result []WorkflowIntent
	emitted := map[string]bool{}
	var emit func(string) error
	emit = func(name string) error {
		if emitted[name] {
			return nil
		}
		emitted[name] = true
		f := byName[name]
		w := f.Workflow
		aliases := slices.Sorted(maps.Keys(w.NeedsWorkflows))
		intent := intents[name]
		for _, alias := range aliases {
			if err := emit(w.NeedsWorkflows[alias].File); err != nil {
				return err
			}
		}
		for _, id := range intent.Jobs {
			for _, alias := range aliases {
				dep := w.NeedsWorkflows[alias]
				if dep.Wait != "referenced" {
					intent.Edges = append(intent.Edges, store.CIPlanEdge{Job: id, Name: "workflow:" + alias, Run: runIDs[dep.File]})
				}
			}
			for _, ref := range w.Jobs[id].Needs {
				alias, job, step, err := workflow.SplitNeed(ref)
				if err != nil {
					return err
				}
				upstream := runIDs[name]
				if alias != "" {
					upstream = runIDs[w.NeedsWorkflows[alias].File]
				}
				intent.Edges = append(intent.Edges, store.CIPlanEdge{Job: id, Name: ref, Run: upstream, PrerequisiteJob: job, Step: step})
			}
		}
		result = append(result, intent)
		return nil
	}
	for _, name := range names {
		if err := emit(name); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func applyNixManualOverrides(tags nostr.Tags, jobs map[string]*workflow.Job) error {
	override, err := nixprovider.ManualRequirements(tags)
	if err != nil {
		return err
	}
	for job, requirements := range override {
		if jobs[job] == nil {
			return fmt.Errorf("manual requirements name unknown job")
		}
		jobs[job].Requirements = jobs[job].Requirements.Overlay(requirements)
	}
	for _, tag := range tags {
		if len(tag) < 1 || tag[0] != "x" {
			continue
		}
		if len(tag) < 4 || jobs[tag[3]] == nil {
			return fmt.Errorf("manual environment pin names unknown job")
		}
		jobs[tag[3]].Environment = tag[1]
	}
	return nil
}
