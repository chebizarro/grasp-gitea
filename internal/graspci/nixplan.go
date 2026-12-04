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
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
	"strings"
)

// NixSource is returned by an admission-backed resolver. It carries immutable
// Git and validated trigger context, never data taken from an unverified hint.
type NixSource struct {
	GitDir, Commit string
	Commits        []string
	Trigger        workflow.Trigger
	Trusted        bool
	PRBound        bool
	// Thread holds verified PR bindings, or the signed issue/release context
	// tags derived from the accepted activity and repository binding.
	Thread               nostr.Tags
	Clones, ResultRelays []string
}

type NixPlanBinding struct {
	Version        int        `json:"schema_version"`
	Trigger        Trigger    `json:"trigger"`
	Common         nostr.Tags `json:"common"`
	Clones         []string   `json:"clones"`
	ResultRelays   []string   `json:"result_relays"`
	PRBound        bool       `json:"pr_bound"`
	PRRoot         string     `json:"pr_root,omitempty"`
	ReleaseAddress string     `json:"release_address,omitempty"`
}

type NixPlanDocument struct {
	Version      int                      `json:"schema_version"`
	Jobs         map[string]*workflow.Job `json:"jobs"`
	Reuse        string                   `json:"reuse"`
	RestartRun   string                   `json:"restart_run,omitempty"`
	RetainedJobs map[string]string        `json:"retained_jobs,omitempty"`
	Supersede    bool                     `json:"supersede_pr"`
}

type NixPlanner struct {
	Coordinator   nostr.PubKey
	Ledger        *store.ParityCILedger
	InvalidSource func(error)
	Resolve       func(context.Context, Trigger) ([]NixSource, error)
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
		if errors.Is(err, workflow.ErrInvalidWorkflow) {
			if p.InvalidSource != nil {
				p.InvalidSource(err)
			}
			continue
		}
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

// PlanRestart verifies the retained signed aggregate and exact committed bytes
// again; it never falls back to a fresh invocation after a bad U request.
func (p NixPlanner) PlanRestart(ctx context.Context, t Trigger, signed nostr.Event) ([]WorkflowIntent, error) {
	if p.Ledger == nil || p.Resolve == nil || t.Manual == nil || t.Manual.RestartResult != signed.ID.Hex() || signed.PubKey != p.Coordinator {
		return nil, nil
	}
	result, err := wire.ParseWorkflow(&signed, nostr.Now())
	if err != nil || signed.Kind != wire.WorkflowResult || len(result.Repositories) < 1 || result.Repositories[0] != t.Coordinate.String() {
		return nil, nil
	}
	old, ok, err := p.Ledger.Run(ctx, result.RunID)
	if err != nil || !ok {
		return nil, err
	}
	if old.State != "concluded" || old.Backend != "nix" || old.Commit != result.Commits[0] || old.WorkflowPath != result.Path || old.WorkflowSHA256 != result.SHA256 {
		return nil, nil
	}
	sources, err := p.Resolve(ctx, t)
	if err != nil {
		return nil, err
	}
	if len(sources) != 1 || sources[0].Commit != old.Commit {
		return nil, nil
	}
	source := sources[0]
	files, err := workflow.Discover(ctx, source.GitDir, old.Commit)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(files, func(f workflow.File) bool { return f.Path == old.WorkflowPath && f.SHA256 == old.WorkflowSHA256 }) {
		return nil, nil
	}
	var b NixPlanBinding
	var plan NixPlanDocument
	reader := json.NewDecoder(strings.NewReader(old.Plan))
	reader.UseNumber()
	if json.Unmarshal([]byte(old.Binding), &b) != nil || reader.Decode(&plan) != nil || plan.Version != 1 || b.Version != 1 {
		return nil, errors.New("invalid retained Nix plan")
	}
	if b.PRBound != source.PRBound {
		return nil, nil
	}
	requested, err := NixRestartJobs(plan.Jobs, t.Manual.RestartJob)
	if err != nil {
		return nil, nil
	}
	selected := map[string]*workflow.Job{}
	for _, id := range requested {
		selected[id] = plan.Jobs[id]
	}
	if err := applyNixManualOverrides(t.Event.Tags, selected); err != nil {
		return nil, nil
	}
	jobs, err := p.Ledger.NixJobs(ctx, old.RunID)
	if err != nil {
		return nil, err
	}
	byID := map[string]wire.JobQuote{}
	for _, q := range result.Jobs {
		byID[q.Job] = q
	}
	plan.RestartRun = old.RunID
	plan.RetainedJobs = map[string]string{}
	for _, job := range jobs {
		if selected[job.ID] != nil {
			continue
		}
		quote, ok := byID[job.ID]
		if !ok || quote.EventID != job.ResultID {
			return nil, nil
		}
		proof, err := p.Ledger.NixProof(ctx, job.ResultID)
		if err != nil {
			return nil, err
		}
		var ev nostr.Event
		if json.Unmarshal(proof.Raw, &ev) != nil || wire.VerifyJobQuote(quote, &ev) != nil {
			return nil, nil
		}
		plan.RetainedJobs[job.ID] = job.ResultID
	}
	edges, err := p.Ledger.NixRestartEdges(ctx, old.RunID)
	if err != nil {
		return nil, err
	}
	replayEdges, ok := nixRestartGraph(edges, selected)
	if !ok {
		return nil, nil
	}
	b.Trigger = t
	b.ReleaseAddress = ""
	b.PRRoot = "" // explicit maintainers' manual restarts are never superseded
	b.Clones = source.Clones
	b.ResultRelays = source.ResultRelays
	for i, tag := range b.Common {
		if len(tag) > 0 && tag[0] == "o" {
			b.Common[i] = nostr.Tag{"o", "manual"}
		}
	}
	doc, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, err
	}
	return []WorkflowIntent{{Commit: old.Commit, Path: old.WorkflowPath, SHA256: old.WorkflowSHA256, Family: "nix", Backend: "nix", Binding: raw, Plan: doc, RestartSource: signed.ID.Hex(), TriggerBinding: signed.ID.Hex() + ":" + t.Manual.RestartJob, Jobs: slices.Sorted(maps.Keys(plan.Jobs)), Edges: replayEdges}}, nil
}

// Keep graph topology even for retained consumers. A local prerequisite
// stored against an earlier ancestor can become fresh in a chained replay.
func nixRestartGraph(edges []store.CIPlanEdge, selected map[string]*workflow.Job) ([]store.CIPlanEdge, bool) {
	out := slices.Clone(edges)
	for i, e := range out {
		if selected[e.Job] == nil {
			continue
		}
		alias, _, _, err := workflow.SplitNeed(e.Name)
		local := err == nil && alias == "" && e.PrerequisiteJob != ""
		if local && selected[e.PrerequisiteJob] != nil {
			out[i].Run = ""
			out[i].Evidence = ""
		} else if e.Evidence == "" {
			return nil, false
		}
	}
	return out, true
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
		triggerRef := s.Trigger.Ref
		if s.Trigger.Kind == workflow.PullRequest {
			triggerRef = ""
		} // the signed head revision, not a moving target branch, owns the claim
		triggerKey, _ := json.Marshal([]any{s.Trigger.Kind, triggerRef, s.Trigger.Activity, s.Thread})
		jobs := make(map[string]*workflow.Job, len(w.Jobs))
		for id, job := range w.Jobs {
			copy := *job
			jobs[id] = &copy
		}
		if t.Manual != nil && f.Path == t.Manual.Workflow {
			if err := applyNixManualOverrides(t.Event.Tags, jobs); err != nil {
				return nil, fmt.Errorf("%w: invalid manual overrides", workflow.ErrInvalidWorkflow)
			}
		}
		prRoot := ""
		if s.Trigger.Kind == workflow.PullRequest {
			for _, tag := range s.Thread {
				if len(tag) > 1 && tag[0] == "E" {
					prRoot = tag[1]
					break
				}
			}
		}
		releaseAddress := ""
		if s.Trigger.Kind == workflow.Release {
			for _, tag := range s.Thread {
				if len(tag) > 1 && tag[0] == "a" && strings.HasPrefix(tag[1], "30063:") {
					releaseAddress = tag[1]
				}
			}
		}
		binding, err := json.Marshal(NixPlanBinding{PRRoot: prRoot, ReleaseAddress: releaseAddress, Version: 1, Trigger: t, Common: common, Clones: s.Clones, ResultRelays: destinations, PRBound: s.PRBound || s.Trigger.Kind == workflow.PullRequest || t.Manual != nil && t.Manual.PRRoot != ""})
		if err != nil {
			return nil, err
		}
		spec, err := json.Marshal(NixPlanDocument{Version: 1, Jobs: jobs, Reuse: w.Reuse, Supersede: w.Concurrency.CancelSupersededPRRuns == nil || *w.Concurrency.CancelSupersededPRRuns})
		if err != nil {
			return nil, err
		}
		reuseKey := ""
		if t.Manual == nil && w.Reuse != "never" && (w.Reuse != "oid" || len(s.Commits) <= 2) {
			oid := s.Commit
			if w.Reuse == "oid" && len(s.Commits) == 2 {
				oid = s.Commits[1]
			}
			var contextTags nostr.Tags
			if s.Trigger.Kind != workflow.Push {
				contextTags = s.Thread
			}
			reuse, _ := json.Marshal([]any{t.Coordinate.String(), f.Path, f.SHA256, w.Reuse, oid, s.Trusted, s.PRBound || s.Trigger.Kind == workflow.PullRequest, jobs, contextTags})
			reuseKey = string(reuse)
		}
		intent := WorkflowIntent{NixReuse: reuseKey, Commit: s.Commit, Path: f.Path, SHA256: f.SHA256, Family: "nix", Backend: "nix", Binding: binding, Plan: spec, TriggerBinding: string(triggerKey), Jobs: slices.Sorted(maps.Keys(jobs))}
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
