package graspci

import (
	"fmt"
	"slices"
	"strconv"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

type NixPrerequisite struct {
	// Outcome denotes a terminal job/workflow outcome or a step outcome. A
	// gate without authoritative evidence must not be assigned an outcome.
	Outcome                 string
	ConditionSkip           bool
	StepReady               bool
	Observation             *nixprovider.Observation
	EventKind               nostr.Kind
	ObservedRelay, Provider string
}

type NixGateDecision struct {
	Ready, Waiting, ConditionSkipped bool
	Diagnostic                       string
	Inputs                           nostr.Tags
}

// EvaluateNixGates decides from one frozen set of prerequisite bindings. It
// keeps condition predicates, success gates and materialization separate.
func EvaluateNixGates(job *workflow.Job, gates map[string]NixPrerequisite) NixGateDecision {
	if job == nil {
		return NixGateDecision{Diagnostic: "missing job definition"}
	}
	missing := false
	for name, g := range gates {
		if len(name) < 9 || name[:9] != "workflow:" {
			continue
		}
		if g.Outcome == "" {
			missing = true
			continue
		}
		if g.Outcome != "success" {
			return NixGateDecision{Diagnostic: "prerequisite workflow did not succeed"}
		}
	}
	outcomes := make(map[string]workflow.Evidence, len(job.Needs))
	for _, ref := range job.Needs {
		g := gates[ref]
		if g.Outcome == "" {
			missing = true
			continue
		}
		_, _, step, err := workflow.SplitNeed(ref)
		if err != nil {
			return NixGateDecision{Diagnostic: "invalid bound dependency"}
		}
		if job.If == nil && (step != "" && !g.StepReady || step == "" && g.Outcome != "success") {
			if g.ConditionSkip {
				return NixGateDecision{ConditionSkipped: true}
			}
			return NixGateDecision{Diagnostic: "dependency did not establish successful evidence"}
		}
		value := workflow.Evidence{Outcome: g.Outcome}
		if g.EventKind == wire.JobResult && g.Observation != nil && !g.Observation.NotStarted && step == "" {
			value.Outputs = g.Observation.Outputs
		}
		outcomes[ref] = value
	}
	if missing {
		return NixGateDecision{Waiting: true}
	}
	if job.If != nil && !job.If.Match(outcomes) {
		return NixGateDecision{ConditionSkipped: true}
	}
	inputNames := job.Needs
	if job.Inputs != nil {
		inputNames = job.Inputs.Names
	}
	var inputs nostr.Tags
	for _, name := range inputNames {
		g := gates[name]
		var selection workflow.InputSelection
		if job.Inputs != nil {
			selection = job.Inputs.Selection[name]
		}
		tag, err := nixInputTag(name, g, selection)
		if err != nil {
			return NixGateDecision{Diagnostic: err.Error()}
		}
		inputs = append(inputs, tag)
	}
	return NixGateDecision{Ready: true, Inputs: inputs}
}

func nixInputTag(name string, g NixPrerequisite, selection workflow.InputSelection) (nostr.Tag, error) {
	_, _, step, err := workflow.SplitNeed(name)
	if err != nil {
		return nil, err
	}
	if g.Observation == nil || g.Observation.EventID == (nostr.ID{}) || g.Observation.Binding.AllocID == "" || g.Observation.NotStarted {
		return nil, fmt.Errorf("input %q has no allocated provider evidence", name)
	}
	o := g.Observation
	if step != "" && !o.Steps[step].Ready || step == "" && (g.EventKind != wire.JobResult || g.Outcome != "success" && !selection.AllowFailure) {
		return nil, fmt.Errorf("input %q has no qualifying outcome", name)
	}
	for artifact, policy := range selection.Artifacts {
		found := false
		for k := range o.Artifacts {
			if k.Name == artifact && (step == "" || k.Step == step) {
				found = true
				break
			}
		}
		if !found && policy == "required" {
			return nil, fmt.Errorf("input %q omitted a required artifact", name)
		}
	}
	for key, policy := range selection.Outputs {
		if _, ok := o.Outputs[key]; !ok && policy == "required" {
			return nil, fmt.Errorf("input %q omitted a required output", name)
		}
	}
	relayURL, err := relay.NormalizeEndpoint(g.ObservedRelay)
	if err != nil {
		return nil, err
	}
	if provider, err := nostr.PubKeyFromHex(g.Provider); err != nil || provider == (nostr.PubKey{}) {
		return nil, fmt.Errorf("input %q has invalid provider identity", name)
	}
	switch g.EventKind {
	case wire.JobResult:
		return nostr.Tag{"input", o.EventID.Hex(), relayURL, g.Provider, name}, nil
	case wire.JobProgress:
		if step != "" {
			return nostr.Tag{"input", strconv.Itoa(int(wire.JobProgress)) + ":" + g.Provider + ":" + o.Binding.AllocID, relayURL, g.Provider, name, o.EventID.Hex()}, nil
		}
	}
	return nil, fmt.Errorf("input %q has no qualifying event kind", name)
}

// NixMayRetry treats unknown execution as potentially effectful. Only a
// provider's exact signed not-started result exempts an effectful attempt.
// executionAttempts counts the current attempt when not proved not started.
func NixMayRetry(job *workflow.Job, obs *nixprovider.Observation, executionAttempts int, waitUntil, now time.Time, cancelled bool) bool {
	if job == nil || cancelled || waitUntil.IsZero() || !now.Before(waitUntil) || executionAttempts < 0 {
		return false
	}
	if obs != nil {
		if obs.Binding.Conclusion == "success" {
			return false
		}
		if obs.NotStarted && obs.Binding.Conclusion == "startup_failure" {
			return true
		}
	}
	return job.Build != "" && job.Run == "" && len(job.Steps) == 0 && executionAttempts < 3
}

// NixRestartJobs selects the requested job and its transitive dependants.
// Retained evidence outside this set must be verified before replay is queued.
func NixRestartJobs(jobs map[string]*workflow.Job, requested string) ([]string, error) {
	if requested == "" {
		ids := make([]string, 0, len(jobs))
		for id := range jobs {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		return ids, nil
	}
	if jobs[requested] == nil {
		return nil, fmt.Errorf("unknown restart job %q", requested)
	}
	dependants := map[string][]string{}
	for id, job := range jobs {
		if job == nil {
			return nil, fmt.Errorf("invalid restart job %q", id)
		}
		for _, n := range job.Needs {
			alias, upstream, _, err := workflow.SplitNeed(n)
			if err != nil {
				return nil, err
			}
			if alias == "" {
				dependants[upstream] = append(dependants[upstream], id)
			}
		}
	}
	ready := []string{requested}
	seen := map[string]bool{requested: true}
	for i := 0; i < len(ready); i++ {
		for _, d := range dependants[ready[i]] {
			if !seen[d] {
				seen[d] = true
				ready = append(ready, d)
			}
		}
	}
	slices.Sort(ready)
	return ready, nil
}
