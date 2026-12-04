package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// NixWorkflowPublisher prepares signed bytes for W10's durable transitions.
// The caller must commit these bytes with the corresponding state transition;
// this type never publishes directly or provides a timestamp override.
type NixWorkflowPublisher struct {
	Key  nostr.PubKey
	Sign func(*nostr.Event) error
	Now  func() nostr.Timestamp
}

func (p NixWorkflowPublisher) now() nostr.Timestamp {
	if p.Now != nil {
		return p.Now()
	}
	return nostr.Now()
}

func (p NixWorkflowPublisher) PrepareQueued(_ context.Context, _ Trigger, intent WorkflowIntent, run string) ([]store.ParityCIPublish, error) {
	if intent.Backend != "nix" {
		return nil, errors.New("wrong backend for Nix progress")
	}
	var b NixPlanBinding
	if err := json.Unmarshal(intent.Binding, &b); err != nil {
		return nil, err
	}
	return p.Progress(b, run, "queued", "", nil, nil, 0)
}

func (p NixWorkflowPublisher) Progress(b NixPlanBinding, run, status, conclusion string, request *store.ParityCIControl, quotes nostr.Tags, last nostr.Timestamp) ([]store.ParityCIPublish, error) {
	now := p.now()
	if now <= last {
		return nil, nil
	} // coalesce same-second replacement revisions
	return p.build(b, run, status, conclusion, request, quotes, wire.WorkflowProgress, now)
}

func (p NixWorkflowPublisher) Terminal(b NixPlanBinding, run, conclusion string, request *store.ParityCIControl, quotes nostr.Tags, last nostr.Timestamp) (ExecutionResult, error) {
	now := p.now()
	if now <= last {
		return ExecutionResult{}, errors.New("terminal progress waits for next publishable timestamp")
	}
	progress, err := p.build(b, run, "concluded", conclusion, request, quotes, wire.WorkflowProgress, now)
	if err != nil {
		return ExecutionResult{}, err
	}
	result, err := p.build(b, run, "concluded", conclusion, request, quotes, wire.WorkflowResult, now)
	if err != nil {
		return ExecutionResult{}, err
	}
	return ExecutionResult{Conclusion: conclusion, Signed: append(progress, result...)}, nil
}

func (p NixWorkflowPublisher) build(b NixPlanBinding, run, status, conclusion string, request *store.ParityCIControl, quotes nostr.Tags, kind nostr.Kind, now nostr.Timestamp) ([]store.ParityCIPublish, error) {
	if b.Version != 1 || p.Sign == nil || len(b.ResultRelays) == 0 {
		return nil, errors.New("incomplete Nix workflow publisher binding")
	}
	tags := slices.Clone(b.Common)
	if manual := b.Trigger.Manual; manual != nil {
		hint, err := relay.NormalizeEndpoint(b.Trigger.Provenance.Relay)
		if err != nil {
			return nil, fmt.Errorf("manual workflow lacks relay provenance")
		}
		tags = append(tags, nostr.Tag{"q", b.Trigger.Event.ID.Hex(), hint, b.Trigger.Event.PubKey.Hex(), "manual-trigger"})
		if manual.RestartResult != "" {
			u := nostr.Tag{"U", manual.RestartResult}
			if manual.RestartJob != "" {
				u = append(u, manual.RestartJob)
			}
			tags = append(tags, u)
		}
	} else if status != "queued" && request != nil {
		hint, err := relay.NormalizeEndpoint(request.SourceRelay)
		if err != nil {
			return nil, fmt.Errorf("service request lacks relay provenance")
		}
		tags = append(tags, nostr.Tag{"q", request.EventID, hint, request.Author, "service-request"})
	}
	for _, quote := range quotes {
		if len(quote) < 5 || quote[0] != "q" || quote[4] == "manual-trigger" || quote[4] == "service-request" {
			return nil, errors.New("invalid job or prerequisite workflow quote")
		}
		tags = append(tags, slices.Clone(quote))
	}
	if kind == wire.WorkflowProgress {
		tags = append(tags, nostr.Tag{"d", run}, nostr.Tag{"status", status}, nostr.Tag{"expiration", fmt.Sprint(now + 1800)})
	} else {
		tags = append(tags, nostr.Tag{"r", run})
	}
	if status == "concluded" {
		tags = append(tags, nostr.Tag{"conclusion", conclusion})
	}
	ev := nostr.Event{Kind: kind, CreatedAt: now, Tags: tags}
	if err := p.Sign(&ev); err != nil {
		return nil, err
	}
	if ev.PubKey != p.Key {
		return nil, errors.New("wrong Nix workflow signer")
	}
	if _, err := wire.ParseWorkflow(&ev, now); err != nil {
		return nil, err
	}
	return nixPublications(ev, b.ResultRelays)
}

func (p NixWorkflowPublisher) Diagnostic(b NixPlanBinding, run, job, conclusion string, conditionSkipped bool) ([]store.ParityCIPublish, error) {
	if p.Sign == nil || len(b.ResultRelays) == 0 || run == "" || job == "" || !slices.Contains([]string{"startup_failure", "skipped", "cancelled"}, conclusion) || conditionSkipped && conclusion != "skipped" {
		return nil, errors.New("invalid Nix not-started diagnostic")
	}
	tags := append(slices.Clone(b.Common), nostr.Tag{"q", "39842:" + p.Key.Hex() + ":" + run, b.ResultRelays[0]}, nostr.Tag{"job", job}, nostr.Tag{"conclusion", conclusion})
	if conditionSkipped {
		tags = append(tags, nostr.Tag{"skip-reason", "condition"})
	}
	now := p.now()
	ev := nostr.Event{Kind: wire.JobResult, CreatedAt: now, Tags: tags}
	if err := p.Sign(&ev); err != nil {
		return nil, err
	}
	if ev.PubKey != p.Key {
		return nil, errors.New("wrong Nix workflow signer")
	}
	if _, err := wire.ParseJobBinding(&ev, nil, now); err != nil {
		return nil, err
	}
	return nixPublications(ev, b.ResultRelays)
}

func nixPublications(ev nostr.Event, relays []string) ([]store.ParityCIPublish, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	var result []store.ParityCIPublish
	seen := map[string]bool{}
	for _, endpoint := range relays {
		destination, err := relay.NormalizeEndpoint(endpoint)
		if err != nil {
			return nil, err
		}
		if seen[destination] {
			continue
		}
		seen[destination] = true
		result = append(result, store.ParityCIPublish{EventID: ev.ID.Hex(), Destination: destination, Payload: raw})
	}
	return result, nil
}
