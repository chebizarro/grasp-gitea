// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Scope is supplied by the current repository policy, not by event hints.
// Maintainers contains only confirmed maintainers of the exact perspective.
type Scope struct {
	Eligible    bool
	Maintainers map[string]bool
}

type Provenance struct {
	Relay               string
	PlacementGeneration int64
}

type Trigger struct {
	Event      nostr.Event
	Coordinate nostrauthz.RepositoryCoordinate
	Provenance Provenance
	Manual     *wire.Control
}

// PlanIntent resolves the immutable workflow and Git bindings. It must not
// execute jobs, release secrets, or publish. In particular a manual U request
// must be refused unless its exact source and retained jobs can be resolved.
type PlanIntent func(context.Context, Trigger) ([]WorkflowIntent, error)

type WorkflowIntent struct {
	Commit, Path, SHA256, Family, Backend string
	Binding, Plan                         json.RawMessage
	RestartSource                         string
	TriggerBinding                        string
	NixReuse                              string
	Jobs                                  []string
	Edges                                 []store.CIPlanEdge
}

type IntakeLedger interface {
	RetainedWorkflowResult(context.Context, string) ([]byte, error)
	QueueWithStatus(context.Context, store.ParityCIRun, []store.ParityCIPublish, *store.CIStatusIntent, ...string) (bool, error)
	AppendStandingControl(context.Context, store.ParityCIControl) (bool, error)
	AppendManualControl(context.Context, store.ParityCIControl) (bool, error)
	Run(context.Context, string) (store.ParityCIRunSnapshot, bool, error)
	CancelRun(context.Context, string, int64, store.ParityCIControl) (bool, error)
}

// Coordinator intake is independent of execution and delivery workers.
// Optional planner and observation callbacks are installed only for supported
// backend capabilities, not merely because a selector is configured.
type Coordinator struct {
	RepositoryStatus      *RepositoryStatusController
	readyMu               sync.Mutex
	readyRepositoryRelays map[string]map[string]bool
	// ReadinessChanged is the backend-facing acting/withdrawal boundary.
	// It is unset when no production execution backend is installed.
	ReadinessChanged func(coordinate string, ready bool)

	PublicKey      nostr.PubKey
	Ledger         IntakeLedger
	ResolveScope   func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error)
	Plan           PlanIntent
	PlanRestart    func(context.Context, Trigger, nostr.Event) ([]WorkflowIntent, error)
	Observe        func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate, Provenance) error
	OwnsAllocation func(context.Context, nostr.ID) (bool, error)
	ReceiveSecret  func(context.Context, nostr.Event, string) error
	Now            func() time.Time
	StatusPrefix   string
	PrepareQueued  func(context.Context, Trigger, WorkflowIntent, string) ([]store.ParityCIPublish, error)
	WakeBackend    func()
}

func (c *Coordinator) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func addressed(ev nostr.Event, key nostr.PubKey) bool {
	for _, tag := range ev.Tags {
		if len(tag) > 1 && tag[0] == "p" && tag[1] == key.Hex() {
			return true
		}
	}
	return false
}

// HandleAccepted receives the durable feed's resolved coordinate. Untrusted
// event tags are never used to select a different physical repository.
func (c *Coordinator) HandleAccepted(ctx context.Context, ev nostr.Event, coordinate nostrauthz.RepositoryCoordinate, provenance Provenance) error {
	if coordinate.OwnerPubkey == "" || coordinate.RepoID == "" {
		return nil
	}
	switch ev.Kind {
	case wire.ServiceRequest, wire.ServiceStop, wire.WorkflowCancel, wire.WorkflowForce, wire.ManualTrigger:
		return c.handleControl(ctx, ev, provenance, coordinate.String())
	case wire.JobResult, wire.JobProgress:
		if c.Observe == nil || nostrverify.ValidateEventIDAndSignature(&ev) != nil {
			return nil
		}
		keys, ids := wire.JobRoutes(ev)
		if slices.Contains(keys, c.PublicKey.Hex()) {
			return c.Observe(ctx, ev, coordinate, provenance)
		}
		if c.OwnsAllocation != nil {
			for _, id := range ids {
				owned, err := c.OwnsAllocation(ctx, id)
				if err != nil {
					return err
				}
				if owned {
					return c.Observe(ctx, ev, coordinate, provenance)
				}
			}
		}
	case nostr.KindRepositoryState, nostr.KindPatch, nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate, nostr.KindIssue, nostr.KindStatusOpen, nostr.KindStatusApplied, nostr.KindStatusClosed, nostr.KindReleaseArtifactSets:
		if (ev.Kind == nostr.KindIssue || ev.Kind == nostr.KindStatusOpen || ev.Kind == nostr.KindStatusApplied || ev.Kind == nostr.KindStatusClosed || ev.Kind == nostr.KindReleaseArtifactSets) && c.WakeBackend == nil {
			return nil
		}
		if nostrverify.ValidateEventIDAndSignature(&ev) != nil {
			return nil
		}
		scope, err := c.ResolveScope(ctx, coordinate)
		if err != nil || !scope.Eligible {
			return err
		}
		if (ev.Kind == nostr.KindRepositoryState || ev.Kind == nostr.KindReleaseArtifactSets) && !scope.Maintainers[ev.PubKey.Hex()] {
			return nil
		}
		return c.queue(ctx, Trigger{Event: ev, Coordinate: coordinate, Provenance: provenance})
	}
	// In particular secret updates never enter this durable feed handler.
	return nil
}

func (c *Coordinator) HandleControl(ctx context.Context, ev nostr.Event, relay string) error {
	return c.handleControl(ctx, ev, Provenance{Relay: relay}, "")
}

func (c *Coordinator) handleControl(ctx context.Context, ev nostr.Event, provenance Provenance, acceptedCoordinate string) error {
	if c.WakeBackend != nil {
		defer c.WakeBackend()
	}
	if !addressed(ev, c.PublicKey) || ev.CreatedAt > nostr.Timestamp(c.now().Unix()) {
		return nil
	}
	if ev.Kind == wire.SecretUpdate {
		if acceptedCoordinate == "" && c.ReceiveSecret != nil && nostrverify.ValidateEventIDAndSignature(&ev) == nil {
			return c.ReceiveSecret(ctx, ev, provenance.Relay)
		}
		return nil
	}
	control, err := wire.ParseControl(&ev)
	if err != nil || control.Coordinator != c.PublicKey.Hex() {
		return nil
	}
	repositories := control.Repositories
	if acceptedCoordinate != "" {
		if !slices.Contains(repositories, acceptedCoordinate) {
			return nil
		}
		repositories = []string{acceptedCoordinate}
	}
	for _, raw := range repositories {
		coord, err := nostrauthz.ParseRepositoryCoordinate(raw)
		if err != nil || coord.String() != raw {
			continue
		}
		scope, err := c.ResolveScope(ctx, coord)
		if err != nil {
			return err
		}
		if !scope.Eligible {
			continue
		}
		author := ev.PubKey.Hex()
		doc, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		value := store.ParityCIControl{EventID: ev.ID.Hex(), Coordinate: raw, Author: author, Kind: int(ev.Kind), CreatedAt: int64(ev.CreatedAt) * 1000, SourceRelay: provenance.Relay, RawEvent: doc}
		switch ev.Kind {
		case wire.ServiceStop, wire.ServiceRequest:
			if _, err := c.Ledger.AppendStandingControl(ctx, value); err != nil {
				return err
			}
		case wire.WorkflowCancel, wire.WorkflowForce:
			if !scope.Maintainers[author] {
				continue
			}
			r, ok, err := c.Ledger.Run(ctx, control.RunID)
			if err != nil {
				return err
			}
			if !ok || r.Coordinate != raw {
				continue
			}
			changed, err := c.Ledger.CancelRun(ctx, r.RunID, r.Revision, value)
			if err != nil {
				return err
			}
			if changed {
				continue
			}
			latest, exists, err := c.Ledger.Run(ctx, r.RunID)
			if err != nil {
				return err
			}
			if exists && latest.Revision != r.Revision && latest.State != "concluded" {
				return errors.New("CI cancellation raced a run transition; retry intake")
			}
		case wire.ManualTrigger:
			if !scope.Maintainers[author] {
				continue
			}
			if _, err := c.Ledger.AppendManualControl(ctx, value); err != nil {
				return err
			}
			if err := c.queue(ctx, Trigger{Event: ev, Coordinate: coord, Provenance: provenance, Manual: &control}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Coordinator) queue(ctx context.Context, trigger Trigger) error {
	if c.WakeBackend != nil {
		defer c.WakeBackend()
	}
	var plans []WorkflowIntent
	var err error
	var restart string
	if trigger.Manual != nil {
		restart = trigger.Manual.RestartResult
	}
	if restart != "" {
		if c.PlanRestart == nil {
			return nil
		}
		raw, err := c.Ledger.RetainedWorkflowResult(ctx, restart)
		if err != nil {
			return err
		}
		var source nostr.Event
		if len(raw) == 0 || json.Unmarshal(raw, &source) != nil || source.ID.Hex() != restart || source.PubKey != c.PublicKey || source.Kind != wire.WorkflowResult {
			return nil
		}
		workflow, err := wire.ParseWorkflow(&source, nostr.Timestamp(c.now().Unix()))
		if err != nil || len(workflow.Repositories) == 0 || workflow.Repositories[0] != trigger.Coordinate.String() ||
			workflow.Path != trigger.Manual.Workflow || workflow.SHA256 != trigger.Manual.WorkflowSHA256 ||
			!slices.Equal(workflow.Commits, trigger.Manual.Commits) {
			return nil
		}
		run, ok, err := c.Ledger.Run(ctx, workflow.RunID)
		if err != nil {
			return err
		}
		if !ok || run.State != "concluded" || run.Coordinate != trigger.Coordinate.String() ||
			run.Commit != workflow.Commits[0] || run.WorkflowPath != workflow.Path || run.WorkflowSHA256 != workflow.SHA256 {
			return nil
		}
		tagValue := func(name string) string {
			for _, tag := range source.Tags {
				if len(tag) > 1 && tag[0] == name && (name != "r" || strings.HasPrefix(tag[1], "refs/")) {
					return tag[1]
				}
			}
			return ""
		}
		if tagValue("r") != trigger.Manual.Ref || tagValue("E") != trigger.Manual.PRRoot || tagValue("e") != trigger.Manual.PRParent {
			return nil
		}
		plans, err = c.PlanRestart(ctx, trigger, source)
		if err == nil && !slices.ContainsFunc(plans, func(p WorkflowIntent) bool {
			return p.RestartSource == restart && p.Commit == run.Commit && p.Path == run.WorkflowPath && p.SHA256 == run.WorkflowSHA256 && p.Family == run.Family
		}) {
			return nil
		}
	} else {
		if c.Plan == nil {
			return nil
		}
		plans, err = c.Plan(ctx, trigger)
	}
	if err != nil {
		return err
	}
	if trigger.Manual != nil && len(trigger.Manual.OverrideJobs) > 0 {
		candidateFound := false
		for _, p := range plans {
			if p.Path != trigger.Manual.Workflow || p.SHA256 != trigger.Manual.WorkflowSHA256 {
				continue
			}
			if p.Family != "nix" {
				return nil
			}
			for _, job := range trigger.Manual.OverrideJobs {
				if !slices.Contains(p.Jobs, job) {
					return nil
				}
			}
			candidateFound = true
		}
		if !candidateFound {
			return nil
		}
	}
	for _, p := range plans {
		if restart != "" && p.RestartSource != restart {
			return nil
		}
		if p.Commit == "" || p.Path == "" || p.SHA256 == "" || p.Family == "" || p.Backend == "" || !versionedDocument(p.Binding) || !versionedDocument(p.Plan) {
			return errors.New("invalid workflow intent")
		}
	}
	resolvedRuns := map[string]string{}
	for _, p := range plans {
		coordinate, eventID := trigger.Coordinate.String(), trigger.Event.ID.Hex()
		id := WorkflowRunID(c.PublicKey, trigger, p)
		if p.Backend == "nix" {
			p.Edges = slices.Clone(p.Edges)
			var pinned []string
			for i := range p.Edges {
				edge := &p.Edges[i]
				if edge.Run == "" || edge.Run == id {
					continue
				}
				if actual := resolvedRuns[edge.Run]; actual != "" {
					edge.Run = actual
				}
				pinned = append(pinned, edge.Job+":"+edge.Name+":"+edge.Run)
			}
			if p.NixReuse != "" {
				data, _ := json.Marshal([]any{p.NixReuse, pinned})
				hash := sha256.Sum256(data)
				var document map[string]json.RawMessage
				if json.Unmarshal(p.Binding, &document) != nil || document == nil {
					return errors.New("invalid Nix reuse binding")
				}
				document["nix_reuse"], _ = json.Marshal(hex.EncodeToString(hash[:]))
				p.Binding, _ = json.Marshal(document)
			}
		}
		run := store.ParityCIRun{RunID: id, ClaimKey: "nip-c1:" + id, Coordinate: coordinate, TriggerID: eventID, Commit: p.Commit, WorkflowPath: p.Path, WorkflowSHA256: p.SHA256, Family: p.Family, Backend: p.Backend, Binding: string(p.Binding), Plan: string(p.Plan)}
		status, err := statusIntent(store.ParityCIRunSnapshot{ParityCIRun: run, State: "queued"}, c.StatusPrefix, "")
		if err != nil {
			return err
		}
		var publications []store.ParityCIPublish
		if c.PrepareQueued != nil {
			publications, err = c.PrepareQueued(ctx, trigger, p, id)
			if err != nil {
				return err
			}
		}
		if p.Backend == "nix" {
			ledger, ok := c.Ledger.(interface {
				QueueNixWithGraph(context.Context, store.ParityCIRun, []store.ParityCIPublish, *store.CIStatusIntent, []string, []store.CIPlanEdge) (bool, error)
			})
			if !ok {
				return errors.New("Nix CI requires a durable graph ledger")
			}
			if _, err := ledger.QueueNixWithGraph(ctx, run, publications, status, p.Jobs, p.Edges); err != nil {
				var reused *store.NixReuseMatch
				if !errors.As(err, &reused) {
					return err
				}
				resolvedRuns[id] = reused.RunID
			}
		} else if p.Backend == "act-local" {
			ledger, ok := c.Ledger.(interface {
				QueueActWithGraph(context.Context, store.ParityCIRun, []store.ParityCIPublish, *store.CIStatusIntent, []string, []store.CIPlanEdge) (bool, error)
			})
			if !ok {
				return errors.New("act CI requires a durable graph ledger")
			}
			if _, err := ledger.QueueActWithGraph(ctx, run, publications, status, p.Jobs, p.Edges); err != nil {
				return err
			}
		} else if _, err := c.Ledger.QueueWithStatus(ctx, run, publications, status, p.Jobs...); err != nil {
			return err
		}
	}
	return nil
}

func versionedDocument(raw []byte) bool {
	var doc struct {
		SchemaVersion int `json:"schema_version"`
	}
	return json.Unmarshal(raw, &doc) == nil && doc.SchemaVersion == 1
}

func (c *Coordinator) RepositoryRelayReady(coordinate, endpoint string, ready bool) {
	c.readyMu.Lock()
	if c.readyRepositoryRelays == nil {
		c.readyRepositoryRelays = map[string]map[string]bool{}
	}
	peers := c.readyRepositoryRelays[coordinate]
	before := len(peers) > 0
	if ready {
		if peers == nil {
			peers = map[string]bool{}
			c.readyRepositoryRelays[coordinate] = peers
		}
		peers[endpoint] = true
	} else {
		delete(peers, endpoint)
		if len(peers) == 0 {
			delete(c.readyRepositoryRelays, coordinate)
		}
	}
	after := len(peers) > 0
	c.readyMu.Unlock()
	if before != after && c.ReadinessChanged != nil {
		c.ReadinessChanged(coordinate, after)
	}
}

func (c *Coordinator) RepositoryReady(coordinate string) bool {
	c.readyMu.Lock()
	defer c.readyMu.Unlock()
	return len(c.readyRepositoryRelays[coordinate]) > 0
}

// WorkflowRunID is the stable identity for one exact trigger and workflow binding.
func WorkflowRunID(key nostr.PubKey, trigger Trigger, p WorkflowIntent) string {
	domain, _ := json.Marshal([]string{key.Hex(), trigger.Coordinate.String(), trigger.Event.ID.Hex(), p.Commit, p.Path, p.SHA256, p.Family})
	if p.Family == "nix" && p.TriggerBinding != "" {
		domain, _ = json.Marshal([]string{key.Hex(), trigger.Coordinate.String(), trigger.Event.ID.Hex(), p.TriggerBinding, p.Commit, p.Family, p.Path, p.SHA256})
	}
	digest := sha256.Sum256(domain)
	return hex.EncodeToString(digest[:])
}

func (c *Coordinator) readyRelay(coordinate string) string {
	c.readyMu.Lock()
	defer c.readyMu.Unlock()
	endpoint := ""
	for candidate := range c.readyRepositoryRelays[coordinate] {
		if endpoint == "" || candidate < endpoint {
			endpoint = candidate
		}
	}
	return endpoint
}
