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
}

type IntakeLedger interface {
	QueueWithStatus(context.Context, store.ParityCIRun, []store.ParityCIPublish, *store.CIStatusIntent) (bool, error)
	AppendStandingControl(context.Context, store.ParityCIControl) (bool, error)
	AppendManualControl(context.Context, store.ParityCIControl) (bool, error)
	Run(context.Context, string) (store.ParityCIRunSnapshot, bool, error)
	CancelRun(context.Context, string, int64, store.ParityCIControl) (bool, error)
}

// Coordinator intake is independent of execution and delivery workers.
// Optional planner and observation callbacks are installed only for supported
// backend capabilities, not merely because a selector is configured.
type Coordinator struct {
	PublicKey      nostr.PubKey
	Ledger         IntakeLedger
	ResolveScope   func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error)
	Plan           PlanIntent
	Observe        func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate, Provenance) error
	OwnsAllocation func(context.Context, nostr.ID) (bool, error)
	ReceiveSecret  func(context.Context, nostr.Event, string) error
	Now            func() time.Time
	StatusPrefix   string
	PrepareQueued  func(context.Context, Trigger, WorkflowIntent, string) ([]store.ParityCIPublish, error)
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
	case 30618, 1617, 1618, 1619:
		if nostrverify.ValidateEventIDAndSignature(&ev) != nil {
			return nil
		}
		scope, err := c.ResolveScope(ctx, coordinate)
		if err != nil || !scope.Eligible {
			return err
		}
		if ev.Kind == 30618 && !scope.Maintainers[ev.PubKey.Hex()] {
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
	if c.Plan == nil {
		return nil
	}
	plans, err := c.Plan(ctx, trigger)
	if err != nil {
		return err
	}
	for _, p := range plans {
		if p.Commit == "" || p.Path == "" || p.SHA256 == "" || p.Family == "" || p.Backend == "" || !versionedDocument(p.Binding) || !versionedDocument(p.Plan) {
			return errors.New("invalid workflow intent")
		}
	}
	for _, p := range plans {
		coordinate, eventID := trigger.Coordinate.String(), trigger.Event.ID.Hex()
		domain, _ := json.Marshal([]string{c.PublicKey.Hex(), coordinate, eventID, p.Commit, p.Path, p.SHA256, p.Family})
		digest := sha256.Sum256(domain)
		id := hex.EncodeToString(digest[:])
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
		if _, err := c.Ledger.QueueWithStatus(ctx, run, publications, status); err != nil {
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
