package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

var errActRemoteUnsupported = errors.New("parity act does not support LOOM_DISPATCH_MODE=remote or both: no attested Loom job evidence adapter; use local or disable parity act")

// This is a boot-wide partition of new act triggers, not a health check.
// A failed readiness probe or a repository outside CI_TRIGGER_REPOS must not
// reopen legacy execution. Previously persisted legacy jobs are not routed here.
func parityActOwnsTriggers(cfg config.Config) bool {
	return cfg.GRASPCIEnabled && cfg.GRASPCIActExecutorFile != "" && cfg.GRASPCIActExecutor != nil && len(cfg.GRASPCIActSelectors) > 0
}

func validateActDispatchMode(cfg config.Config) error {
	if parityActOwnsTriggers(cfg) && (cfg.LoomDispatchMode == "remote" || cfg.LoomDispatchMode == "both") {
		return errActRemoteUnsupported
	}
	return nil
}

func runActTrigger(ctx context.Context, parityOwner bool, parity, legacy func(context.Context) error) error {
	if parityOwner {
		if parity != nil {
			return parity(ctx)
		}
		return nil
	}
	if legacy != nil {
		return legacy(ctx)
	}
	return nil
}

// resolveActReplayRef only trusts signed states actually admitted for this
// repository, never ancestry in the object store shared with PR submissions.
func resolveActReplayRef(ctx context.Context, t graspci.Trigger, current nostr.Event, commit string, maintainers map[string]bool, peel func(string) (string, error), history func(context.Context, string, func(nostr.Event) bool) (bool, error)) (string, error) {
	var ref string
	match := func(state nostr.Event) bool {
		if state.Kind != nostr.KindRepositoryState || !maintainers[state.PubKey.Hex()] || !state.VerifySignature() {
			return false
		}
		if !slices.ContainsFunc(state.Tags, func(tag nostr.Tag) bool { return len(tag) > 1 && tag[0] == "d" && tag[1] == t.Coordinate.RepoID }) {
			return false
		}
		if t.Manual.Ref != "" {
			if ciNixManualInState(state, t.Manual.Ref, commit, t.Manual.Commits, peel) {
				ref = t.Manual.Ref
				return true
			}
			return false
		}
		refs, head, err := nostrstate.ParseParitySignedRefs(state)
		if err != nil {
			return false
		}
		if head != "" && ciNixManualInState(state, head, commit, t.Manual.Commits, peel) {
			ref = head
			return true
		}
		names := make([]string, 0, len(refs))
		for name := range refs {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if ciNixManualInState(state, name, commit, t.Manual.Commits, peel) {
				ref = name
				return true
			}
		}
		return false
	}
	if match(current) {
		return ref, nil
	}
	_, err := history(ctx, t.Coordinate.String(), match)
	return ref, err
}

// A maintainer issuing a replay does not elevate the author of the PR snapshot.
func actContributorPR(thread nostr.Tags, maintainers map[string]bool) bool {
	for _, tag := range thread {
		if len(tag) > 1 && tag[0] == "P" {
			return !maintainers[tag[1]]
		}
	}
	return true
}

// actStatusGeneration serializes a ready-set change and its withdrawal
// against publishing a repository status based on a previously read snapshot.
type actStatusGeneration struct {
	mu       sync.Mutex
	revision uint64
}

func (g *actStatusGeneration) read() uint64 { g.mu.Lock(); defer g.mu.Unlock(); return g.revision }
func (g *actStatusGeneration) change(update func() bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if update() {
		g.revision++
	}
}
func (g *actStatusGeneration) commit(revision uint64, publish func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if revision != g.revision {
		return false
	}
	publish()
	return true
}

func isActWorkflow(path string) bool {
	for _, root := range []string{workflow.ActPreferredRoot, workflow.ActLegacyRoot, ".gitea/workflows", ".github/workflows", ".hive/workflows"} {
		if strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

func openCIAct(cfg config.Config, sqlite *store.SQLiteStore, admission *repoadmission.Service, intake *graspci.Coordinator, ledger *store.ParityCILedger, publisher *graspci.Publisher, inbox *graspci.SecretInbox, localRelay string, report func(error)) (func(context.Context) error, error) {
	if !parityActOwnsTriggers(cfg) {
		return nil, nil
	}
	if err := validateActDispatchMode(cfg); err != nil {
		return nil, err
	}
	if sqlite == nil || admission == nil || intake == nil || ledger == nil {
		return nil, errors.New("act requires the parity coordinator and ledger")
	}
	key, err := cfg.OpenCIActSigner()
	if err != nil {
		return nil, err
	}
	executor, err := graspci.NewActExecutor()
	if err != nil && report != nil {
		report(err)
	}
	ready := map[string]bool{}
	var readyMu, probeMu sync.Mutex
	var projection actStatusGeneration
	var withdrawPending bool // guarded by projection
	changes := make(chan struct{}, 1)
	setReady := func(ctx context.Context, selector string, value bool) {
		projection.change(func() bool {
			readyMu.Lock()
			old := ready[selector]
			ready[selector] = value
			readyMu.Unlock()
			changed := old != value
			if changed {
				select {
				case changes <- struct{}{}:
				default:
				}
			}
			withdrawPending = withdrawPending || (old && !value && intake.RepositoryStatus != nil)
			if withdrawPending {
				if err := intake.RepositoryStatus.WithdrawAll(ctx, time.Now()); err != nil {
					if report != nil {
						report(err)
					}
				} else {
					withdrawPending = false
				}
			}
			return changed
		})
	}
	probe := func(ctx context.Context, selector string, lane config.ActExecutorLane) {
		probeMu.Lock()
		defer probeMu.Unlock()
		setReady(ctx, selector, executor.Ready(ctx, lane) == nil)
	}
	capTags := func() nostr.Tags {
		readyMu.Lock()
		defer readyMu.Unlock()
		var tags nostr.Tags
		for _, selector := range cfg.GRASPCIActSelectors {
			if ready[selector] {
				tags = append(tags, nostr.Tag{"R", selector})
			}
		}
		if len(tags) > 0 {
			tags = append(tags, nostr.Tag{"W", "act"})
		}
		return tags
	}
	publisher.Capabilities = capTags
	publisher.CapabilityChanges = changes
	wake := make(chan struct{}, 1)
	signal := func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
	resolve := func(ctx context.Context, t graspci.Trigger) ([]graspci.NixSource, error) {
		scope, err := intake.ResolveScope(ctx, t.Coordinate)
		if err != nil || !scope.Eligible {
			return nil, err
		}
		sources, err := resolveCINixSource(ctx, cfg, sqlite, admission, t, scope.Maintainers, true)
		if err != nil {
			return nil, err
		}
		if cfg.GRASP08Enabled {
			approved := func(endpoint string) bool {
				return endpoint == localRelay || slices.Contains(cfg.GRASPCIRelays, endpoint)
			}
			for i := range sources {
				sources[i].ResultRelays = slices.DeleteFunc(slices.Clone(sources[i].ResultRelays), func(endpoint string) bool { return !approved(endpoint) })
			}
		}
		return sources, nil
	}
	planner := graspci.ActPlanner{Resolve: resolve, Refused: func(_ string, err error) {
		if report != nil {
			report(err)
		}
	}}
	w := graspci.ActWorker{Refused: report, ContributorLane: cfg.GRASPCIActExecutor.ContributorLane, Ledger: ledger, Publisher: graspci.NixWorkflowPublisher{Key: publisher.PublicKey, Sign: publisher.Sign}, ActKey: key.Public(), SignAct: func(e *nostr.Event) error { return e.Sign(key) }, RequestRequired: cfg.GRASPCIExecutionPolicy == "request-required"}
	w.Lane = func(selector string) (config.ActExecutorLane, bool) {
		if executor == nil {
			return config.ActExecutorLane{}, false
		}
		readyMu.Lock()
		ok := ready[selector]
		readyMu.Unlock()
		if !ok {
			return config.ActExecutorLane{}, false
		}
		return cfg.ActLane(selector)
	}
	if executor != nil {
		w.Reap = executor.ReapSandbox
	}
	w.RunGuarded = func(ctx context.Context, l config.ActExecutorLane, id, event string, cell workflow.ActCell, archive []byte, secrets map[string][]byte, reserve graspci.ActLaunch) (graspci.ActInvocationEvidence, error) {
		if executor == nil {
			return graspci.ActInvocationEvidence{}, errors.New("act executor is unavailable")
		}
		result, err := executor.RunGuardedUnit(ctx, l, id, event, cell, archive, secrets, reserve)
		if err != nil && !errors.Is(err, graspci.ErrSecretStartupFailure) && ctx.Err() == nil {
			probe(ctx, "act:"+cell.Label, l)
		}
		return result, err
	}
	w.Source = func(ctx context.Context, r store.ParityCIRunSnapshot, max int) ([]byte, error) {
		coordinate := strings.SplitN(r.Coordinate, ":", 3)
		if len(coordinate) != 3 || coordinate[0] != "30617" {
			return nil, errors.New("invalid act repository binding")
		}
		m, err := sqlite.GetProvisionedMappingByRepoAddr(ctx, coordinate[1], coordinate[2])
		if err != nil {
			return nil, err
		}
		path, ok := ciNixSourcePath(cfg, m)
		if !ok {
			return nil, errors.New("act repository placement unavailable")
		}
		return workflow.ActArchive(ctx, path, r.Commit, max)
	}
	w.Authorize = func(ctx context.Context, b graspci.NixPlanBinding) (graspci.ActAuthorization, error) {
		t := b.Trigger
		scope, err := intake.ResolveScope(ctx, t.Coordinate)
		if err != nil || !scope.Eligible || !intake.RepositoryReady(t.Coordinate.String()) {
			return graspci.ActAuthorization{}, err
		}
		trusted := scope.Maintainers[t.Event.PubKey.Hex()]
		if !trusted && (!b.PRBound || t.Manual != nil) {
			return graspci.ActAuthorization{PermanentDenial: true}, nil
		}
		contributorPR := false
		if b.PRBound || t.Manual != nil {
			var commit string
			for _, tag := range b.Common {
				if len(tag) > 1 && tag[0] == "c" {
					commit = tag[1]
					break
				}
			}
			current, err := resolve(ctx, t)
			if err != nil {
				return graspci.ActAuthorization{}, err
			}
			idx := slices.IndexFunc(current, func(s graspci.NixSource) bool { return s.Commit == commit && s.PRBound == b.PRBound })
			if idx < 0 {
				return graspci.ActAuthorization{}, nil
			}
			if b.PRBound {
				contributorPR = actContributorPR(current[idx].Thread, scope.Maintainers)
			}
		}
		a := graspci.ActAuthorization{Allowed: true, ConfirmedMaintainer: trusted, ContributorPR: contributorPR}
		if t.Manual == nil && w.RequestRequired {
			req, found, err := graspci.StandingRequest(ctx, ledger, t.Coordinate.String(), scope.Maintainers, nil)
			if err != nil || !found {
				return graspci.ActAuthorization{}, err
			}
			a.Request = &req
		}
		return a, nil
	}
	if inbox != nil {
		w.Release = func(ctx context.Context, b graspci.NixPlanBinding, keys *graspci.RunSecretKeys, names []string) (map[string][]byte, error) {
			if b.PRBound {
				return nil, graspci.ErrSecretStartupFailure
			}
			coordinate := b.Trigger.Coordinate.String()
			return inbox.Frontier.ReleaseForRun(ctx, keys, b.Trigger, []string{coordinate}, names, nil, func(ctx context.Context, _ graspci.Trigger, scope string) (bool, error) {
				a, err := w.Authorize(ctx, b)
				return err == nil && scope == coordinate && a.Allowed && a.ConfirmedMaintainer, err
			})
		}
	}
	w.Acting = func(ctx context.Context, b graspci.NixPlanBinding) {
		if intake.RepositoryStatus == nil {
			return
		}
		generation := projection.read()
		scope, err := intake.ResolveScope(ctx, b.Trigger.Coordinate)
		if err != nil || !scope.Eligible {
			return
		}
		projection.commit(generation, func() {
			if withdrawPending {
				return
			}
			tags := capTags()
			if len(tags) == 0 {
				return
			}
			var closure []string
			for key, confirmed := range scope.Maintainers {
				if confirmed {
					closure = append(closure, "30617:"+key+":"+b.Trigger.Coordinate.RepoID)
				}
			}
			for _, tag := range b.Common {
				if len(tag) > 1 && tag[0] == "w" {
					tags = append(tags, nostr.Tag{"workflow-path", tag[1]})
					break
				}
			}
			if err := intake.RepositoryStatus.StartActing(ctx, time.Now(), b.Trigger.Coordinate.String(), closure, tags, b.ResultRelays); err != nil && report != nil {
				report(err)
			}
		})
	}
	previousPlan, previousQueued, previousWake, previousRestart := intake.Plan, intake.PrepareQueued, intake.WakeBackend, intake.PlanRestart
	intake.Plan = func(ctx context.Context, t graspci.Trigger) ([]graspci.WorkflowIntent, error) {
		if t.Manual != nil && isActWorkflow(t.Manual.Workflow) {
			return planner.Plan(ctx, t)
		}
		var old []graspci.WorkflowIntent
		if previousPlan != nil {
			var err error
			old, err = previousPlan(ctx, t)
			if err != nil {
				return nil, err
			}
		}
		local, err := planner.Plan(ctx, t)
		return append(old, local...), err
	}
	intake.PrepareQueued = func(ctx context.Context, t graspci.Trigger, intent graspci.WorkflowIntent, id string) ([]store.ParityCIPublish, error) {
		if intent.Family == "act" {
			return w.PrepareQueued(ctx, t, intent, id)
		}
		if previousQueued != nil {
			return previousQueued(ctx, t, intent, id)
		}
		return nil, nil
	}
	intake.PlanRestart = func(ctx context.Context, t graspci.Trigger, event nostr.Event) ([]graspci.WorkflowIntent, error) {
		if t.Manual != nil && isActWorkflow(t.Manual.Workflow) {
			return planner.PlanRestart(ctx, t, event)
		}
		if previousRestart != nil {
			return previousRestart(ctx, t, event)
		}
		return nil, nil
	}
	intake.WakeBackend = func() {
		signal()
		if previousWake != nil {
			previousWake()
		}
	}
	return func(ctx context.Context) error {
		defer clear(key[:])
		if executor != nil {
			defer executor.Close()
		}
		workerCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		initial := make(chan struct{})
		go func() {
			defer close(done)
			if executor == nil {
				close(initial)
				return
			}
			timer := time.NewTicker(time.Minute)
			defer timer.Stop()
			first := true
			for {
				for _, selector := range cfg.GRASPCIActSelectors {
					lane, ok := cfg.ActLane(selector)
					if ok {
						probe(workerCtx, selector, lane)
					}
				}
				if first {
					close(initial)
					first = false
				}
				signal()
				select {
				case <-workerCtx.Done():
					return
				case <-timer.C:
				}
			}
		}()
		defer func() { cancel(); <-done }()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-initial:
		}
		return w.RunActQueue(ctx, intake.StatusPrefix, wake, func(err error) {
			if !errors.Is(err, sql.ErrNoRows) && report != nil {
				report(fmt.Errorf("act scheduler: %w", err))
			}
		})
	}, nil
}
