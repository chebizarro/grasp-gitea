package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/nixprovider"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/publisher"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func bindCIStartup(ctx context.Context, cfg config.ParityConfig, sqlite *store.SQLiteStore, postgres *store.PostgresStore) error {
	if !cfg.GRASPCIEnabled {
		return nil
	}
	coordinator, actPublisher, service := cfg.CIActorKeys()
	identity := store.CIIdentity{Coordinator: coordinator, ActPublisher: actPublisher, Service: service}
	switch cfg.GRASPCIStateMode {
	case "single":
		if sqlite == nil {
			return errors.New("single CI ledger requires SQLite")
		}
		return sqlite.BindCIIdentity(ctx, identity)
	case "shared":
		if postgres == nil {
			return errors.New("shared CI ledger requires Postgres")
		}
		return postgres.BindCIIdentity(ctx, identity)
	default:
		return errors.New("unknown CI ledger mode")
	}
}

func openCIIntake(cfg config.Config, sqlite *store.SQLiteStore, postgres *store.PostgresStore, admission *repoadmission.Service, policies *policy.Store) (*graspci.Coordinator, *store.ParityCILedger, error) {
	if !cfg.GRASPCIEnabled {
		return nil, nil, nil
	}
	if admission == nil || sqlite == nil {
		return nil, nil, errors.New("CI requires repository admission")
	}
	coordinator, act, _ := cfg.CIActorKeys()
	var ledger *store.ParityCILedger
	var err error
	if cfg.GRASPCIStateMode == "shared" {
		if postgres == nil {
			return nil, nil, errors.New("CI shared ledger not available")
		}
		ledger, err = postgres.ParityCILedger(coordinator.Hex())
	} else {
		ledger, err = sqlite.ParityCILedger(coordinator.Hex())
	}
	if err != nil {
		return nil, nil, err
	}
	intake := &graspci.Coordinator{PublicKey: coordinator, Ledger: ledger, StatusPrefix: cfg.LoomStatusContextPrefix, ResolveScope: func(ctx context.Context, coord nostrauthz.RepositoryCoordinate) (graspci.Scope, error) {
		mapping, err := sqlite.GetProvisionedMappingByRepoAddr(ctx, coord.OwnerPubkey, coord.RepoID)
		if errors.Is(err, sql.ErrNoRows) {
			return graspci.Scope{}, nil
		}
		if err != nil {
			return graspci.Scope{}, err
		}
		entries := cfg.CITriggerRepos
		if policies != nil && policies.Current() != nil {
			entries = policies.Current().CITriggerRepos
		}
		if !slices.ContainsFunc(entries, func(entry string) bool {
			return entry == "*" || entry == coord.OwnerPubkey+"/"+coord.RepoID || (mapping.TenantHost == "" && entry == mapping.Owner+"/"+coord.RepoID)
		}) {
			return graspci.Scope{}, nil
		}
		eligible, err := sqlite.RepositoryAutomationEligible(ctx, coord.String())
		if err != nil || !eligible {
			return graspci.Scope{}, err
		}
		var announcements []nostr.Event
		var policyErr error
		err = admission.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": []string{coord.RepoID}}}, func(ev nostr.Event) bool {
			source := nostrauthz.RepositoryCoordinate{OwnerPubkey: ev.PubKey.Hex(), RepoID: ev.Tags.GetD()}
			var allowed bool
			allowed, policyErr = sqlite.RepositoryAutomationEligible(ctx, source.String())
			if allowed {
				announcements = append(announcements, ev)
			}
			return policyErr == nil
		})
		if err != nil {
			return graspci.Scope{}, err
		}
		if policyErr != nil {
			return graspci.Scope{}, policyErr
		}
		members := graspci.ConfirmedMaintainers(coord, announcements)
		return graspci.Scope{Eligible: len(members) > 0, Maintainers: members}, nil
	}}
	intake.OwnsAllocation = func(ctx context.Context, id nostr.ID) (bool, error) {
		raw, err := ledger.AllocationEvidence(ctx, id.Hex())
		return len(raw) > 0, err
	}
	intake.Observe = ciJobObserver(ledger, coordinator, act)
	return intake, ledger, nil
}

func ciJobObserver(ledger *store.ParityCILedger, coordinator, act nostr.PubKey) func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate, graspci.Provenance) error {
	return func(ctx context.Context, ev nostr.Event, coord nostrauthz.RepositoryCoordinate, prov graspci.Provenance) error {
		_, ids := wire.JobRoutes(ev)
		var allocation *nostr.Event
		for _, id := range ids {
			raw, err := ledger.AllocationEvidence(ctx, id.Hex())
			if err != nil {
				return err
			}
			if len(raw) == 0 {
				continue
			}
			allocation = new(nostr.Event)
			if err := json.Unmarshal(raw, allocation); err != nil {
				return err
			}
			break
		}
		if allocation == nil && (act == (nostr.PubKey{}) || ev.PubKey != act) {
			return nil
		}
		binding, err := wire.ParseJobBinding(&ev, allocation, nostr.Timestamp(time.Now().Unix()))
		if err != nil || binding.Coordinator != coordinator.Hex() {
			return nil
		}
		firstRepo := ""
		for _, tag := range ev.Tags {
			if len(tag) > 1 && tag[0] == "a" {
				firstRepo = tag[1]
				break
			}
		}
		if firstRepo != coord.String() {
			return nil
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		return ledger.RecordObservedJob(ctx, ev.ID.Hex(), binding.RunID, binding.Job, ev.PubKey.Hex(), prov.Relay, raw)
	}
}

func ciStatusPlacement(sqlite *store.SQLiteStore) func(context.Context, string) (string, string, error) {
	return func(ctx context.Context, address string) (string, string, error) {
		coord, err := nostrauthz.ParseRepositoryCoordinate(address)
		if err != nil {
			return "", "", err
		}
		mapping, err := sqlite.GetProvisionedMappingByRepoAddr(ctx, coord.OwnerPubkey, coord.RepoID)
		return mapping.Owner, mapping.RepoName, err
	}
}

func openCISecretInbox(ctx context.Context, cfg config.Config, intake *graspci.Coordinator, ledger *store.ParityCILedger, bridge publisher.ServerSigner) (*graspci.SecretInbox, error) {
	if intake == nil || cfg.GRASPCISecretStorageKeyFile == "" {
		return nil, nil
	}
	var activeBridgeKeys []nostr.PubKey
	if bridge != nil {
		user, err := nostr.PubKeyFromHex(bridge.PublicKey())
		if err != nil {
			return nil, errors.New("invalid active bridge signer identity")
		}
		activeBridgeKeys = append(activeBridgeKeys, user)
		if remote, ok := bridge.(interface{ ClientPublicKey() nostr.PubKey }); ok {
			activeBridgeKeys = append(activeBridgeKeys, remote.ClientPublicKey())
		}
	}
	key, err := cfg.OpenCIStorageKey(activeBridgeKeys...)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	if err := ledger.ScrubCISecretWAL(ctx); err != nil {
		return nil, err
	}
	digest := sha256.Sum256(key[:])
	id := hex.EncodeToString(digest[:])
	ring, err := graspci.NewSecretKeyring(id, map[string][32]byte{id: key})
	if err != nil {
		return nil, err
	}
	var inboxes []string
	for _, raw := range cfg.GRASPCISecretInboxRelays {
		normalized, err := relay.NormalizeEndpoint(raw)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(inboxes, normalized) {
			inboxes = append(inboxes, normalized)
		}
	}
	bunker, err := openCISecretBunker(cfg, digest, config.CIStoragePublicKey(key), activeBridgeKeys...)
	if err != nil {
		return nil, err
	}
	return &graspci.SecretInbox{Frontier: graspci.SecretFrontier{Keys: ring, Store: ledger, Bunker: bunker}, Relays: inboxes,
		Authorize: func(ctx context.Context, raw string, actor nostr.PubKey) (bool, error) {
			coord, err := nostrauthz.ParseRepositoryCoordinate(raw)
			if err != nil || coord.OwnerPubkey != actor.Hex() {
				return false, err
			}
			scope, err := intake.ResolveScope(ctx, coord)
			return scope.Eligible && scope.Maintainers[actor.Hex()], err
		},
		Reserved: func(name string) bool {
			return name == "PATH" || name == "HOME" || name == "SHELL" || name == "PWD" || name == "TMPDIR" || strings.HasPrefix(name, "NGIT_CI_") || strings.HasPrefix(name, "GITHUB_") || strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_")
		},
	}, nil
}

func openCISecretBunker(cfg config.Config, storageDigest [32]byte, storagePub nostr.PubKey, activeBridgeKeys ...nostr.PubKey) (*graspci.SecretBunker, error) {
	reserved := append(cfg.CIReservedSigningKeys(), activeBridgeKeys...)
	reserved = append(reserved, storagePub)
	bunker := &graspci.SecretBunker{
		PermitClient: func(key nostr.SecretKey) bool {
			defer clear(key[:])
			return sha256.Sum256(key[:]) != storageDigest && !slices.Contains(reserved, key.Public())
		},
		PermitUser: func(key nostr.PubKey) bool { return !slices.Contains(reserved, key) },
	}
	if !cfg.GRASP08Enabled {
		return bunker, nil
	}
	var approved []string
	for _, raw := range cfg.GRASPPrivateCIBunkerRelays {
		endpoint, err := relay.NormalizeEndpoint(raw)
		if err != nil || !strings.HasPrefix(endpoint, "wss://") {
			return nil, errors.New("invalid private CI bunker relay")
		}
		approved = append(approved, endpoint)
	}
	bunker.EstablishedOnly = true
	bunker.Connect = func(ctx context.Context, endpoint string, sign relay.AuthSigner) (*relay.Session, error) {
		if !slices.Contains(approved, endpoint) {
			return nil, graspci.ErrSecretStartupFailure
		}
		client := relay.NewClient(sign)
		caps, err := client.Probe(ctx, endpoint)
		if err != nil || !graspprivate.PrivatePeer(endpoint, caps) {
			return nil, graspci.ErrSecretStartupFailure
		}
		return client.Connect(ctx, endpoint)
	}
	return bunker, nil
}

type ciRelayDialer struct {
	remote, local *relay.Client
	localEndpoint string
	publicAlias   string
	privateRemote func(context.Context, string) (*relay.Session, error)
}

func (d ciRelayDialer) Connect(ctx context.Context, endpoint string) (*relay.Session, error) {
	normalized, err := relay.NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if d.local != nil && (normalized == d.localEndpoint || normalized == d.publicAlias) {
		return d.local.Connect(ctx, d.localEndpoint)
	}
	if d.privateRemote != nil {
		return d.privateRemote(ctx, normalized)
	}
	return d.remote.Connect(ctx, normalized)
}
func openCIOutboxDialer(cfg config.Config, localURL string, remote *relay.Client) (ciRelayDialer, error) {
	dialer := ciRelayDialer{remote: remote}
	if localURL == "" {
		return dialer, nil
	}
	local, err := relay.NormalizeEndpoint(localURL)
	if err != nil {
		return dialer, err
	}
	var sign relay.AuthSigner
	if cfg.GRASPServiceSignerFile != "" {
		secret, err := cfg.OpenServiceSigner()
		if err != nil {
			return dialer, err
		}
		sign = func(ev *nostr.Event) error { return ev.Sign(secret) }
	}
	// Only the bridge-owned listener receives this direct, non-proxy transport.
	transport := &http.Transport{}
	client, err := relay.NewClientForEndpoint(local, transport, sign)
	dialer.local, dialer.localEndpoint = client, local
	// Announcements and wire hints retain the canonical public endpoint. For
	// this exact operator-configured alias, deliver to our own listener so
	// admission and positive OK still apply without a network hairpin. Never
	// trust arbitrary announcement URLs or bypass private peer routing.
	if !cfg.GRASP08Enabled && cfg.GraspRelayURL != "" {
		alias, aliasErr := relay.NormalizeEndpoint(cfg.GraspRelayURL)
		if aliasErr != nil {
			return dialer, aliasErr
		}
		dialer.publicAlias = alias
	}
	return dialer, err
}

// openCINix installs only callbacks; the caller starts the returned function
// under the bridge admission lifetime before opening intake consumers.
func openCINix(cfg config.Config, sqlite *store.SQLiteStore, admission *repoadmission.Service, intake *graspci.Coordinator, ledger *store.ParityCILedger, dialer ciRelayDialer, publisher graspci.Publisher, inbox *graspci.SecretInbox, report func(error)) (func(context.Context) error, error) {
	if !cfg.GRASPCINixEnabled {
		return nil, nil
	}
	if !cfg.GRASPCIEnabled || cfg.GRASP08Enabled || sqlite == nil || admission == nil || intake == nil || ledger == nil {
		return nil, errors.New("external Nix requires public parity CI")
	}
	parse := func(values []string) ([]nostr.PubKey, error) {
		var keys []nostr.PubKey
		for _, value := range values {
			p, err := nostr.PubKeyFromHex(value)
			if err != nil {
				return nil, err
			}
			keys = append(keys, p)
		}
		return keys, nil
	}
	approved, err := parse(cfg.GRASPCIProviderPubkeys)
	if err != nil {
		return nil, err
	}
	secret, err := parse(cfg.GRASPCISecretProviderPubkeys)
	if err != nil {
		return nil, err
	}
	catalog, err := nixprovider.NewCatalog(approved, secret)
	if err != nil {
		return nil, err
	}
	catalog.RequireDiscovery()
	if len(cfg.GRASPCIRelays) == 0 {
		return nil, errors.New("Nix requires discovery relays")
	}
	planner := graspci.NixPlanner{Coordinator: intake.PublicKey, Ledger: ledger, InvalidSource: report, Resolve: func(ctx context.Context, t graspci.Trigger) ([]graspci.NixSource, error) {
		scope, err := intake.ResolveScope(ctx, t.Coordinate)
		if err != nil || !scope.Eligible {
			return nil, err
		}
		return resolveCINixSource(ctx, cfg, sqlite, admission, t, scope.Maintainers)
	}}
	worker := &graspci.NixWorker{Ledger: ledger, Catalog: catalog, Dialer: dialer, Publisher: graspci.NixWorkflowPublisher{Key: publisher.PublicKey, Sign: publisher.Sign}, Prefix: intake.StatusPrefix, Report: report}
	worker.Authorize = func(ctx context.Context, b graspci.NixPlanBinding) (graspci.NixAuthorization, error) {
		t := b.Trigger
		scope, err := intake.ResolveScope(ctx, t.Coordinate)
		if err != nil || !scope.Eligible || !intake.RepositoryReady(t.Coordinate.String()) {
			return graspci.NixAuthorization{}, err
		}
		maintainer := scope.Maintainers[t.Event.PubKey.Hex()]
		if t.Manual != nil && !b.PRBound {
			if !maintainer || len(t.Manual.Commits) == 0 {
				return graspci.NixAuthorization{}, nil
			}
			state, err := ciNixDefaultState(ctx, admission, t.Coordinate, scope.Maintainers)
			if err != nil {
				return graspci.NixAuthorization{}, err
			}
			mapping, err := sqlite.GetProvisionedMappingByRepoAddr(ctx, t.Coordinate.OwnerPubkey, t.Coordinate.RepoID)
			if errors.Is(err, sql.ErrNoRows) {
				return graspci.NixAuthorization{}, nil
			}
			if err != nil {
				return graspci.NixAuthorization{}, err
			}
			path, ok := ciNixSourcePath(cfg, mapping)
			if !ok {
				return graspci.NixAuthorization{}, nil
			}
			if !ciNixManualInState(state, t.Manual.Ref, t.Manual.Commits[0], t.Manual.Commits, func(oid string) (string, error) { return workflow.PeelCommit(ctx, path, []string{oid}) }) {
				return graspci.NixAuthorization{}, nil
			}
		}
		if b.PRBound {
			var root, parent string
			var commit string
			for _, tag := range b.Common {
				if len(tag) > 1 {
					switch tag[0] {
					case "E":
						root = tag[1]
					case "e":
						parent = tag[1]
					case "c":
						if commit == "" {
							commit = tag[1]
						}
					}
				}
			}
			thread, head, _, err := ciNixPRThread(ctx, admission, t.Coordinate.String(), root, parent)
			if err != nil || thread == nil || head != commit {
				return graspci.NixAuthorization{}, err
			}
		}
		if !maintainer && (t.Manual != nil || !b.PRBound) {
			var root string
			for _, tag := range b.Common {
				if len(tag) > 1 && tag[0] == "issue" {
					root = tag[1]
					break
				}
			}
			if t.Manual != nil || root == "" {
				return graspci.NixAuthorization{}, nil
			}
			ev, err := ciNixFindEvent(ctx, admission, root, nostr.KindIssue)
			if err != nil || ev.PubKey != t.Event.PubKey {
				return graspci.NixAuthorization{}, err
			}
		}
		a := graspci.NixAuthorization{Allowed: true, CacheWrite: maintainer && !b.PRBound, Secrets: maintainer && !b.PRBound}
		if t.Manual == nil && cfg.GRASPCIExecutionPolicy == "request-required" {
			request, found, err := graspci.StandingRequest(ctx, ledger, t.Coordinate.String(), scope.Maintainers, nil)
			if err != nil || !found {
				return graspci.NixAuthorization{}, err
			}
			a.Request = &request
		}
		return a, nil
	}
	if inbox != nil {
		worker.Secrets = func(ctx context.Context, b graspci.NixPlanBinding, keys *graspci.RunSecretKeys, names []string) (map[string][]byte, error) {
			if b.PRBound {
				return nil, graspci.ErrSecretStartupFailure
			}
			return inbox.Frontier.ReleaseForRun(ctx, keys, b.Trigger, []string{b.Trigger.Coordinate.String()}, names, nil, func(ctx context.Context, t graspci.Trigger, coordinate string) (bool, error) {
				current, err := intake.ResolveScope(ctx, t.Coordinate)
				return err == nil && coordinate == t.Coordinate.String() && current.Eligible && current.Maintainers[t.Event.PubKey.Hex()] && intake.RepositoryReady(coordinate), err
			})
		}
	}
	intake.Plan = planner.Plan
	intake.PlanRestart = planner.PlanRestart
	intake.PrepareQueued = worker.Publisher.PrepareQueued
	intake.WakeBackend = worker.Wake
	existing := intake.ReadinessChanged
	intake.ReadinessChanged = func(coordinate string, ready bool) {
		if existing != nil {
			existing(coordinate, ready)
		}
		worker.Wake()
	}
	return func(ctx context.Context) error {
		life, cancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		defer func() { cancel(); wg.Wait() }()
		for _, endpoint := range cfg.GRASPCIRelays {
			wg.Go(func() {
				delay := time.Second
				for life.Err() == nil {
					caughtUp := false
					err := catalog.DiscoverRelay(life, dialer, endpoint, func() { caughtUp = true }, report)
					if life.Err() != nil || relay.ParkPeer(err) {
						return
					}
					var refusal *relay.Refusal
					if errors.As(err, &refusal) && !relay.RateLimited(err) {
						return
					}
					if report != nil && err != nil {
						report(err)
					}
					if caughtUp {
						delay = time.Second
					}
					if relay.RateLimited(err) {
						delay = max(65*time.Second, delay)
					}
					timer := time.NewTimer(delay)
					select {
					case <-life.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
					delay = min(time.Minute, delay*2)
				}
			})
		}
		return worker.Run(life)
	}, nil
}

func resolveCINixSource(ctx context.Context, cfg config.Config, sqlite *store.SQLiteStore, admission *repoadmission.Service, t graspci.Trigger, maintainers map[string]bool, actHistory ...bool) ([]graspci.NixSource, error) {
	mapping, err := sqlite.GetProvisionedMappingByRepoAddr(ctx, t.Coordinate.OwnerPubkey, t.Coordinate.RepoID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	path, ok := ciNixSourcePath(cfg, mapping)
	if !ok {
		return nil, nil
	}
	key, err := nostr.PubKeyFromHex(t.Coordinate.OwnerPubkey)
	if err != nil {
		return nil, err
	}
	base := graspci.NixSource{Trusted: maintainers[t.Event.PubKey.Hex()], GitDir: path}
	err = admission.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{key}, Tags: nostr.TagMap{"d": {t.Coordinate.RepoID}}}, func(ev nostr.Event) bool {
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "clone":
				for _, raw := range tag[1:] {
					u, e := url.Parse(raw)
					if e == nil && u.User == nil && u.Hostname() != "" && (u.Scheme == "https" || u.Scheme == "http") && u.RawQuery == "" && u.Fragment == "" && !slices.Contains(base.Clones, raw) {
						base.Clones = append(base.Clones, raw)
					}
				}
			case "relays":
				for _, raw := range tag[1:] {
					if endpoint, e := relay.NormalizeEndpoint(raw); e == nil && !slices.Contains(base.ResultRelays, endpoint) {
						base.ResultRelays = append(base.ResultRelays, endpoint)
					}
				}
			}
		}
		return false
	})
	if err != nil {
		return nil, err
	}
	if len(base.Clones) == 0 || len(base.ResultRelays) == 0 {
		return nil, nil
	}
	source := func(oids []string, trigger workflow.Trigger, thread nostr.Tags) (graspci.NixSource, error) {
		commit, err := workflow.PeelCommit(ctx, base.GitDir, oids)
		if err != nil {
			return base, err
		}
		s := base
		s.Commit = commit
		s.Commits = []string{commit}
		for _, oid := range oids {
			if !slices.Contains(s.Commits, oid) {
				s.Commits = append(s.Commits, oid)
			}
		}
		s.Trigger = trigger
		s.Thread = thread
		s.PRBound = trigger.Kind == workflow.PullRequest || len(thread) != 0 && thread[0][0] == "E"
		return s, nil
	}
	if t.Manual != nil {
		var thread nostr.Tags
		var prBranch string
		if t.Manual.PRRoot != "" {
			var commit string
			thread, commit, prBranch, err = ciNixPRThread(ctx, admission, t.Coordinate.String(), t.Manual.PRRoot, t.Manual.PRParent)
			if err != nil {
				return nil, err
			}
			if thread == nil || len(t.Manual.Commits) != 1 || t.Manual.Commits[0] != commit {
				return nil, nil
			}
		}
		s, err := source(t.Manual.Commits, workflow.Trigger{Kind: workflow.Manual, Ref: t.Manual.Ref}, thread)
		if err != nil {
			return nil, nil
		}
		if !s.PRBound {
			state, err := ciNixDefaultState(ctx, admission, t.Coordinate, maintainers)
			if err != nil {
				return nil, err
			}
			peel := func(oid string) (string, error) { return workflow.PeelCommit(ctx, base.GitDir, []string{oid}) }
			if len(actHistory) > 0 && actHistory[0] {
				if !base.Trusted {
					return nil, nil
				}
				ref, err := resolveActReplayRef(ctx, t, state, s.Commit, maintainers, peel, sqlite.MatchActStateHistory)
				if err != nil || ref == "" {
					return nil, err
				}
				s.Trigger.Ref = ref
			} else if !ciNixManualInState(state, t.Manual.Ref, s.Commit, t.Manual.Commits, peel) {
				return nil, nil
			}
		} else if len(actHistory) > 0 && actHistory[0] {
			state, err := ciNixDefaultState(ctx, admission, t.Coordinate, maintainers)
			if err != nil {
				return nil, err
			}
			refs, head, err := nostrstate.ParseParitySignedRefs(state)
			if err != nil {
				return nil, err
			}
			if prBranch == "" {
				prBranch = head
			} else if !strings.HasPrefix(prBranch, "refs/heads/") {
				prBranch = "refs/heads/" + prBranch
			}
			if refs[prBranch] == "" {
				return nil, nil
			}
			s.Trigger.Ref = prBranch
		}
		return []graspci.NixSource{s}, nil
	}
	if t.Event.Kind == nostr.KindGitPullRequest || t.Event.Kind == nostr.KindGitPullRequestUpdate {
		if t.Event.CreatedAt < nostr.Now()-1800 {
			return nil, nil
		}
		root := t.Event.ID.Hex()
		activity := "opened"
		if t.Event.Kind == nostr.KindGitPullRequestUpdate {
			root = ""
			activity = "synchronize"
			for _, tag := range t.Event.Tags {
				if len(tag) > 1 && (tag[0] == "E" || tag[0] == "e" && len(tag) > 3 && tag[3] == "root") {
					if root != "" && root != tag[1] {
						return nil, nil
					}
					root = tag[1]
				}
			}
		}
		thread, commit, branch, err := ciNixPRThread(ctx, admission, t.Coordinate.String(), root, t.Event.ID.Hex())
		if err != nil {
			return nil, err
		}
		if thread == nil {
			return nil, nil
		}
		state, err := ciNixDefaultState(ctx, admission, t.Coordinate, maintainers)
		if err != nil {
			return nil, err
		}
		refs, head, _ := nostrstate.ParseParitySignedRefs(state)
		if branch == "" {
			branch = head
		} else if !strings.HasPrefix(branch, "refs/heads/") {
			branch = "refs/heads/" + branch
		}
		if len(actHistory) > 0 && actHistory[0] && refs[branch] == "" {
			return nil, nil
		}
		changes, _ := workflow.ChangedFiles(ctx, base.GitDir, refs[branch], commit, true)
		s, err := source([]string{commit}, workflow.Trigger{Kind: workflow.PullRequest, Ref: branch, Activity: activity, ChangedFiles: changes}, thread)
		if err != nil {
			return nil, nil
		}
		return []graspci.NixSource{s}, nil
	}
	if t.Event.Kind == nostr.KindReleaseArtifactSets {
		if !maintainers[t.Event.PubKey.Hex()] || t.Event.CreatedAt < nostr.Now()-1800 {
			return nil, nil
		}
		commit, thread, trigger, err := ciNixRelease(ctx, admission, t.Event, t.Coordinate.String())
		if err != nil || commit == "" {
			return nil, err
		}
		s, err := source([]string{commit}, trigger, thread)
		if err != nil {
			return nil, nil
		}
		return []graspci.NixSource{s}, nil
	}
	if t.Event.Kind == nostr.KindIssue || t.Event.Kind >= nostr.KindStatusOpen && t.Event.Kind <= nostr.KindStatusClosed {
		if t.Event.CreatedAt < nostr.Now()-1800 {
			return nil, nil
		}
		rootID := t.Event.ID.Hex()
		action, reason := "opened", ""
		if t.Event.Kind != nostr.KindIssue {
			rootID = ciNixRoot(t.Event)
			switch t.Event.Kind {
			case nostr.KindStatusOpen:
				action = "reopened"
			case nostr.KindStatusApplied:
				action, reason = "closed", "completed"
			case nostr.KindStatusClosed:
				action, reason = "closed", "not_planned"
			}
		}
		root, err := ciNixFindEvent(ctx, admission, rootID, nostr.KindIssue)
		if err != nil {
			return nil, err
		}
		if root.ID == (nostr.ID{}) || !ciNixContains(root, "a", t.Coordinate.String()) || root.PubKey != t.Event.PubKey && !maintainers[t.Event.PubKey.Hex()] {
			return nil, nil
		}
		if t.Event.Kind != nostr.KindIssue {
			prior, err := sqlite.PreviousNixIssueActivity(ctx, t.Coordinate.String(), t.Event.ID.Hex(), rootID)
			if err != nil {
				return nil, err
			}
			if prior == int(t.Event.Kind) || prior == 0 && t.Event.Kind == nostr.KindStatusOpen {
				return nil, nil
			}
		}
		state, err := ciNixDefaultState(ctx, admission, t.Coordinate, maintainers)
		if err != nil {
			return nil, err
		}
		refs, head, err := nostrstate.ParseParitySignedRefs(state)
		if err != nil || refs[head] == "" {
			return nil, nil
		}
		s, err := source([]string{refs[head]}, workflow.Trigger{Kind: workflow.Issues, Ref: head, Activity: action}, nostr.Tags{{"issue", rootID, t.Event.ID.Hex(), action, reason}})
		if err != nil {
			return nil, nil
		}
		return []graspci.NixSource{s}, nil
	}
	if t.Event.Kind != nostr.KindRepositoryState {
		return nil, nil
	}
	refs, _, err := nostrstate.ParseParitySignedRefs(t.Event)
	if err != nil {
		return nil, nil
	}
	prior, err := sqlite.PreviousNixState(ctx, t.Coordinate.String(), t.Event.ID.Hex())
	if err != nil {
		return nil, err
	}
	var previous map[string]string
	if len(prior) > 0 {
		var ev nostr.Event
		if json.Unmarshal(prior, &ev) != nil {
			return nil, errors.New("invalid previous admitted state")
		}
		previous, _, err = nostrstate.ParseParitySignedRefs(ev)
		if err != nil {
			return nil, err
		}
	}
	if t.Event.CreatedAt < nostr.Now()-1800 {
		return nil, nil
	}
	names := make([]string, 0, len(refs))
	for name := range refs {
		names = append(names, name)
	}
	slices.Sort(names)
	var result []graspci.NixSource
	for _, name := range names {
		oid := refs[name]
		if previous[name] == oid {
			continue
		}
		var changes []string
		if strings.HasPrefix(name, "refs/heads/") {
			changes, _ = workflow.ChangedFiles(ctx, base.GitDir, previous[name], oid, false)
		}
		s, err := source([]string{oid}, workflow.Trigger{Kind: workflow.Push, Ref: name, ChangedFiles: changes}, nil)
		if err != nil {
			continue
		}
		result = append(result, s)
	}
	return result, nil
}

func ciNixSourcePath(cfg config.Config, mapping store.Mapping) (string, bool) {
	if mapping.Migrating || mapping.Owner == "" || mapping.RepoName == "" || filepath.Base(mapping.Owner) != mapping.Owner || filepath.Base(mapping.RepoName) != mapping.RepoName || mapping.Owner == ".." || mapping.RepoName == ".." {
		return "", false
	}
	return filepath.Join(cfg.GiteaRepositoriesDir, mapping.Owner, mapping.RepoName+".git"), true
}

// The object database is not repository-state authority: it also contains PR-only objects.
func ciNixManualInState(state nostr.Event, ref, commit string, objects []string, peel func(string) (string, error)) bool {
	refs, _, err := nostrstate.ParseParitySignedRefs(state)
	if err != nil || len(objects) == 0 || objects[0] != commit {
		return false
	}
	bound := map[string]bool{}
	for name, oid := range refs {
		if ref != "" && name != ref {
			continue
		}
		if oid == commit {
			bound[oid] = true
			bound[commit] = true
			continue
		}
		if strings.HasPrefix(name, "refs/tags/") {
			if c, err := peel(oid); err == nil && c == commit {
				bound[oid] = true
				bound[commit] = true
			}
		}
	}
	for _, oid := range objects {
		if !bound[oid] {
			return false
		}
	}
	return true
}

func ciNixFindEvent(ctx context.Context, a *repoadmission.Service, raw string, kind nostr.Kind) (nostr.Event, error) {
	id, err := nostr.IDFromHex(raw)
	if err != nil {
		return nostr.Event{}, nil
	}
	var result nostr.Event
	err = a.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{kind}, IDs: []nostr.ID{id}}, func(ev nostr.Event) bool {
		if ev.ID == id && ev.Kind == kind {
			result = ev
			return false
		}
		return true
	})
	return result, err
}
func ciNixContains(ev nostr.Event, tag, value string) bool {
	for _, t := range ev.Tags {
		if len(t) > 1 && t[0] == tag && t[1] == value {
			return true
		}
	}
	return false
}
func ciNixSingle(ev nostr.Event, key string) string {
	var value string
	found := false
	for _, t := range ev.Tags {
		if len(t) > 0 && t[0] == key {
			if found || len(t) < 2 {
				return ""
			}
			found = true
			value = t[1]
		}
	}
	return value
}
func ciNixRoot(ev nostr.Event) string {
	var value string
	for _, t := range ev.Tags {
		if len(t) > 1 && (t[0] == "E" || t[0] == "e" && len(t) > 3 && t[3] == "root") {
			if value != "" && value != t[1] {
				return ""
			}
			value = t[1]
		}
	}
	if value == "" {
		value = ciNixSingle(ev, "e")
	}
	return value
}
func ciNixDefaultState(ctx context.Context, a *repoadmission.Service, c nostrauthz.RepositoryCoordinate, maintainers map[string]bool) (nostr.Event, error) {
	var best nostr.Event
	err := a.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryState}, Tags: nostr.TagMap{"d": {c.RepoID}}}, func(ev nostr.Event) bool {
		// Owner state is unambiguously rooted in this perspective; other same-d
		// states must explicitly bind the repository as well as the maintainer.
		if ev.PubKey.Hex() != c.OwnerPubkey && (!maintainers[ev.PubKey.Hex()] || !ciNixContains(ev, "a", c.String())) {
			return true
		}
		if best.ID == (nostr.ID{}) || ev.CreatedAt > best.CreatedAt || ev.CreatedAt == best.CreatedAt && ev.ID.Hex() < best.ID.Hex() {
			best = ev
		}
		return true
	})
	return best, err
}
func ciNixRelease(ctx context.Context, a *repoadmission.Service, ev nostr.Event, repo string) (string, nostr.Tags, workflow.Trigger, error) {
	var empty workflow.Trigger
	app, version, channel, commit := ciNixSingle(ev, "a"), ciNixSingle(ev, "version"), ciNixSingle(ev, "c"), ciNixSingle(ev, "commit")
	identifier, ok := strings.CutPrefix(app, strconv.Itoa(int(nostr.KindSoftwareApplication))+":"+ev.PubKey.Hex()+":")
	if !ok || identifier == "" || version == "" || channel == "" || len(commit) != 40 || ciNixSingle(ev, "i") != identifier || ciNixSingle(ev, "d") != identifier+"@"+version {
		return "", nil, empty, nil
	}
	appBound := false
	err := a.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindSoftwareApplication}, Authors: []nostr.PubKey{ev.PubKey}, Tags: nostr.TagMap{"d": {identifier}}}, func(e nostr.Event) bool {
		appBound = ciNixSingle(e, "d") == identifier && ciNixSingle(e, "name") != "" && ciNixContains(e, "a", repo)
		return !appBound
	})
	if err != nil || !appBound {
		return "", nil, empty, err
	}
	tags := nostr.Tags{{"a", strconv.Itoa(int(nostr.KindReleaseArtifactSets)) + ":" + ev.PubKey.Hex() + ":" + identifier + "@" + version, "", ev.ID.Hex()}, {"release", app, version, channel}}
	ids := map[string]bool{}
	platforms := map[string]bool{}
	for _, tag := range ev.Tags {
		if len(tag) == 0 || tag[0] != "e" {
			continue
		}
		if len(tag) < 2 || ids[tag[1]] || len(ids) >= 256 {
			return "", nil, empty, nil
		}
		ids[tag[1]] = true
		asset, err := ciNixFindEvent(ctx, a, tag[1], 3063)
		if err != nil {
			return "", nil, empty, err
		}
		if asset.PubKey != ev.PubKey || asset.Content != "" || ciNixSingle(asset, "i") != identifier || ciNixSingle(asset, "version") != version || len(ciNixSingle(asset, "x")) != 64 || !strings.Contains(ciNixSingle(asset, "m"), "/") {
			return "", nil, empty, nil
		}
		if v := ciNixSingle(asset, "commit"); v != "" && v != commit {
			return "", nil, empty, nil
		}
		for _, field := range asset.Tags {
			if len(field) > 1 && field[0] == "a" && field[1] != app {
				return "", nil, empty, nil
			}
			if len(field) > 1 && field[0] == "f" {
				platforms[field[1]] = true
			}
		}
		tags = append(tags, nostr.Tag{"release-asset", asset.ID.Hex()})
	}
	if len(ids) == 0 {
		return "", nil, empty, nil
	}
	for _, tag := range ev.Tags {
		if len(tag) > 1 && tag[0] == "f" {
			if !platforms[tag[1]] {
				return "", nil, empty, nil
			}
			delete(platforms, tag[1])
		}
	}
	if len(platforms) != 0 {
		return "", nil, empty, nil
	}
	return commit, tags, workflow.Trigger{Kind: workflow.Release, Application: app, Channel: channel}, nil
}

func ciNixPRThread(ctx context.Context, a *repoadmission.Service, coordinate, rootID, parentID string) (nostr.Tags, string, string, error) {
	rootKey, e1 := nostr.IDFromHex(rootID)
	parentKey, e2 := nostr.IDFromHex(parentID)
	if e1 != nil || e2 != nil {
		return nil, "", "", nil
	}
	var root, parent nostr.Event
	err := a.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate}, IDs: []nostr.ID{rootKey, parentKey}}, func(ev nostr.Event) bool {
		if ev.ID == rootKey && ev.Kind == nostr.KindGitPullRequest {
			root = ev
		}
		if ev.ID == parentKey {
			parent = ev
		}
		return true
	})
	if err != nil {
		return nil, "", "", err
	}
	if root.ID != rootKey || parent.ID != parentKey || root.PubKey != parent.PubKey {
		return nil, "", "", nil
	}
	if !ciNixContains(root, "a", coordinate) {
		return nil, "", "", nil
	}
	if rootKey != parentKey {
		linked := false
		for _, tag := range parent.Tags {
			if len(tag) > 1 && (tag[0] == "E" || tag[0] == "e" && len(tag) > 3 && tag[3] == "root") && tag[1] == rootID {
				linked = true
			}
		}
		if !linked {
			return nil, "", "", nil
		}
	}
	var commit, branch string
	for _, tag := range parent.Tags {
		if len(tag) > 1 && tag[0] == "c" {
			if commit != "" {
				return nil, "", "", nil
			}
			commit = tag[1]
		}
	}
	for _, tag := range root.Tags {
		if len(tag) > 1 && tag[0] == "b" {
			if branch != "" {
				return nil, "", "", nil
			}
			branch = tag[1]
		}
	}
	if commit == "" {
		return nil, "", "", nil
	}
	return nostr.Tags{{"E", rootID}, {"K", strconv.Itoa(int(nostr.KindGitPullRequest))}, {"P", root.PubKey.Hex()}, {"e", parentID}, {"k", strconv.Itoa(int(parent.Kind))}, {"p", parent.PubKey.Hex()}}, commit, branch, nil
}

func (d ciRelayDialer) Probe(ctx context.Context, endpoint string) (relay.Capabilities, error) {
	normalized, err := relay.NormalizeEndpoint(endpoint)
	if err != nil {
		return relay.Capabilities{}, err
	}
	if d.local != nil && (normalized == d.localEndpoint || normalized == d.publicAlias) {
		return d.local.Probe(ctx, d.localEndpoint)
	}
	return d.remote.Probe(ctx, normalized)
}
