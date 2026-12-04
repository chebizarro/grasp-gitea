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
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"net/http"
	"slices"
	"strings"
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
		err = admission.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{30617}, Tags: nostr.TagMap{"d": []string{coord.RepoID}}}, func(ev nostr.Event) bool {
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

func openCISecretInbox(cfg config.Config, intake *graspci.Coordinator, ledger *store.ParityCILedger) (*graspci.SecretInbox, error) {
	if intake == nil || cfg.GRASPCISecretStorageKeyFile == "" {
		return nil, nil
	}
	key, err := cfg.OpenCIStorageKey()
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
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
	return &graspci.SecretInbox{Frontier: graspci.SecretFrontier{Keys: ring, Store: ledger}, Relays: inboxes,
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

type ciRelayDialer struct {
	remote, local *relay.Client
	localEndpoint string
}

func (d ciRelayDialer) Connect(ctx context.Context, endpoint string) (*relay.Session, error) {
	normalized, err := relay.NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if d.local != nil && normalized == d.localEndpoint {
		return d.local.Connect(ctx, normalized)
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
	return dialer, err
}

func (d ciRelayDialer) Probe(ctx context.Context, endpoint string) (relay.Capabilities, error) {
	normalized, err := relay.NormalizeEndpoint(endpoint)
	if err != nil {
		return relay.Capabilities{}, err
	}
	if d.local != nil && normalized == d.localEndpoint {
		return d.local.Probe(ctx, normalized)
	}
	return d.remote.Probe(ctx, normalized)
}
