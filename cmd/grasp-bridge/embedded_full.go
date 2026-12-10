//go:build full

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/clientip"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/negserver"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/publisher"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type mappingLister interface {
	ListMappings(ctx context.Context) ([]store.Mapping, error)
}

type announcementLookup func(ctx context.Context, repoID string) ([]nostr.Event, error)
type stateEventResolver func(ctx context.Context, ev *nostr.Event) (store.Mapping, error)

func makeStateEventResolver(mappings mappingLister, lookup announcementLookup, trustedBridgePubkey string, acceptedOnly bool, held ...announcementLookup) stateEventResolver {
	return func(ctx context.Context, ev *nostr.Event) (store.Mapping, error) {
		if ev == nil || ev.Kind != nostr.KindRepositoryState {
			return store.Mapping{}, fmt.Errorf("repository state event is required")
		}
		if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
			return store.Mapping{}, err
		}
		repoID := ""
		if d := ev.Tags.Find("d"); d != nil && len(d) >= 2 {
			repoID = strings.TrimSpace(d[1])
		}
		if repoID == "" {
			return store.Mapping{}, fmt.Errorf("repository state event missing d tag")
		}
		if mappings == nil {
			return store.Mapping{}, fmt.Errorf("%w: mapping store unavailable", nostrauthz.ErrAuthorityUnavailable)
		}

		allMappings, err := mappings.ListMappings(ctx)
		if err != nil {
			return store.Mapping{}, fmt.Errorf("list repository mappings: %w", err)
		}
		hints := relayStateOwnerHints(ev, repoID)
		signer := ev.PubKey.Hex()
		trustedBridge := trustedBridgePubkey != "" && signer == trustedBridgePubkey

		var events []nostr.Event
		if lookup != nil {
			var err error
			events, err = lookup(ctx, repoID)
			if err != nil {
				return store.Mapping{}, err
			}
		}
		if !acceptedOnly {
			// Legacy GRASP-01 also authorizes from signed provisioner cache.
			for _, m := range allMappings {
				if m.RepoID != repoID || m.AnnouncementEventJSON == "" {
					continue
				}
				var cached nostr.Event
				if json.Unmarshal([]byte(m.AnnouncementEventJSON), &cached) == nil && cached.PubKey.Hex() == m.Pubkey && cached.Tags.GetD() == repoID {
					events = append(events, cached)
				}
			}
		}
		resolver := nostrauthz.NewResolver(events)
		var heldEvents []nostr.Event
		var loadedHeld bool
		var authorized []store.Mapping
		var resolvedAuthority bool
		for _, mapping := range allMappings {
			if mapping.RepoID != repoID || mapping.Pubkey == "" {
				continue
			}
			ownerPK, err := nostr.PubKeyFromHex(mapping.Pubkey)
			if err != nil {
				continue
			}
			mapping.Pubkey = ownerPK.Hex()
			coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}.String()

			authority, err := resolver.Resolve(coord)
			if err != nil {
				continue
			}
			resolvedAuthority = true
			if authority.IsAuthorized(signer) {
				authorized = append(authorized, mapping)
				continue
			}
			// Git can discover a transitively reciprocal signer through a
			// listed announcement in purgatory. The owner anchor must already
			// be visible, and held edges are not inputs to CI or relay reads.
			if len(held) != 0 {
				if !loadedHeld {
					heldEvents, err = held[0](ctx, repoID)
					if err != nil {
						return store.Mapping{}, err
					}
					loadedHeld = true
				}
				graph := slices.Clone(events)
				for _, ev := range heldEvents {
					if ev.PubKey != ownerPK {
						graph = append(graph, ev)
					}
				}
				if graspci.ConfirmedMaintainers(authority.Coordinate, graph)[signer] {
					authorized = append(authorized, mapping)
					continue
				}
			}
			// Bridge trust is explicit and state-only. The signed owner hint
			// must select this already-resolved provisioned coordinate.
			if trustedBridge {
				if _, hinted := hints[mapping.Pubkey]; hinted {
					authorized = append(authorized, mapping)
				}
			}
		}
		if len(authorized) == 0 {
			if !resolvedAuthority {
				return store.Mapping{}, fmt.Errorf("%w: no valid owner announcement for %q", nostrauthz.ErrAuthorityUnavailable, repoID)
			}
			return store.Mapping{}, fmt.Errorf("%w: signer %s for repository id %q", nostrauthz.ErrUnauthorized, signer, repoID)
		}
		if len(authorized) == 1 {
			return authorized[0], nil
		}
		var hinted []store.Mapping
		for _, mapping := range authorized {
			if _, ok := hints[mapping.Pubkey]; ok {
				hinted = append(hinted, mapping)
			}
		}
		if len(hinted) == 1 {
			return hinted[0], nil
		}
		return store.Mapping{}, fmt.Errorf("%w: signer %s and repository id %q", nostrauthz.ErrAmbiguousRepository, signer, repoID)
	}
}

func configuredBridgePubkey(cfg config.Config) (string, error) {
	// The bunker authority in a NIP-46 URL is the exact public key returned by
	// the durable Signet-backed ServerSigner, so it can be known before the
	// signer session is connected later in startup.
	if strings.TrimSpace(cfg.SignetBunkerURL) != "" {
		u, err := url.Parse(cfg.SignetBunkerURL)
		if err != nil || !strings.EqualFold(u.Scheme, "bunker") {
			return "", fmt.Errorf("invalid Signet bunker URL")
		}
		pk, err := nostr.PubKeyFromHex(u.Hostname())
		if err != nil {
			return "", fmt.Errorf("invalid Signet bunker pubkey: %w", err)
		}
		return pk.Hex(), nil
	}
	if strings.TrimSpace(cfg.BridgeNsec) != "" {
		bridgeSigner, err := publisher.NewLocalServerSigner(cfg.BridgeNsec)
		if err != nil {
			return "", err
		}
		return bridgeSigner.PublicKey(), nil
	}
	return "", nil
}

func relayStateOwnerHints(ev *nostr.Event, repoID string) map[string]struct{} {
	hints := map[string]struct{}{}
	for _, tag := range ev.Tags {
		if len(tag) < 2 {
			continue
		}
		switch tag[0] {
		case "p":
			if pk, err := nostr.PubKeyFromHex(tag[1]); err == nil {
				hints[pk.Hex()] = struct{}{}
			}
		case "a":
			if coord, err := nostrauthz.ParseRepositoryCoordinate(tag[1]); err == nil && coord.RepoID == repoID {
				hints[coord.OwnerPubkey] = struct{}{}
			}
		}
	}
	return hints
}

func startEmbeddedRelay(ctx context.Context, cfg config.Config, policies *policy.Store, logger *slog.Logger, provision *provisioner.Service, profiles ...*profileRegistry) (string, http.Handler, func(context.Context) error, *repoadmission.Service, error) {
	r := khatru.NewRelay()
	var private *graspprivate.Gate
	var stopPrivate func()
	started := false
	defer func() {
		if !started && stopPrivate != nil {
			stopPrivate()
		}
	}()
	if cfg.GRASP08Enabled {
		if len(profiles) == 0 || profiles[0] == nil {
			return "", nil, nil, nil, errors.New("missing private ingress registry")
		}
		privateCtx, cancel := context.WithCancel(ctx)
		stopPrivate = cancel
		gate, err := newPrivateRelayGate(privateCtx, cfg, r)
		if err != nil {
			return "", nil, nil, nil, err
		}
		private = gate
		profiles[0].private = gate
	}
	if err := bindRelayTrust(cfg.EmbeddedRelayDB, cfg.GRASP08Enabled); err != nil {
		return "", nil, nil, nil, err
	}
	db := &lmdb.LMDBBackend{Path: cfg.EmbeddedRelayDB}
	if err := db.Init(); err != nil {
		return "", nil, nil, nil, fmt.Errorf("init embedded relay db: %w", err)
	}

	repoStore, err := store.Open(cfg.DBPath)
	if err != nil {
		db.Close()
		return "", nil, nil, nil, fmt.Errorf("open embedded relay mapping store: %w", err)
	}

	if err := repoStore.BindRepositoryTrustProfile(ctx, cfg.GRASP08Enabled); err != nil {
		db.Close()
		repoStore.Close()
		return "", nil, nil, nil, err
	}
	var admission *repoadmission.Service
	query := func(ctx context.Context, f nostr.Filter, limit int) iter.Seq[nostr.Event] {
		return admission.PolicyQuery(ctx, f, limit)
	}
	announcements := func(read func(context.Context, nostr.Filter, int) iter.Seq[nostr.Event]) announcementLookup {
		return func(ctx context.Context, repoID string) ([]nostr.Event, error) {
			filter := nostr.Filter{
				Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement},
				Tags:  nostr.TagMap{"d": []string{repoID}},
				Limit: 500,
			}
			events := make([]nostr.Event, 0)
			for ev := range read(ctx, filter, 500) {
				events = append(events, ev)
			}
			return events, nil
		}
	}
	trustedBridgePubkey, bridgeKeyErr := configuredBridgePubkey(cfg)
	if bridgeKeyErr != nil {
		logger.Warn("embedded relay cannot derive configured bridge pubkey", "error", bridgeKeyErr)
	}
	var gitHeld []announcementLookup
	if cfg.GRASP02Enabled && !cfg.GRASP08Enabled {
		gitHeld = append(gitHeld, func(ctx context.Context, id string) ([]nostr.Event, error) {
			return admission.HeldListedAnnouncements(ctx, id, provision.IsListedAnnouncement)
		})
	}
	resolve := makeStateEventResolver(repoStore, announcements(query), trustedBridgePubkey, cfg.GRASP02Enabled || cfg.GRASPCIEnabled, gitHeld...)
	archiveLists := bindArchiveAccess(cfg, policies, repoStore)
	rules := repoadmission.Rules{Config: cfg.ParityConfig, RepositoriesDir: cfg.GiteaRepositoriesDir, Ledger: repoStore, ArchiveLists: archiveLists,
		Listed: provision.IsListedAnnouncement, ResolveState: resolve, Query: query,
		HeldDiscovery: func(ctx context.Context, id string, listed func(nostr.Event) bool) ([]nostr.Event, error) {
			return admission.HeldListedAnnouncements(ctx, id, listed)
		},
		WalkVisible: func(ctx context.Context, f nostr.Filter, visit func(nostr.Event) bool) error {
			return admission.WalkVisible(ctx, f, visit)
		},
		CoordinateOf: func(ctx context.Context, ev nostr.Event) (string, bool, error) { return admission.Visible(ctx, ev) },
		Allowed: func(c nostrauthz.RepositoryCoordinate) bool {
			allow := cfg.PubkeyAllowlist
			if snapshot := policies.Current(); snapshot != nil {
				allow = snapshot.PubkeyAllowlist
			}
			pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
			if err != nil {
				return false
			}
			_, hexAllowed := allow[c.OwnerPubkey]
			_, npubAllowed := allow[nip19.EncodeNpub(pk)]
			return len(allow) == 0 || hexAllowed || npubAllowed
		},
	}
	var visibilityFence func(func() error) error
	if private != nil {
		rules.PrivateMember = private.Members.Contains
		visibilityFence = func(commit func() error) error {
			return private.Members.FenceVisibility(commit, func() {
				// RefreshReferences drops derived authority on read errors.
				if _, err := private.Members.RefreshReferences(private.Lifetime, admission, private.Endpoint); err != nil && private.Lifetime.Err() == nil {
					logger.Warn("private announcement membership refresh failed")
				}
			})
		}
	}
	if cfg.GRASP06Enabled {
		if len(profiles) == 0 || profiles[0] == nil || profiles[0].submissions == nil {
			db.Close()
			repoStore.Close()
			return "", nil, nil, nil, fmt.Errorf("GRASP-06 submission service not wired")
		}
		rules.Contributor = profiles[0].submissions.Policy()
	}
	var lifecycleOptions []repoadmission.Option
	if cfg.GRASPLifecycleEnabled {
		life, err := repolifecycle.New(cfg.GraspRelayURL, cfg.GRASPDeletionDisrespector, time.Now)
		if err != nil {
			db.Close()
			repoStore.Close()
			return "", nil, nil, nil, fmt.Errorf("initialize repository lifecycle: %w", err)
		}
		retirePR := provision.RetireLifecyclePR
		if cfg.GRASP06Enabled {
			submissions := profiles[0].submissions
			retirePR = func(ctx context.Context, target store.LifecycleHeldRecord) error {
				if err := provision.RetireLifecyclePR(ctx, target); err != nil {
					return err
				}
				return submissions.RetireLifecycleSubmission(ctx, target)
			}
		}
		lifecycleOptions = append(lifecycleOptions, repoadmission.WithLifecycle(life, cfg.GRASPHoldingRetention), repoadmission.WithLifecycleArchive(provision.ArchiveLifecyclePlacement), repoadmission.WithLifecyclePRRetirement(retirePR), repoadmission.WithLifecycleRollback(provision.RollbackLifecycleState), repoadmission.WithLifecycleArchiveExpiry(func(path string) error {
			return repolifecycle.RemoveArchive(filepath.Dir(cfg.DBPath), path)
		}), repoadmission.WithLifecycleArchiveError(func(err error) {
			logger.Warn("repository lifecycle transition remains parked", "error", err)
		}))
	}
	admission = repoadmission.New(repoStore, db, rules.Evaluate, func(c nostrauthz.RepositoryCoordinate, fn func() error) error {
		owner, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		return provision.WithRepositoryPlacement(owner, c.RepoID, fn)
	}, append(lifecycleOptions, repoadmission.WithHydration(cfg.GRASP02Enabled), repoadmission.WithHydrationStaging(filepath.Join(filepath.Dir(cfg.DBPath), "git-hydration")),
		repoadmission.WithMailboxRepositoryPolicy(rules.MailboxRepositoryEligible),
		repoadmission.WithAnnouncementVisibilityFence(visibilityFence),
		repoadmission.WithArchiveTransition(provision.ApplyArchiveTransition), repoadmission.WithArchiveReserve(provision.ChargeArchive))...)
	legacy := rules
	legacy.Query = func(_ context.Context, f nostr.Filter, limit int) iter.Seq[nostr.Event] {
		return db.QueryEvents(f, limit)
	}
	legacy.ResolveState = makeStateEventResolver(repoStore, announcements(legacy.Query), trustedBridgePubkey, false)
	legacy.CoordinateOf = nil
	if err := admission.Recover(ctx); err != nil {
		db.Close()
		repoStore.Close()
		return "", nil, nil, nil, fmt.Errorf("recover admission: %w", err)
	}
	if cfg.GRASPLifecycleEnabled {
		if err := provision.RecoverLifecycleQuiesce(ctx); err != nil {
			logger.Warn("recover lifecycle Git write fence", "error", err)
		}
	}
	if err := admission.ExpireLifecycleRequests(ctx); err != nil {
		db.Close()
		repoStore.Close()
		return "", nil, nil, nil, fmt.Errorf("reconcile repository lifecycle retention: %w", err)
	}
	if private == nil {
		if err := admission.ImportStored(ctx, legacy.Evaluate); err != nil {
			db.Close()
			repoStore.Close()
			return "", nil, nil, nil, fmt.Errorf("index retained relay events: %w", err)
		}
	}
	if cfg.GRASP06Enabled {
		profiles[0].submissions.BindAdmission(admission)
		if err := profiles[0].submissions.Recover(ctx); err != nil {
			db.Close()
			repoStore.Close()
			return "", nil, nil, nil, fmt.Errorf("recover GRASP-06: %w", err)
		}
	}
	localURL := fmt.Sprintf("ws://localhost:%d", cfg.EmbeddedRelayPort)
	if private != nil {
		localURL = privateLocalRelay
	}
	drain := wireEmbeddedAdmission(ctx, r, admission, localURL, cfg.GRASPCIEnabled)
	admission.SetBroadcast(func(ev nostr.Event) { r.BroadcastEvent(ev) })
	if admission.LifecycleEnforcing() {
		r.Info.AddSupportedNIP("9")
		r.Info.AddSupportedNIP("62")
	}
	if cfg.GRASP02Enabled {
		// Boot validation records the dedicated service signer first.
		if keys := cfg.AdmissionOwnerKeys(); len(keys) > 0 {
			r.Info.PubKey = &keys[0]
		}
		// khatru's own NIP-77 stays off (r.Negentropy is never set): on this
		// pin it decodes unchecked wire lengths and can panic while parsing a
		// short frame. NIP-77 is answered by negserver, which validates every
		// message, bounds sessions and reconciles over the visible set.
		if len(profiles) > 0 && profiles[0] != nil {
			clients := clientip.New(cfg.NIP46TrustedProxyCIDRs)
			if err := serveEmbeddedNegentropy(profiles[0], r, private, negserver.DefaultLimits(), embeddedNegentropySnapshot(ctx, drain, admission), clients.IP, logger); err != nil {
				db.Close()
				repoStore.Close()
				return "", nil, nil, nil, fmt.Errorf("serve NIP-77: %w", err)
			}
		}
	}
	workerCtx, stop := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			if cfg.GRASP05Enabled || cfg.GRASPLifecycleEnabled {
				if err := admission.Recover(workerCtx); err != nil && workerCtx.Err() == nil {
					logger.Warn("retry archive admission intents", "error", err)
				}
			}
			if cfg.GRASPLifecycleEnabled {
				if err := provision.RecoverLifecycleQuiesce(workerCtx); err != nil && workerCtx.Err() == nil {
					logger.Warn("recover lifecycle Git write fence", "error", err)
				}
				if err := admission.ExpireLifecycleRequests(workerCtx); err != nil && workerCtx.Err() == nil {
					logger.Warn("expire lifecycle requests", "error", err)
				}
			}
			if err := admission.Promote(workerCtx, func(ev nostr.Event) { r.BroadcastEvent(ev) }); err != nil && workerCtx.Err() == nil {
				logger.Warn("purgatory sweep failed", "error", err)
			}
			select {
			case <-workerCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}()

	relayRootHandler := drain.wrap(graspNIP11Handler(r, cfg, policies, profiles...))
	addr := fmt.Sprintf(":%d", cfg.EmbeddedRelayPort)
	httpServer := &http.Server{Addr: addr, Handler: relayRootHandler}
	if private == nil {
		go func() {
			logger.Info("embedded relay listening", "addr", addr, "db", cfg.EmbeddedRelayDB)
			if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("embedded relay failed", "error", err)
			}
		}()
	}

	shutdown := func(shutdownCtx context.Context) error {
		if stopPrivate != nil {
			stopPrivate()
		}
		stop()
		drain.stop()
		httpErr := httpServer.Shutdown(shutdownCtx)
		if err := drain.wait(shutdownCtx); err != nil {
			return err
		}
		select {
		case <-workerDone:
		case <-shutdownCtx.Done():
			return shutdownCtx.Err()
		}
		db.Close()
		if err := repoStore.Close(); err != nil && httpErr == nil {
			return err
		}
		return httpErr
	}

	started = true
	return localURL, relayRootHandler, shutdown, admission, nil
}

// serveEmbeddedNegentropy answers NIP-77 for the embedded relay, through the
// khatru ingress in public mode and through the gate in private mode, with
// the relay's request policy in both. Public clients are counted by the
// trusted client address (clientKey), private ones by member. It fails if
// khatru's own NIP-77 handler is on.
func serveEmbeddedNegentropy(registry *profileRegistry, r *khatru.Relay, private *graspprivate.Gate, limits negserver.Limits, snapshot negserver.Snapshot, clientKey func(*http.Request) string, logger *slog.Logger) error {
	neg := negserver.New(limits, snapshot, logger)
	if private != nil {
		if r.Negentropy {
			return negserver.ErrKhatruNegentropy
		}
		private.Negentropy = neg
		private.NegentropyPolicy = negserver.RequestPolicy(r)
	} else {
		ingress, err := neg.Khatru(r, r, clientKey)
		if err != nil {
			return err
		}
		registry.publicRelay = ingress
	}
	registry.negentropy = neg
	return nil
}

// embeddedNegentropySnapshot reads a NEG-OPEN set under the same drain and
// lifetime guards as REQ, through the admission visibility predicate.
func embeddedNegentropySnapshot(lifetime context.Context, drain *embeddedRelayDrain, admission *repoadmission.Service) negserver.Snapshot {
	return func(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error {
		if err := lifetime.Err(); err != nil {
			return err
		}
		if !drain.begin() {
			return context.Canceled
		}
		defer drain.active.Done()
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		return admission.Snapshot(ctx, f, limit, visit)
	}
}

func wireEmbeddedAdmission(lifetime context.Context, r *khatru.Relay, admission *repoadmission.Service, localURL string, liveCI ...bool) *embeddedRelayDrain {
	drain := &embeddedRelayDrain{}
	r.Info.AddSupportedNIP("40") // visibility enforces expiry without khatru deleting raw bytes
	r.QueryStored = func(ctx context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
		if lifetime.Err() != nil {
			return func(func(nostr.Event) bool) {}
		}
		limit := 500
		if khatru.IsNegentropySession(ctx) {
			limit *= 20
		}
		return func(yield func(nostr.Event) bool) {
			if !drain.begin() {
				return
			}
			defer drain.active.Done()
			admission.Query(ctx, f, limit)(yield)
		}
	}
	r.Count = func(ctx context.Context, f nostr.Filter) (uint32, error) {
		if err := lifetime.Err(); err != nil {
			return 0, err
		}
		if !drain.begin() {
			return 0, context.Canceled
		}
		defer drain.active.Done()
		return admission.Count(ctx, f)
	}
	// The synchronous OnEvent hook routes the update and can report refusal.
	// Mark an internal listener to khatru so a successful local-only delivery
	// does not incorrectly produce "no one was listening".
	if len(liveCI) > 0 && liveCI[0] {
		r.OnEphemeralEvent = func(context.Context, nostr.Event) {}
	}
	// Ephemeral events never reach the durable write callback.
	r.OnEvent = func(ctx context.Context, ev nostr.Event) (bool, string) {
		if ev.Kind == wire.SecretUpdate && admission.LiveSecretEnabled() {
			if lifetime.Err() != nil || !drain.begin() {
				return true, "blocked: relay shutting down"
			}
			defer drain.active.Done()
			pk, _ := khatru.GetAuthed(ctx)
			err := admission.RouteLiveSecret(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Client, TransportIdentity: pk, SourceRelay: localURL})
			if err != nil {
				return true, "blocked: live secret update refused"
			}
			return false, ""
		}
		return ev.Kind.IsEphemeral(), "only GRASP repository and collaboration events are accepted"
	}
	write := func(ctx context.Context, ev nostr.Event) error {
		if err := lifetime.Err(); err != nil {
			return err
		}
		if !drain.begin() {
			return context.Canceled
		}
		defer drain.active.Done()
		pk, _ := khatru.GetAuthed(ctx)
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		accepted, err := admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Client, TransportIdentity: pk, SourceRelay: localURL})
		if err != nil {
			return err
		}
		if !accepted {
			return eventstore.ErrDupEvent
		}
		return nil
	}
	r.StoreEvent, r.ReplaceEvent = write, write
	r.PreventBroadcast = func(ws *khatru.WebSocket, _ nostr.Filter, ev nostr.Event) bool {
		if lifetime.Err() != nil {
			return true
		}
		if !drain.begin() {
			return true
		}
		defer drain.active.Done()
		if ev.Kind == wire.SecretUpdate && admission.LiveSecretEnabled() {
			return false
		}
		_, visible, err := admission.Visible(ws.Context, ev)
		return err != nil || !visible
	}
	return drain
}

func graspNIP11Handler(relayHandler *khatru.Relay, cfg config.Config, policies *policy.Store, profiles ...*profileRegistry) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if snapshot := policies.Current(); snapshot != nil && !snapshot.EmbeddedRelay {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "application/nostr+json") {
			writeGRASPNIP11(w, relayHandler, cfg, policies, profiles...)
			return
		}
		if cfg.GRASP08Enabled {
			if private := privateGate(profiles); private != nil && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				private.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		if len(profiles) > 0 && profiles[0] != nil && profiles[0].publicRelay != nil {
			profiles[0].publicRelay.ServeHTTP(w, r)
			return
		}
		relayHandler.ServeHTTP(w, r)
	})
}

func writeGRASPNIP11(w http.ResponseWriter, relayHandler *khatru.Relay, cfg config.Config, policies *policy.Store, profiles ...*profileRegistry) {
	w.Header().Set("Content-Type", "application/nostr+json")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	info := *relayHandler.Info
	private := privateGate(profiles)
	if cfg.GRASP08Enabled && private != nil {
		info.SupportedNIPs = append([]any(nil), info.SupportedNIPs...)
		info.AddSupportedNIP("98")
	}
	if relayHandler.Count != nil {
		info.AddSupportedNIP("45")
	}
	if negentropyServed(profiles) {
		info.SupportedNIPs = append([]any(nil), info.SupportedNIPs...)
		info.AddSupportedNIP("77")
	}

	raw, err := json.Marshal(info)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	doc := map[string]any{}
	if err := json.Unmarshal(raw, &doc); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	supported := supportedProfiles(cfg.GRASP02Enabled, profiles)
	supported = appendMailboxProfile(cfg.GRASP03Enabled, supported, profiles)
	supported = appendArchiveProfile(cfg.GRASP05Enabled, supported, profiles)
	if cfg.GRASP08Enabled && private != nil {
		supported = append(supported, "GRASP-08")
	}
	supported = appendContributorProfile(cfg.GRASP06Enabled, supported, profiles)
	doc["supported_grasps"] = supported
	doc["repo_acceptance_criteria"] = "Repository announcements must list this service in clone and relays tags; collaboration events must reference a hosted repository or accepted issue, patch, or pull request."
	if cfg.GRASP05Enabled {
		doc["repo_acceptance_criteria"] = "Repository announcements normally list this service in clone and relays tags; verified maintainer and archive exceptions may apply. Collaboration events must reference a hosted repository or an accepted thread."
	}
	if slices.Contains(supported, "GRASP-06") {
		doc["repo_acceptance_criteria"] = doc["repo_acceptance_criteria"].(string) + " GRASP-06 contributor PRs may target unhosted repositories; admission requires matching Git data at the signed /prs/ endpoint."
	}
	allowlistEnabled := cfg.AllowlistEnabled()
	if snapshot := policies.Current(); snapshot != nil {
		allowlistEnabled = len(snapshot.PubkeyAllowlist) > 0
	}
	if allowlistEnabled {
		doc["curation"] = "Repository announcements are limited to the configured pubkey allowlist."
	}
	_ = json.NewEncoder(w).Encode(doc)
}
