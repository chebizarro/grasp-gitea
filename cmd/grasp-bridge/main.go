package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"fiatjaf.com/nostr"

	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/auth"
	"github.com/sharegap/grasp-gitea/internal/blossomkeeper"
	cashuwallet "github.com/sharegap/grasp-gitea/internal/cashu"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/configfabric"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/hiveci"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/loom"
	"github.com/sharegap/grasp-gitea/internal/nip05affiliation"
	"github.com/sharegap/grasp-gitea/internal/nip05resolve"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrmetrics"
	"github.com/sharegap/grasp-gitea/internal/outbox"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/profilesync"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/publisher"
	"github.com/sharegap/grasp-gitea/internal/reflector"
	"github.com/sharegap/grasp-gitea/internal/refsnostr"
	"github.com/sharegap/grasp-gitea/internal/registrytoken"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repoownership"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"github.com/sharegap/grasp-gitea/internal/scim"
	"github.com/sharegap/grasp-gitea/internal/signer"
	"github.com/sharegap/grasp-gitea/internal/store"
	"github.com/sharegap/grasp-gitea/internal/telemetry"
	"github.com/sharegap/grasp-gitea/internal/tenant"
	"github.com/sharegap/grasp-gitea/internal/webhook"
)

// mergeRelayURLs combines configured relay URLs with the embedded relay URL,
// deduplicating if the embedded URL is already in the list.
func installSCIMProvider(server *api.Server, st store.AuthStore, reconciler scim.Reconciler) {
	server.SetSCIMHandler(scim.New(st, reconciler).Handler())
}

func mergeRelayURLs(configured []string, embeddedURL string) []string {
	result := append([]string{}, configured...)
	if embeddedURL != "" && !slices.Contains(result, embeddedURL) {
		result = append(result, embeddedURL)
	}
	return result
}

// relaySubscriptionURLs avoids subscribing to an embedded relay through both
// its local and public addresses. Treating those as separate upstream relays
// creates a reflection loop because externally received repository events are
// forwarded into the embedded relay.
func relaySubscriptionURLs(configured []string, embeddedURL string, publicEmbeddedURL string) []string {
	filtered := make([]string, 0, len(configured))
	publicEmbeddedURL = strings.TrimRight(strings.TrimSpace(publicEmbeddedURL), "/")
	for _, relayURL := range configured {
		if embeddedURL != "" && publicEmbeddedURL != "" &&
			strings.TrimRight(strings.TrimSpace(relayURL), "/") == publicEmbeddedURL {
			continue
		}
		filtered = append(filtered, relayURL)
	}
	return mergeRelayURLs(filtered, embeddedURL)
}

type giteaAdminCredentialTarget interface {
	ValidateAdminToken(context.Context, string, string) error
	SetAdminToken(string) error
}

type registryCredentialTarget interface {
	SetToken(string) error
}

func reloadGiteaAdminCredential(ctx context.Context, path, expectedLogin string, client giteaAdminCredentialTarget, monitor registryCredentialTarget) error {
	candidate, err := config.LoadGiteaAdminTokenFile(path)
	if err != nil {
		return err
	}
	if err := client.ValidateAdminToken(ctx, candidate, expectedLogin); err != nil {
		return err
	}
	// Both setters perform only the same syntactic checks already enforced by
	// LoadGiteaAdminTokenFile, so neither can reject a validated candidate.
	if monitor != nil {
		if err := monitor.SetToken(candidate); err != nil {
			return err
		}
	}
	return client.SetAdminToken(candidate)
}

func liveRelayURLs(policies *policy.Store, embeddedURL string) []string {
	snapshot := policies.Current()
	if snapshot == nil {
		return nil
	}
	if !snapshot.EmbeddedRelay {
		embeddedURL = ""
	}
	return relaySubscriptionURLs(snapshot.RelayURLs, embeddedURL, snapshot.GraspRelayURL)
}

func runLiveRelaySubscriber(ctx context.Context, policies *policy.Store, embeddedURL string, handler relay.Handler, logger *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			changes := policies.Changes()
			subCtx, cancel := context.WithCancel(ctx)
			subscriber := relay.New(liveRelayURLs(policies, embeddedURL), handler, logger)
			subscriber.Run(subCtx)
			select {
			case <-ctx.Done():
				cancel()
				subscriber.Wait()
				return
			case <-changes:
				cancel()
				subscriber.Wait()
				logger.Info("relay subscriptions hot-reloaded", "relays", liveRelayURLs(policies, embeddedURL))
			}
		}
	}()
	return done
}

func runLiveConfigSubscriber(ctx context.Context, policies *policy.Store, embeddedURL string, manager *configfabric.Manager, logger *slog.Logger) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			changes := policies.Changes()
			filter := manager.Filter()
			if len(filter.Authors) == 0 {
				logger.Warn("config fabric has no trusted authors; waiting for persisted trust-root update")
				select {
				case <-ctx.Done():
					return
				case <-changes:
					continue
				}
			}
			subCtx, cancel := context.WithCancel(ctx)
			handler := func(_ context.Context, ev *nostr.Event, sourceRelay string) error {
				return manager.HandleEvent(ctx, ev, sourceRelay)
			}
			subscriber := relay.NewWithFilter(liveRelayURLs(policies, embeddedURL), filter, handler, logger)
			subscriber.Run(subCtx)
			logger.Info("config fabric subscriber enabled", "relays", liveRelayURLs(policies, embeddedURL), "trusted_authors", len(filter.Authors))
			select {
			case <-ctx.Done():
				cancel()
				subscriber.Wait()
				return
			case <-changes:
				cancel()
				subscriber.Wait()
			}
		}
	}()
	return done
}

func reconcileHooksOnPolicyChange(ctx context.Context, policies *policy.Store, svc *provisioner.Service, logger *slog.Logger) {
	lastHookRelay := policies.Current().HookRelayURL
	for {
		changes := policies.Changes()
		select {
		case <-ctx.Done():
			return
		case <-changes:
			current := policies.Current().HookRelayURL
			if current == lastHookRelay {
				continue
			}
			if err := svc.ReconcileHooks(ctx); err != nil {
				logger.Warn("hook relay policy hot-apply had errors", "error", err)
			} else {
				lastHookRelay = current
				logger.Info("hook relay policy hot-applied")
			}
		}
	}
}

func newServerSigner(ctx context.Context, cfg config.Config, st store.AuthStore, relayURLs []string, logger *slog.Logger) (publisher.ServerSigner, error) {
	if cfg.GRASP08Enabled {
		if cfg.BridgeNsec == "" {
			return nil, nil
		}
		return publisher.NewLocalServerSigner(cfg.BridgeNsec)
	}
	if cfg.SignetBunkerURL != "" {
		if cfg.Production() && len(cfg.SignerMasterKey) != 32 {
			return nil, errors.New("SIGNER_MASTER_KEY is required for production durable signing")
		}
		// Restart-durable session: Signet authorization is one-time, so the
		// authorized NIP-46 client key is persisted and reused across restarts.
		serverSigner, err := signer.ConnectDurableSignetSigner(ctx, st, cfg.SignerMasterKey, cfg.SignetBunkerURL, relayURLs, logger)
		if err != nil {
			return nil, err
		}
		logger.Info("Signet NIP-46 server signer ready", "server_pubkey", serverSigner.PublicKey())
		return serverSigner, nil
	}
	if cfg.BridgeNsec == "" {
		return nil, nil
	}
	if cfg.Production() {
		return nil, errors.New("SIGNET_BUNKER_URL is required in production; BRIDGE_NSEC is dev fallback only")
	}
	logger.Warn("using BRIDGE_NSEC development fallback for server signing; configure SIGNET_BUNKER_URL for production")
	return publisher.NewLocalServerSigner(cfg.BridgeNsec)
}

type authStateInspector interface {
	HasAuthState(ctx context.Context) (bool, error)
	HasTenantState(ctx context.Context) (bool, error)
}

func guardPostgresTakeover(ctx context.Context, sqliteStore, postgresStore authStateInspector, allowEmptyTakeover bool) error {
	if allowEmptyTakeover {
		return nil
	}
	sqliteHasTenantState, err := sqliteStore.HasTenantState(ctx)
	if err != nil {
		return fmt.Errorf("inspect SQLite tenant state: %w", err)
	}
	if sqliteHasTenantState {
		postgresHasTenantState, err := postgresStore.HasTenantState(ctx)
		if err != nil {
			return fmt.Errorf("inspect Postgres tenant state: %w", err)
		}
		if !postgresHasTenantState {
			return fmt.Errorf("SQLite contains tenant or affiliation state but Postgres does not; migrate tenant state or set POSTGRES_ALLOW_EMPTY_TAKEOVER=true")
		}
	}
	sqliteHasState, err := sqliteStore.HasAuthState(ctx)
	if err != nil {
		return fmt.Errorf("inspect SQLite auth state: %w", err)
	}
	if !sqliteHasState {
		return nil
	}
	postgresHasState, err := postgresStore.HasAuthState(ctx)
	if err != nil {
		return fmt.Errorf("inspect Postgres auth state: %w", err)
	}
	if postgresHasState {
		return nil
	}
	return errors.New("refusing empty Postgres auth-store takeover: SQLite contains identities, tokens, or signer grants; migrate the SQLite auth state before setting POSTGRES_DSN, or set POSTGRES_ALLOW_EMPTY_TAKEOVER=true to intentionally start fresh")
}

func validateParityBoot(cfg *config.Config) error {
	if err := validateActDispatchMode(*cfg); err != nil {
		return err
	}
	if err := cfg.ValidateParityStartup(); err != nil {
		return err
	}
	if cfg.GRASP08Enabled {
		return validatePrivateBoot(cfg)
	}
	return nil
}

func handleAcceptedParityCI(ctx context.Context, intake *graspci.Coordinator, item repoadmission.FeedItem) error {
	if !item.Visible || item.Disposition == "archive" {
		return nil
	}
	return intake.HandleAccepted(ctx, item.Event, item.Coordinate, graspci.Provenance{Relay: item.SourceRelay, PlacementGeneration: item.PlacementGeneration})
}

func handleAcceptedGraspList(ctx context.Context, item repoadmission.FeedItem, handle relay.Handler) error {
	if !item.Visible || item.Event.Kind != nostr.KindUserGraspList {
		return nil
	}
	return handle(ctx, &item.Event, item.SourceRelay)
}

func handleSubscriberGraspList(ctx context.Context, ev *nostr.Event, source string, acceptedFeed bool, handle relay.Handler) error {
	if acceptedFeed {
		return nil
	}
	return handle(ctx, ev, source)
}

func handleAcceptedHiveCI(ctx context.Context, ledger *store.SQLiteStore, runner *hiveci.Runner, item repoadmission.FeedItem) error {
	if !item.Visible || item.Disposition == "archive" || item.Coordinate.OwnerPubkey == "" || item.Coordinate.RepoID == "" {
		return nil
	}
	allowed, err := ledger.RepositoryAutomationEligible(ctx, item.Coordinate.String())
	if err != nil || !allowed {
		return err
	}
	return runner.HandleAcceptedEvent(ctx, &item.Event, item.Coordinate)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	if !cfg.GRASP08Enabled {
		telemetryProvider, telemetryErr := telemetry.Init(context.Background())
		if telemetryErr != nil {
			logger.Warn("OpenTelemetry disabled after initialization failure", "error", telemetryErr)
		}
		defer func() {
			if telemetryProvider != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				telemetryProvider.Shutdown(ctx)
			}
		}()
	}
	policies, err := policy.Open(cfg.PolicyPath, cfg)
	if err != nil {
		logger.Error("failed to load persisted runtime policy", "path", cfg.PolicyPath, "error", err)
		os.Exit(1)
	}
	policies.ApplyTo(&cfg)
	if err := validateParityBoot(&cfg); err != nil {
		logger.Error("invalid parity configuration", "error", err)
		os.Exit(1)
	}
	var parityRelayClient *relay.Client
	var serviceSign relay.AuthSigner
	var servicePublicKey nostr.PubKey
	if cfg.GRASP02Enabled {
		serviceKey, err := cfg.OpenServiceSigner()
		if err != nil {
			logger.Error("cannot start parity relay session signer", "error", err)
			os.Exit(1)
		}
		serviceSign = func(ev *nostr.Event) error { return ev.Sign(serviceKey) }
		servicePublicKey = serviceKey.Public()
		parityRelayClient = relay.NewClient(serviceSign)
	}
	seedImport, seededFromEnv := policies.SeedImport()
	if seededFromEnv {
		logger.Info("authorized environment policy seed persisted", "audit_id", seedImport.AuditID, "authorized_by", seedImport.AuthorizedBy, "considered_variables", seedImport.ConsideredVariables)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		logger.Error("failed to open sqlite", "error", err)
		os.Exit(1)
	}
	defer st.Close()
	if err := st.BindRepositoryTrustProfile(context.Background(), cfg.GRASP08Enabled); err != nil {
		logger.Error("repository trust profile refused", "error", err)
		os.Exit(1)
	}
	if cfg.EmbeddedRelay {
		if err := bindRelayTrust(cfg.EmbeddedRelayDB, cfg.GRASP08Enabled); err != nil {
			logger.Error("relay trust profile refused", "error", err)
			os.Exit(1)
		}
	}

	// SQLite remains the store for repository/CI state. Auth, signer sessions,
	// identity links, profile-sync identity reads, webhook actor lookup, and
	// proxy audit/token state converge on Postgres when configured.
	var sharedStore store.AuthStore = st
	var postgresStore *store.PostgresStore
	if cfg.PostgresDSN != "" {
		postgresStore, err = store.OpenPostgres(cfg.PostgresDSN)
		if err != nil {
			logger.Error("failed to open shared Postgres auth store", "error", err)
			os.Exit(1)
		}
		defer postgresStore.Close()
		if err := postgresStore.BindRepositoryTrustProfile(context.Background(), cfg.GRASP08Enabled); err != nil {
			logger.Error("shared storage trust profile refused", "error", err)
			os.Exit(1)
		}
		if err := guardPostgresTakeover(context.Background(), st, postgresStore, cfg.PostgresAllowEmptyTakeover); err != nil {
			logger.Error("unsafe Postgres auth-store takeover", "sqlite_path", cfg.DBPath, "error", err)
			os.Exit(1)
		}
		if cfg.PostgresAllowEmptyTakeover {
			logger.Warn("empty Postgres auth-store takeover override enabled; SQLite auth-state migration guard bypassed")
		}
		sharedStore = postgresStore
		logger.Info("shared Postgres auth store enabled")
	}

	if err := bindCIStartup(context.Background(), cfg.ParityConfig, st, postgresStore); err != nil {
		logger.Error("failed to bind parity CI ledger", "error", err)
		os.Exit(1)
	}

	giteaClient := gitea.NewClient(cfg.GiteaURL, cfg.GiteaAdminToken).WithAdminUser(cfg.GiteaAdminUser).WithNativePullRepairState(st)
	hookRelayURL := cfg.HookRelayURL
	if cfg.GRASP08Enabled {
		hookRelayURL = "http://" + cfg.Listen
	}
	hookInstaller := hooks.NewInstaller(cfg.GiteaRepositoriesDir, cfg.HookBinaryPath, hookRelayURL)
	if !cfg.GRASP08Enabled {
		hookInstaller.SetPolicyStore(policies)
	}
	bindArchiveAccess(cfg, policies, st)
	hookInstaller.SetArchiveAccess(cfg.GRASP05Enabled)
	hookInstaller.SetPrivateMode(cfg.GRASP08Enabled)
	hookInstaller.SetHeldPRLookup(cfg.GRASP02Enabled)
	nip05Resolver := nip05resolve.NewResolver(5 * time.Minute)
	tenantSvc := tenant.New(sharedStore, giteaClient, cfg.TenantReconciliationEnabled, logger).WithDomainAffiliationMaxAge(cfg.DomainAffiliationMaxAge)
	provisionerSvc := provisioner.New(cfg, st, sharedStore, tenantSvc, giteaClient, hookInstaller, nip05Resolver, logger)
	provisionerSvc.SetPolicyStore(policies)

	ownershipMonitor := repoownership.New(cfg.GiteaRepositoriesDir, st, logger)
	if err := ownershipMonitor.Scan(context.Background()); err != nil {
		logger.Error("repository ownership startup preflight failed; refusing to enable writers", "error", err)
		os.Exit(1)
	}
	provisionerSvc.SetOwnershipPreflight(ownershipMonitor.CheckRepository)

	// Roll back any repository transfer interrupted by a previous crash before
	// ordinary hook reconciliation observes its transient physical path.
	if err := provisionerSvc.ReconcileMigrations(context.Background()); err != nil {
		logger.Warn("repository migration reconciliation had errors", "error", err)
	}

	if cfg.GRASP08Enabled {
		sealCtx, cancelSeal := context.WithTimeout(context.Background(), 5*time.Minute)
		err := provisionerSvc.ReconcilePrivateRepositories(sealCtx)
		cancelSeal()
		if err != nil {
			logger.Error("could not seal Gitea repositories", "error", err)
			os.Exit(1)
		}
	}

	// Reconcile any provisioning that was interrupted by a previous crash.
	// This re-installs hooks for mappings saved with hook_installed=false.
	if err := provisionerSvc.ReconcileHooks(context.Background()); err != nil {
		logger.Warn("hook reconciliation had errors", "error", err)
	}

	if err := refreshArchiveHooks(context.Background(), cfg.GRASP05Enabled, st, hookInstaller); err != nil {
		if !errors.Is(err, errArchiveHooksIncomplete) {
			logger.Error("failed to install archive access guard", "error", err)
			os.Exit(1)
		}
		logger.Warn("archive access unavailable for incomplete mappings", "error", err)
	}

	if cfg.GRASP08Enabled {
		if err := preparePrivateHooks(st, hookInstaller); err != nil {
			logger.Error("private hook setup failed", "error", err)
			os.Exit(1)
		}
	}
	if err := provisionerSvc.ConfigureArchiveBudget(context.Background()); err != nil {
		logger.Error("archive capacity ledger unavailable", "error", err)
		os.Exit(1)
	}

	// Migrate every served repository to the required GRASP-01 upload-pack
	// capability configuration (allowFilter, allowTipSHA1InWant,
	// allowReachableSHA1InWant).
	if err := provisionerSvc.EnsureUploadPackCapabilities(context.Background()); err != nil {
		logger.Warn("upload-pack capability migration had errors", "error", err)
	}

	if err := ownershipMonitor.Scan(context.Background()); err != nil {
		logger.Error("repository ownership preflight failed after startup recovery", "error", err)
		os.Exit(1)
	}

	proactiveSyncSvc := proactivesync.New(cfg.GiteaRepositoriesDir, st, logger)
	proactiveSyncSvc.SetSnapshotLedger(st)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	go ownershipMonitor.Run(ctx, 5*time.Minute)
	go reconcileHooksOnPolicyChange(ctx, policies, provisionerSvc, logger)
	reloadSignals := make(chan os.Signal, 1)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(reloadSignals)

	profiles := &profileRegistry{}
	if err := initContributor(cfg, st, logger, profiles); err != nil {
		logger.Error("GRASP-06 submission storage unavailable", "error", err)
		os.Exit(1)
	}
	embeddedRelayURL, relayRootHandler, shutdownEmbedded, admission, err := startEmbeddedRelay(ctx, cfg, policies, logger, provisionerSvc, profiles)
	if err != nil {
		logger.Error("failed to start embedded relay", "error", err)
		os.Exit(1)
	}
	defer shutdownEmbedded(context.Background())

	relayURLs := liveRelayURLs(policies, embeddedRelayURL)
	if err := tenantSvc.ValidateStartup(ctx); err != nil {
		logger.Error("unsafe tenant configuration", "error", err)
		os.Exit(1)
	}
	affiliationSvc := nip05affiliation.New(sharedStore, func() []string {
		return liveRelayURLs(policies, embeddedRelayURL)
	}, logger)
	if cfg.TenantReconciliationEnabled {
		affiliationSvc.SetReconciler(tenantSvc)
	}
	affiliationDone := make(chan struct{})
	go func() {
		defer close(affiliationDone)
		affiliationSvc.Run(ctx)
	}()
	logger.Info("NIP-05 affiliation freshness worker started", "interval", nip05affiliation.DefaultInterval.String())

	loomRelayURLs := append([]string(nil), cfg.LoomRelayURLs...)
	if len(loomRelayURLs) == 0 {
		loomRelayURLs = append(loomRelayURLs, cfg.RelayURLs...)
	}

	var signerSvc *signer.Service
	if cfg.SignerEnabled() && !cfg.GRASP08Enabled {
		signerSvc, err = signer.NewService(sharedStore, cfg.SignerMasterKey, signer.WithTrustedMultiplexedBunkerURI(cfg.SignetBunkerURL))
		if err != nil {
			logger.Error("failed to create signer service", "error", err)
			os.Exit(1)
		}
		defer signerSvc.Close()
		logger.Info("persistent NIP-46 signer service enabled")
	} else {
		logger.Info("persistent NIP-46 signer service disabled", "reason", "SIGNER_MASTER_KEY not configured")
	}

	proactiveSyncDone := make(chan struct{})
	var hydrator *proactivesync.Hydrator
	if cfg.GRASP02Enabled {
		if admission == nil {
			logger.Error("GRASP-02 cannot run without embedded admission")
			os.Exit(1)
		}
		hydrator = newParityHydrator(cfg, proactiveSyncSvc, admission, st, provisionerSvc, profiles)
		if cfg.GRASP08Enabled {
			hydrator.SetGitHTTPClient(privateGitClient(profiles.private.Members, serviceSign))
		}
		if cfg.GRASP05Enabled {
			go notifyArchivePolicyChanges(ctx, policies, admission, st, logger)
		}
	}
	go func() {
		defer close(proactiveSyncDone)
		if hydrator != nil {
			if err := hydrator.Run(ctx); err != nil && ctx.Err() == nil {
				logger.Error("parity Git hydration failed", "error", err)
				cancel()
			}
			return
		}
		proactiveSyncSvc.Run(ctx, cfg.ProactiveSyncInterval)
	}()
	logger.Info("proactive sync scheduler started", "interval", cfg.ProactiveSyncInterval.String(), "git_only", hydrator != nil)

	refsNostrReaper := refsnostr.NewReaper(
		st,
		refsnostr.NewRelayChecker(relayURLs, logger),
		refsnostr.NewGitRefDeleter(cfg.GiteaRepositoriesDir),
		logger,
	)
	refsNostrReaperDone := make(chan struct{})
	go func() {
		defer close(refsNostrReaperDone)
		if hydrator != nil {
			admission.RunParityRefReaper(ctx, cfg.GiteaRepositoriesDir, logger)
			return
		}
		refsNostrReaper.Run(ctx)
	}()
	logger.Info("refs/nostr lifecycle reaper started", "ttl", refsnostr.DefaultAcceptanceTTL.String(), "interval", refsnostr.DefaultSweepInterval.String())

	// Create the publisher. Server/operator signing prefers Signet over NIP-46
	// so the bridge does not hold an nsec. BRIDGE_NSEC remains only as an
	// explicit dev fallback and is rejected when GRASP_ENV/APP_ENV/ENVIRONMENT
	// is production.
	serverSigner, err := newServerSigner(ctx, cfg, sharedStore, relayURLs, logger)
	if err != nil {
		logger.Error("failed to create server signer", "error", err)
		os.Exit(1)
	}
	if closer, ok := serverSigner.(interface{ Close() error }); ok {
		defer closer.Close()
	}
	publisherSvc := publisher.NewWithServerSigner(serverSigner, st, relayURLs, cfg.GiteaRepositoriesDir, logger)
	publisherSvc.SetPolicyStore(policies)
	if hydrator != nil {
		publisherSvc.SetStateHeadExclusions(st.ReflectedHeads)
	}
	publisherSvc.SetAdditionalRelayURLs(embeddedRelayURL)
	if profile := (publisher.BridgeProfile{
		Name: cfg.BridgeProfileName, About: cfg.BridgeProfileAbout,
		Picture: cfg.BridgeProfilePicture, Banner: cfg.BridgeProfileBanner,
	}); !profile.IsEmpty() && publisherSvc.Enabled() {
		// One attempt at each start; a relay that is down then gets the
		// profile at the next start. It never holds up or fails the start.
		go func() {
			ev, err := publisherSvc.PublishBridgeProfile(ctx, profile)
			if err != nil {
				logger.Warn("bridge profile not published", "error", err)
				return
			}
			logger.Info("bridge profile published", "event", ev.ID.Hex(), "pubkey", ev.PubKey.Hex())
		}()
	}
	if cfg.GRASP08Enabled {
		installPrivatePublisher(admission, publisherSvc, embeddedRelayURL)
	}
	configManager := configfabric.New(policies, publisherSvc, logger)
	if seedImport != nil && !seedImport.StatusPublished {
		if statusErr := configManager.PublishEnvSeedStatus(ctx, seedImport); statusErr != nil {
			logger.Warn("environment seed status publication deferred by relay/signer availability", "audit_id", seedImport.AuditID, "error", statusErr)
		}
	}
	var mergeBot *webhook.MergeBot
	var statusWriter loom.CommitStatusWriter = giteaClient
	if os.Getenv("MERGE_BOT_ENABLED") == "true" {
		if cfg.GiteaWebhookSecret == "" {
			logger.Error("merge bot requires authenticated Gitea webhooks")
			os.Exit(1)
		}
		mergeBot, err = webhook.NewMergeBot(ctx, os.Getenv("MERGE_BOT_CONFIG"), cfg.GiteaRepositoriesDir,
			st, giteaClient, publisherSvc, proactiveSyncSvc.IsWorkflowAuthorAuthorized, logger)
		if err != nil {
			logger.Error("invalid merge bot configuration", "error", err)
			os.Exit(1)
		}
		mergeBot.SetStatePublisher(publisherSvc.RepublishForGiteaRepo)
		mergeBot.SetStatusPublisher(publisherSvc.PublishEventToEveryRelay)
		mergeBot.SetIdentity(publisherSvc.BridgePubKey())
		mergeBot.SetOwnerAnnouncements(proactiveSyncSvc.OwnerAnnouncement)
	}
	statusSink := loom.NewDurableStatusSink(st, statusWriter, cfg.LoomJobTTL, cfg.LoomMaxJobs, logger)
	go statusSink.Run(ctx)

	workerPool := loom.NewWorkerPool(loom.WorkerPoolConfig{
		Allowlist: cfg.LoomWorkerPubkeys, RequiredSoftware: loomRequiredSoftware(cfg.LoomJobCmdTemplate),
		FutureSkew: cfg.LoomFutureSkew,
	})
	var dispatchSigner loom.DispatchSigner
	if candidate, ok := serverSigner.(loom.DispatchSigner); ok {
		dispatchSigner = candidate
	}
	remoteRequested := cfg.LoomEnabled &&
		(cfg.LoomDispatchMode == "remote" || cfg.LoomDispatchMode == "both")
	var loomWallet cashuwallet.Wallet
	cloneCredentials, credentialErr := loom.NewFileCloneCredentialResolver(cfg.LoomGitCredentialsFile)
	if credentialErr != nil {
		logger.Error("Loom clone credential resolver unavailable", "error", credentialErr)
		os.Exit(1)
	}
	if remoteRequested && cfg.LoomPaymentMode == "cashu" {
		walletErr := safefetch.ValidateHTTPSURL(ctx, cfg.LoomMintURL)
		var wallet *cashuwallet.GonutsWallet
		if walletErr == nil {
			wallet, walletErr = cashuwallet.New(cashuwallet.Config{
				MintURL: cfg.LoomMintURL, Path: cfg.LoomCashuWalletPath,
			})
		}
		if walletErr != nil {
			logger.Error("Cashu wallet unavailable; refusing to strand paid-job settlement", "error", walletErr)
			os.Exit(1)
		} else {
			loomWallet = wallet
			defer loomWallet.Close()
		}
	}
	var ciClaims *store.CIClaims
	if cfg.GRASPCIStateMode == "shared" {
		if postgresStore == nil {
			logger.Error("shared CI execution requires Postgres")
			os.Exit(1)
		}
		ciClaims = postgresStore.CIClaims()
	}
	loomDispatcher := loom.NewDispatcher(loom.DispatcherConfig{
		SharedClaims: ciClaims,
		Enabled:      remoteRequested, MaxDuration: cfg.LoomJobMaxDuration,
		CommandTemplate: cfg.LoomJobCmdTemplate, StaticPaymentToken: cfg.LoomStaticPaymentToken,
		PaymentMode: cfg.LoomPaymentMode, MintURL: cfg.LoomMintURL, MaxPayment: cfg.LoomCashuMaxPayment,
		ContextPrefix: cfg.LoomStatusContextPrefix, RelayURLs: loomRelayURLs,
		JobTTL: cfg.LoomJobTTL, MaxJobs: cfg.LoomMaxJobs,
		CloneCredentials: cloneCredentials,
		WaitForWorker:    cfg.LoomDispatchMode == "remote",
	}, workerPool, st, dispatchSigner, logger, loomWallet)
	if remoteRequested && !loomDispatcher.Enabled() {
		if cfg.LoomDispatchMode == "remote" {
			logger.Error("remote-only Loom dispatch unavailable; check signer NIP-44 support, worker allowlist, and relay URLs")
			os.Exit(1)
		}
		logger.Warn("preferred Loom dispatch unavailable; both mode will use local Hive-CI")
	}
	if !cfg.GRASP08Enabled {
		go loomDispatcher.Run(ctx)
	}

	hiveRunner := hiveci.New(hiveci.Config{
		Enabled:       cfg.HiveCIEnabled && !cfg.GRASP08Enabled, // no verified private act executor yet
		ActPath:       cfg.HiveCIActPath,
		TriggerRepos:  cfg.CITriggerRepos,
		RunTimeout:    cfg.HiveCIRunTimeout,
		MaxConcurrent: cfg.HiveCIMaxConcurrent,
	}, st, cfg.GiteaRepositoriesDir, logger)
	hiveRunner.SetSharedClaims(ciClaims)
	hiveRunner.SetPolicyStore(policies)
	hiveRunner.SetStatusSink(statusSink, cfg.LoomStatusContextPrefix)
	hiveRunner.SetWorkflowAuthorizer(proactiveSyncSvc)
	hiveRunner.SetRemoteDispatcher(loomDispatcher, cfg.LoomDispatchMode)
	hiveRunner.SetEarlierState(func(ctx context.Context, mapping store.Mapping, ev *nostr.Event) (*nostr.Event, bool, error) {
		coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}.String()
		raw, tracked, err := st.EarlierRepositoryState(ctx, coordinate, ev.ID.Hex(), int64(ev.CreatedAt))
		if err != nil || raw == nil {
			return nil, tracked, err
		}
		var earlier nostr.Event
		if err := json.Unmarshal(raw, &earlier); err != nil {
			// An unreadable record must not stop the feed: run every branch.
			logger.Warn("HiveCI could not read the earlier repository state; running all branches", "repo", mapping.RepoID, "error", err)
			return nil, false, nil
		}
		return &earlier, tracked, nil
	})
	if err := hiveRunner.RecoverInterruptedLocalRuns(ctx); err != nil {
		logger.Error("failed to recover interrupted local HiveCI runs", "error", err)
		os.Exit(1)
	}
	go hiveRunner.RunTerminalRetries(ctx)
	logFetcher, err := loom.NewBlossomFetcher(cfg.LoomLogMaxBytes, cfg.LoomLogInternalOrigins...)
	if err != nil {
		logger.Error("invalid Hive CI log settings", "error", err)
		os.Exit(1)
	}
	loomSvc := loom.New(loom.Config{
		Enabled: cfg.LoomEnabled && !cfg.GRASP08Enabled, ContextPrefix: cfg.LoomStatusContextPrefix,
		FutureSkew: cfg.LoomFutureSkew, ResultGrace: cfg.LoomResultGrace,
		LogFetcher: logFetcher, LogLinkOrigins: cfg.LoomLogLinkOrigins, Wallet: loomWallet,
	}, st, statusSink, logger)
	loomSvc.Run(ctx)

	if cfg.HiveCIEnabled {
		logger.Info("Hive-CI Tier A runner configured", "act_path", cfg.HiveCIActPath)
	}
	if loomDispatcher.Enabled() {
		logger.Info("canonical Loom outbound dispatcher enabled", "mode", cfg.LoomDispatchMode, "relays", loomRelayURLs)
	}

	var outboxDone chan struct{}
	var outboxWorker *outbox.Worker
	var actorBackfiller *webhook.ActorBackfiller
	if signerSvc != nil && signerSvc.Enabled() && publisherSvc != nil {
		outboxWorker = outbox.New(st, signerSvc, publisherSvc, logger)
		publisherSvc.SetOwnerStateSigning(signerSvc, outboxWorker)
		outboxDone = make(chan struct{})
		go func() {
			defer close(outboxDone)
			outboxWorker.Run(ctx)
		}()
		actorBackfiller = webhook.NewActorBackfiller(st, outboxWorker, logger)
		logger.Info("outbound signing queue worker started")
	}

	apiServer := api.New(cfg, provisionerSvc, publisherSvc, st, logger)
	apiServer.AddReadinessProbe(ownershipMonitor)
	if cfg.GRASP08Enabled {
		apiServer.SetPrivateBoundary(profiles.private.Members, cfg.GRASPPrivatePublicOrigin, profiles.private.Endpoint, cfg.EdgeSharedSecret, cfg.AdminAPIToken, servicePublicKey, graspprivate.HookReads(admission))
	}
	if profiles.submissions != nil {
		apiServer.SetContributorGit(http.HandlerFunc(profiles.serveContributor))
	}
	if hydrator != nil {
		apiServer.SetPendingGit(hydrator.ServePendingGit)
		apiServer.SetPendingGitLanding(hydrator.PendingLanding)
		apiServer.SetGitReceiveCompletion(hydrator.CompleteMappedReceive)
		apiServer.SetStateProposal(admission.GitPushState)
		apiServer.SetHeldPRTip(admission.HeldPRTip)
	}
	apiServer.SetPolicyStore(policies)
	apiServer.SetAffiliationStore(sharedStore)
	apiServer.SetTenantOperator(tenantSvc)
	installSCIMProvider(apiServer, sharedStore, tenantSvc)
	if cfg.TenantReconciliationEnabled {
		apiServer.AddReadinessProbe(tenantSvc)
	}
	if postgresStore != nil {
		apiServer.AddReadinessProbe(postgresStore)
	}
	var registryTokenMonitor *registrytoken.Monitor
	if cfg.BridgeTokensEnabled {
		var monitorErr error
		registryTokenMonitor, monitorErr = registrytoken.New(
			cfg.GiteaURL, cfg.GiteaAdminUser, cfg.GiteaAdminToken,
			cfg.RegistryTokenMaxTTL, cfg.RegistryTokenProbeEvery,
			nil, logger,
		)
		if monitorErr != nil {
			logger.Error("failed to initialize registry token revocation-bound monitor", "error", monitorErr)
			os.Exit(1)
		}
		// Attach OTEL-via-Nostr metrics emitter when configured. Uses the
		// bridge signer so metric events are authored by the service identity.
		if cfg.NostrMetricsEnabled && serverSigner != nil {
			metricsEmitter := nostrmetrics.New(nostrmetrics.Config{
				Signer:      serverSigner,
				RelayURLs:   cfg.NostrMetricsRelayURLs,
				ServiceName: "grasp-bridge",
				Scope:       "registrytoken",
				Logger:      logger,
			})
			registryTokenMonitor.SetNostrEmitter(metricsEmitter)
			logger.Info("registry token OTEL-via-Nostr metrics enabled",
				"relays", len(cfg.NostrMetricsRelayURLs),
				"emitter", metricsEmitter.String(),
			)
		}

		apiServer.AddReadinessProbe(registryTokenMonitor)
		go registryTokenMonitor.Run(ctx)
		logger.Info("registry token revocation-bound monitor enabled", "accepted_bound", cfg.RegistryTokenMaxTTL.String(), "interval", cfg.RegistryTokenProbeEvery.String())
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-reloadSignals:
				if loadErr := policies.Reload(); loadErr != nil {
					logger.Error("policy reload failed; keeping current policy", "error", loadErr)
				} else {
					current := policies.Current()
					logger.Info("persisted policy reloaded", "pubkey_allowlist_entries", len(current.PubkeyAllowlist), "ci_trigger_repos", current.CITriggerRepos)
				}
				if cfg.GiteaAdminTokenFile == "" {
					continue
				}
				var registryCredential registryCredentialTarget
				if registryTokenMonitor != nil {
					registryCredential = registryTokenMonitor
				}
				if reloadErr := reloadGiteaAdminCredential(ctx, cfg.GiteaAdminTokenFile, cfg.GiteaAdminUser, giteaClient, registryCredential); reloadErr != nil {
					logger.Error("Gitea administrator credential reload rejected; keeping current credential", "error", reloadErr)
					continue
				}
				logger.Info("Gitea administrator credential reloaded")
			}
		}
	}()
	var bridgeTokenSvc *auth.TokenService
	var proxyNostrVerifier *auth.ProxyNIP98Verifier
	if relayRootHandler != nil {
		// GRASP-01: serve the Nostr relay (WebSocket) and NIP-11 negotiation
		// at the canonical service root on the public listener.
		apiServer.SetRootRelayHandler(relayRootHandler)
	}
	if signerSvc != nil {
		apiServer.SetSignerAuthorizer(signerSvc)
	}

	// Profile sync runs independently of interactive auth: it keeps already
	// linked users' Gitea profiles current from their kind:0. Constructed
	// here so the auth block can attach it as an identity notifier.
	var profileSyncSvc *profilesync.Service
	profileSyncDone := make(chan struct{})
	profileSyncSvc = profilesync.New(profilesync.Config{
		Interval: cfg.ProfileSyncInterval,
		Workers:  cfg.ProfileSyncWorkers,
	}, st, giteaClient, relayURLs, logger)
	profileSyncSvc.SetIdentityStore(sharedStore)
	profileSyncSvc.SetPolicyStore(policies)
	go func() {
		defer close(profileSyncDone)
		profileSyncSvc.Run(ctx)
	}()
	if cfg.ProfileSyncEnabled {
		logger.Info("Nostr kind:0 profile sync enabled", "interval", cfg.ProfileSyncInterval.String(), "workers", cfg.ProfileSyncWorkers)
	}

	if cfg.AuthEnabled {
		authSvc := auth.NewService(cfg, sharedStore, logger)
		identitySvc := auth.NewIdentityService(sharedStore, giteaClient, nip05Resolver, logger)
		identitySvc.SetProfileSyncNotifier(profileSyncSvc)
		nip07Handler := auth.NewNIP07Handler(authSvc, identitySvc, relayURLs, logger)
		nip46Handler := auth.NewNIP46Handler(sharedStore, identitySvc, relayURLs, cfg.BridgePublicURL, signerSvc, logger)
		nip46Handler.SetTrustedProxyCIDRs(cfg.NIP46TrustedProxyCIDRs)
		go nip46Handler.RunCleanup(ctx)
		if actorBackfiller != nil {
			nip46Handler.SetActorEventBackfiller(actorBackfiller)
		}
		nip55Handler := auth.NewNIP55Handler(authSvc, identitySvc, relayURLs, logger)
		apiServer.AddRouteRegistrar(func(mux *http.ServeMux) {
			nip07Handler.RegisterRoutes(mux)
			nip46Handler.RegisterRoutes(mux)
			nip55Handler.RegisterRoutes(mux)
		})
		logger.Info("Nostr auth routes enabled", "bridge_public_url", cfg.BridgePublicURL)

		if cfg.BridgeTokensEnabled {
			tokenSvc, err := auth.NewTokenService(cfg, sharedStore, identitySvc, giteaClient, logger)
			if err != nil {
				logger.Error("failed to initialize bridge token service", "error", err)
				os.Exit(1)
			}
			tokenHandler := auth.NewTokenHandler(authSvc, tokenSvc, logger)
			apiServer.AddRouteRegistrar(tokenHandler.RegisterRoutes)
			go tokenSvc.RunMaintenance(ctx)
			bridgeTokenSvc = tokenSvc
			proxyNostrVerifier = auth.NewProxyNIP98Verifier(authSvc, tokenSvc)
			logger.Info("bridge token service enabled", "scopes", tokenSvc.EnabledScopes())
		}
	}

	// The streaming proxy is the sole path to Gitea. It authenticates bridge
	// tokens, injects hidden per-user PATs, and checks live repository
	// visibility before serving anonymous mapped-npub traffic.
	// Assign through the interface variable: a typed nil *TokenService would
	// box into a non-nil interface and defeat the proxy's disabled check.
	var proxyAuthenticator giteaproxy.Authenticator
	if bridgeTokenSvc != nil {
		proxyAuthenticator = bridgeTokenSvc
	}
	giteaProxy, err := giteaproxy.New(giteaproxy.Config{
		GiteaURL:           cfg.GiteaURL,
		PublicURL:          cfg.BridgePublicURL,
		EdgeSharedSecret:   cfg.EdgeSharedSecret,
		GitBackendUser:     cfg.GitBackendUser,
		GitBackendPassword: cfg.GitBackendPassword,
		FullProxy:          cfg.FullProxyEnabled,
	}, proxyAuthenticator, giteaClient, sharedStore, logger)
	if err != nil {
		logger.Error("failed to initialize Gitea proxy", "error", err)
		os.Exit(1)
	}
	if proxyNostrVerifier != nil {
		giteaProxy.WithNostrVerifier(proxyNostrVerifier)
		logger.Info("direct NIP-98 authentication enabled on proxied endpoints")
	}
	giteaProxy.WithTenantPackageAuthorizer(tenantSvc)
	giteaProxy.SetPolicyStore(policies)
	apiServer.SetGiteaProxy(giteaProxy)
	apiServer.SetRepositoryInspector(giteaClient)
	if cfg.FullProxyEnabled {
		// The bridge is now the only path to Gitea, so its readiness must
		// include upstream reachability.
		apiServer.AddReadinessProbe(giteaProxy.UpstreamProbe())
		logger.Info("full Gitea reverse proxy enabled; all unmatched traffic is proxied to Gitea")
	}

	// Wire webhook handler for NIP-34 events (PRs, issues, patches, labels)
	if (mergeBot != nil || publisherSvc.Enabled() || (signerSvc != nil && signerSvc.Enabled()) || (cfg.GRASP08Enabled && hydrator != nil)) && cfg.GiteaWebhookSecret != "" {
		webhookHandler := webhook.New(publisherSvc, st, cfg.GiteaWebhookSecret, logger)
		webhookHandler.SetMergeBot(mergeBot)
		webhookHandler.SetGraspPublicURL(cfg.GraspPublicURL)
		webhookHandler.SetRepositoriesDir(cfg.GiteaRepositoriesDir)
		if hydrator != nil {
			webhookHandler.SetGitArrival(hydrator.ObserveLocalPush)
		}
		if signerSvc != nil && signerSvc.Enabled() {
			webhookHandler.SetActorSigning(signerSvc, outboxWorker, sharedStore)
		}
		apiServer.SetWebhookHandler(webhookHandler)
		logger.Info("Gitea webhook handler enabled for NIP-34 events")
	}

	reflectorSvc := reflector.New(st, giteaClient, cfg.GiteaRepositoriesDir, logger)
	if postgresStore != nil {
		reflectorSvc.SetProposalStore(postgresStore)
	}
	if hydrator != nil {
		reflectorSvc.SetParityGitGate(admission.WithCurrentReflection)
	}
	apiServer.SetProposalRetrier(func(ctx context.Context, raw json.RawMessage, actor string) (any, error) {
		var ev nostr.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, err
		}
		var coord *nostrauthz.RepositoryCoordinate
		if cfg.GRASP08Enabled {
			if admission == nil {
				return nil, errors.New("proposal admission unavailable")
			}
			address, visible, err := admission.Visible(ctx, ev)
			if err != nil {
				return nil, err
			}
			if !visible {
				return nil, fmt.Errorf("proposal is not currently admitted")
			}
			c, err := nostrauthz.ParseRepositoryCoordinate(address)
			if err != nil {
				return nil, err
			}
			coord = &c
		}
		return reflectorSvc.RetryProposal(ctx, &ev, actor, coord)
	})
	reflectorSvc.SetStatusSyncEnabled(cfg.NIP34StatusSyncEnabled)
	if mergeBot != nil {
		reflectorSvc.SetPullRequestSeen(mergeBot.PullRequestSeen)
	}
	if cfg.GRASP08Enabled {
		reflectorSvc.SetLocalStatusAuthority(privateStatusAuthority(admission))
	}
	if publisherSvc != nil && publisherSvc.Enabled() {
		reflectorSvc.SetPatchRejectionPublisher(publisherSvc)
	}

	ciIntake, ciLedger, err := openCIIntake(cfg, st, postgresStore, admission, policies)
	if err != nil {
		logger.Error("could not start CI intake", "error", err)
		os.Exit(1)
	}
	inbox, err := openCISecretInbox(ctx, cfg, ciIntake, ciLedger, serverSigner)
	if err != nil {
		logger.Error("could not open CI secret inbox", "error", err)
		os.Exit(1)
	}
	if inbox != nil {
		defer inbox.Close()
		ciIntake.ReceiveSecret = inbox.Receive
	}
	if ciIntake != nil {
		admission.SetLiveSecretHandler(func(ctx context.Context, ev nostr.Event, source string) error {
			if source == embeddedRelayURL && cfg.GraspRelayURL != "" {
				source = cfg.GraspRelayURL
			}
			err := ciIntake.HandleControl(ctx, ev, source)
			if err != nil && !errors.Is(err, graspci.ErrInvalidSecretUpdate) && !errors.Is(err, graspci.ErrSecretStartupFailure) && ctx.Err() == nil {
				logger.Warn("CI live secret application unavailable")
			}
			return err
		})
	}
	var admissionDone sync.WaitGroup
	if cfg.GRASPBlossomKeeperURL != "" {
		var activeBridgeKey string
		if serverSigner != nil {
			activeBridgeKey = serverSigner.PublicKey()
		}
		key, err := cfg.OpenBlossomKeeperSigner(activeBridgeKey)
		if err != nil {
			logger.Error("could not open Blossom keeper signer", "error", err)
			os.Exit(1)
		}
		client, err := blossomkeeper.NewClient(cfg.GRASPBlossomKeeperURL, key, cfg.GraspPublicURL, cfg.GiteaURL, cfg.GraspRelayURL, embeddedRelayURL, cfg.ClonePrefix)
		if err != nil || admission == nil {
			logger.Error("Blossom keeper requires a guarded origin and accepted feed")
			os.Exit(1)
		}
		keeper, err := blossomkeeper.New(st, admission, ciLedger, client, store.BlossomQuotas{
			Member: cfg.GRASPBlossomMemberBytes, NonMember: cfg.GRASPBlossomNonmemberBytes,
		}, logger, cfg.DBPath+".blossom-claims")
		if err != nil {
			logger.Error("could not open scoped Blossom claim journal", "error", err)
			os.Exit(1)
		}
		admissionDone.Go(func() { keeper.Run(ctx, policies.Changes) })
	}
	if admission != nil {
		if parityRelayClient != nil {
			var transport proactivesync.PeerTransport = parityRelayClient
			if cfg.GRASP08Enabled {
				gate := profiles.private
				unsigned := relay.NewClient(nil)
				transport = graspprivate.PeerTransport{Client: parityRelayClient, Discovery: unsigned, Members: gate.Members}
				admissionDone.Go(func() {
					if err := gate.Members.RunReferences(ctx, admission, gate.Endpoint); err != nil && ctx.Err() == nil {
						logger.Error("private membership unavailable")
						cancel()
					}
				})
				admissionDone.Go(func() { gate.Members.RunProbes(ctx, unsigned.Probe) })
			}
			admissionDone.Go(func() {
				if err := runBridgeRelaySubscriptions(ctx, cfg, proactiveSyncSvc, transport, admission, st, policies.Changes, profiles, embeddedRelayURL, cfg.GraspRelayURL); err != nil && ctx.Err() == nil {
					logger.Error("parity relay planner failed", "error", err)
					cancel()
				}
			})
		}
		consume := func(name string, fn func(context.Context, repoadmission.FeedItem) error) {
			admissionDone.Add(1)
			go func() { defer admissionDone.Done(); admission.RunConsumer(ctx, name, logger, fn) }()
		}
		if ciIntake != nil {
			key, err := cfg.OpenCICoordinatorSigner()
			if err != nil {
				logger.Error("failed to open CI coordinator signer", "error", err)
				os.Exit(1)
			}
			adRelays := append([]string(nil), cfg.GRASPCIRelays...)
			if embeddedRelayURL != "" {
				adRelays = append(adRelays, embeddedRelayURL)
			}
			publisher := graspci.Publisher{PublicKey: ciIntake.PublicKey, Sign: func(ev *nostr.Event) error { return ev.Sign(key) }, Queue: ciLedger}
			ciIntake.RepositoryStatus = &graspci.RepositoryStatusController{Publisher: publisher, Coordinator: ciIntake, LocalRelay: embeddedRelayURL, LifecycleEnabled: cfg.GRASPLifecycleEnabled}
			ciIntake.ReadinessChanged = func(coordinate string, ready bool) {
				if !ready {
					if err := ciIntake.RepositoryStatus.StopActingIfUnready(ctx, time.Now(), coordinate); err != nil && ctx.Err() == nil {
						logger.Warn("CI repository withdrawal not persisted", "error", err)
					}
				}
			}
			client := parityRelayClient
			if client == nil {
				client = relay.NewClient(nil)
			}
			dialer, err := openCIOutboxDialer(cfg, embeddedRelayURL, client)
			if err == nil && cfg.GRASP08Enabled {
				dialer, err = privateCIDialer(dialer, profiles.private, servicePublicKey)
			}
			if err != nil {
				logger.Error("failed to initialize CI relay transport", "error", err)
				os.Exit(1)
			}
			nix, err := openCINix(cfg, st, admission, ciIntake, ciLedger, dialer, publisher, inbox, func(error) { logger.Warn("Nix CI observation or scheduling failed") })
			if err != nil {
				logger.Error("failed to initialize Nix CI", "error", err)
				os.Exit(1)
			}
			if nix != nil {
				admissionDone.Go(func() {
					if err := nix(ctx); err != nil && ctx.Err() == nil {
						logger.Error("Nix CI scheduler stopped", "error", err)
						cancel()
					}
				})
			}
			act, err := openCIAct(cfg, st, admission, ciIntake, ciLedger, &publisher, inbox, embeddedRelayURL, func(error) { logger.Warn("act CI declined a workflow or encountered an execution error") })
			if err != nil {
				logger.Error("failed to initialize act CI", "error", err)
				os.Exit(1)
			}
			if act != nil {
				admissionDone.Go(func() {
					if err := act(ctx); err != nil && ctx.Err() == nil {
						logger.Error("act CI scheduler stopped")
						cancel()
					}
				})
			}
			admissionDone.Go(func() {
				if err := publisher.RunCoordinatorAdvertisement(ctx, cfg.GRASPCIExecutionPolicy, adRelays, inbox); err != nil && ctx.Err() == nil {
					logger.Error("CI coordinator advertisement failed", "error", err)
					cancel()
				}
			})
			consume("nip-c1:"+ciIntake.PublicKey.Hex(), func(ctx context.Context, item repoadmission.FeedItem) error {
				return handleAcceptedParityCI(ctx, ciIntake, item)
			})
			admissionDone.Go(func() {
				runCIControlSubscriptions(ctx, logger, admission, dialer, ciIntake, policies, embeddedRelayURL)
			})
			if inbox != nil && !cfg.GRASP08Enabled {
				for _, endpoint := range inbox.Relays {
					admissionDone.Go(func() {
						if err := inbox.Listen(ctx, client, endpoint, ciIntake.PublicKey); err != nil && ctx.Err() == nil {
							logger.Error("CI secret inbox listener stopped")
							cancel()
						}
					})
				}
			}
			deliveryLedger := ciLedger
			if !cfg.GRASPCINixEnabled {
				deliveryLedger = ciLedger.WithoutNixDeliveries()
			}
			admissionDone.Go(func() {
				if err := graspci.RunGiteaStatusOutbox(ctx, deliveryLedger, giteaClient, ciStatusPlacement(st)); err != nil && ctx.Err() == nil {
					logger.Error("CI status delivery worker failed", "error", err)
					cancel()
				}
			})
			admissionDone.Go(func() {
				if err := graspci.RunRelayOutbox(ctx, deliveryLedger, dialer, nil); err != nil && ctx.Err() == nil {
					logger.Error("CI relay delivery worker failed", "error", err)
					cancel()
				}
			})
		}
		if cfg.GRASP02Enabled || cfg.GRASPCIEnabled {
			consume("user-grasp-lists", func(ctx context.Context, item repoadmission.FeedItem) error {
				return handleAcceptedGraspList(ctx, item, publisherSvc.HandleUserGraspListEvent)
			})
		}
		if cfg.GRASPLifecycleEnabled {
			consume("repository-lifecycle-broadcast", admission.BroadcastLifecycleTransition)
		}
		if profiles.submissions != nil {
			admissionDone.Add(1)
			go func() {
				defer admissionDone.Done()
				profiles.submissions.Run(ctx, admission.PromoteContributor)
			}()
			consume("grasp06-mirror", contributorMirror(profiles.submissions, cfg, provisionerSvc, admission))
			profiles.contributor.Store(true)
		}
		consume("hive-ci", admission.HostedContributorConsumer(func(ctx context.Context, item repoadmission.FeedItem) error {
			return runActTrigger(ctx, parityActOwnsTriggers(cfg), nil, func(ctx context.Context) error { return handleAcceptedHiveCI(ctx, st, hiveRunner, item) })
		}))
		reflect := admission.HostedContributorConsumer(func(ctx context.Context, item repoadmission.FeedItem) error {
			if !item.Visible {
				return nil
			}
			return reflectorSvc.HandleAcceptedEvent(ctx, &item.Event, item.SourceRelay, item.Coordinate)
		})
		// Always drain deferred reflector work, even after disabling hydration.
		admissionDone.Go(func() { admission.RunRepositoryConsumer(ctx, "reflector", logger, reflect) })
		if hydrator != nil {
			consume("git-hydration", hydrator.Accept)
		}
		consume("sync-targets", func(ctx context.Context, item repoadmission.FeedItem) error {
			if !item.Visible {
				return nil
			}
			switch item.Event.Kind {
			case nostr.KindRepositoryAnnouncement:
				if !provisionerSvc.IsListedAnnouncement(item.Event) {
					return nil
				}
				provision := provisionerSvc.HandleAnnouncementEvent
				if hydrator != nil {
					provision = provisionerSvc.HandleParityAnnouncement
				}
				if err := provision(ctx, &item.Event, item.SourceRelay); err != nil {
					return err
				}
				if parityRelayClient != nil {
					admission.NotifySyncPrerequisiteChange()
				}
				return nil
			case nostr.KindRepositoryState:
				if hydrator != nil {
					return nil // the Git feed worker hydrates before applying the view
				}
				return admission.WithCurrentState(ctx, item, func(path string) error {
					if own, err := proactiveSyncSvc.OwnSnapshot(ctx, item.Event); err != nil || own {
						return err
					}
					return proactiveSyncSvc.ApplyAdmittedState(ctx, path, item.Event)
				})
			}
			return nil
		})
	}

	// A fixed set of striped locks serialises legacy state-event processing
	// without retaining attacker-controlled repository keys.
	// Hash collisions only add harmless cross-repository serialization.
	var repoStateLocks [256]sync.Mutex
	lockRepoState := func(key string) func() {
		sum := sha256.Sum256([]byte(key))
		mu := &repoStateLocks[int(sum[0])]
		mu.Lock()
		return mu.Unlock
	}

	handler := func(ctx context.Context, ev *nostr.Event, sourceRelay string) error {
		snapshot := policies.Current()
		useAdmission := admission != nil && snapshot != nil && snapshot.EmbeddedRelay
		// Legacy external labels were reflected but never admitted by GRASP-01.
		// Keep that exception off the public relay and its accepted feed.
		legacyLabel := !cfg.GRASP02Enabled && !cfg.GRASPCIEnabled && ev.Kind == nostr.KindLabel
		var ingestionErr error
		if !useAdmission {
			if err := provisionerSvc.HandleAnnouncementEvent(ctx, ev, sourceRelay); err != nil {
				return err
			}
		} else if sourceRelay != embeddedRelayURL && !legacyLabel && (ev.Kind != nostr.KindUserGraspList || cfg.GRASP02Enabled || cfg.GRASPCIEnabled) {
			if err := admission.IngestSync(ctx, *ev, sourceRelay); errors.Is(err, repoadmission.ErrRejected) {
				logger.Debug("external event not admitted by embedded relay", "event", ev.ID, "error", err)
			} else if err != nil {
				ingestionErr = fmt.Errorf("embedded admission for %s: %w", ev.ID, err)
			}
		}
		if ev.Kind == nostr.KindUserGraspList {
			if err := handleSubscriberGraspList(ctx, ev, sourceRelay, useAdmission && (cfg.GRASP02Enabled || cfg.GRASPCIEnabled), publisherSvc.HandleUserGraspListEvent); err != nil {
				return errors.Join(ingestionErr, err)
			}
			return ingestionErr
		}
		if !useAdmission || (legacyLabel && sourceRelay != embeddedRelayURL) {
			if reflectErr := reflectorSvc.HandleEvent(ctx, ev, sourceRelay); reflectErr != nil {
				return reflectErr
			}
		}
		if useAdmission {
			return ingestionErr // Hive-CI only receives finalized events from its feed.
		}
		if ev.Kind == nostr.KindRepositoryState {
			// Derive a stable repo key from the event to serialise
			// CI + proactive-sync per repo.
			dTag := ""
			if t := ev.Tags.Find("d"); t != nil && len(t) >= 2 {
				dTag = t[1]
			}
			unlock := lockRepoState(ev.PubKey.Hex() + "/" + dTag)

			if authErr := proactiveSyncSvc.AuthorizeStateEvent(ctx, ev); authErr != nil {
				unlock()
				logger.Warn("repository state event authorization failed", "event", ev.ID, "error", authErr)
				return ingestionErr
			}

			if syncErr := proactiveSyncSvc.HandleStateEvent(ctx, ev); syncErr != nil {
				logger.Warn("proactive sync failed", "event", ev.ID, "error", syncErr)
			}

			unlock()
		}
		if hiveRunner != nil && !parityActOwnsTriggers(cfg) {
			if hiveErr := hiveRunner.HandleEvent(ctx, ev); hiveErr != nil {
				logger.Warn("Hive-CI runner failed", "event", ev.ID, "kind", ev.Kind, "error", hiveErr)
			}
		}
		return ingestionErr
	}

	var subscriberDone <-chan struct{}
	if cfg.GRASP02Enabled {
		// Repository EVENT ingress is the local admission callback and the
		// targeted planner, never the broad legacy external subscriber.
		done := make(chan struct{})
		close(done)
		subscriberDone = done
	} else {
		subscriberDone = runLiveRelaySubscriber(ctx, policies, embeddedRelayURL, handler, logger)
	}
	var configSubscriberDone <-chan struct{}
	if cfg.GRASP08Enabled {
		configSubscriberDone = subscriberDone
	} else {
		configSubscriberDone = runLiveConfigSubscriber(ctx, policies, embeddedRelayURL, configManager, logger)
	}

	// Loom rides a dedicated subscriber: the embedded repository relay rejects
	// these canonical kinds, so an empty LOOM_RELAY_URLS falls back only to the
	// configured external relay set rather than the merged embedded set.
	var loomSubscriber *relay.Subscriber
	if loomSvc.Enabled() {
		if len(loomRelayURLs) == 0 {
			logger.Warn("Loom enabled without an external LOOM_RELAY_URLS/RELAY_URLS subscriber")
		} else {
			loomHandler := func(ctx context.Context, ev *nostr.Event, sourceRelay string) error {
				if ev != nil && ev.Kind == relay.KindLoomWorkerAd {
					return workerPool.HandleEvent(ev, time.Now().UTC())
				}
				return loomSvc.HandleEvent(ctx, ev, sourceRelay)
			}
			loomSubscriber = relay.NewWithKinds(loomRelayURLs, []nostr.Kind{
				relay.KindLoomWorkerAd, relay.KindLoomJobStatus,
				relay.KindLoomJobResult, relay.KindHiveWorkflowResult,
			}, loomHandler, logger)
			loomSubscriber.Run(ctx)
			logger.Info("canonical Loom inbound subscriber enabled", "relays", loomRelayURLs)
		}
	}

	var hookServer *http.Server
	if hydrator != nil {
		listener, err := listenGitHooks(os.Getenv("GRASP_GIT_HOOK_SOCKET"), os.Getenv("GRASP_GIT_HOOK_LISTEN"))
		if err != nil {
			logger.Error("cannot bind internal Git hook listener", "error", err)
			os.Exit(1)
		}
		hookServer = &http.Server{Handler: apiServer.GitHookHandler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := hookServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("internal Git hook listener failed", "error", err)
				cancel()
			}
		}()
	}

	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		logger.Info("admin API listening", "listen", cfg.Listen)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("admin server failed", "error", err)
			cancel()
		}
	}()

	<-ctx.Done()

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownGrace)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if hookServer != nil {
		_ = hookServer.Shutdown(shutdownCtx)
	}
	<-subscriberDone
	<-configSubscriberDone
	admissionDone.Wait()
	if loomSubscriber != nil {
		loomSubscriber.Wait()
	}
	if err := hiveRunner.DrainTerminalRetries(shutdownCtx); err != nil {
		logger.Warn("local HiveCI terminal status remains for startup recovery", "error", err)
	}
	select {
	case <-proactiveSyncDone:
	case <-shutdownCtx.Done():
		logger.Warn("proactive sync scheduler did not stop before shutdown timeout")
	}
	select {
	case <-affiliationDone:
	case <-shutdownCtx.Done():
		logger.Warn("NIP-05 affiliation worker did not stop before shutdown timeout")
	}
	select {
	case <-profileSyncDone:
	case <-shutdownCtx.Done():
		logger.Warn("profile sync service did not stop before shutdown timeout")
	}
	select {
	case <-refsNostrReaperDone:
	case <-shutdownCtx.Done():
		logger.Warn("refs/nostr lifecycle reaper did not stop before shutdown timeout")
	}
	if outboxDone != nil {
		select {
		case <-outboxDone:
		case <-shutdownCtx.Done():
			logger.Warn("outbound signing queue worker did not stop before shutdown timeout")
		}
	}
	logger.Info("grasp-bridge stopped")
}

// loomRequiredSoftware returns the kind-10100 S software a worker must
// advertise before Grasp dispatches to it. The default command is the
// loom-ci executable (Hive-CI profile), so workers must advertise it; a
// custom LOOM_JOB_CMD_TEMPLATE only needs act.
func loomRequiredSoftware(cmdTemplate string) []string {
	if strings.TrimSpace(cmdTemplate) == "" {
		return []string{"loom-ci", "git", "act"}
	}
	return []string{"act"}
}
