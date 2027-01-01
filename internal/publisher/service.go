// Copyright 2026 The Grasp Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package publisher

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"go.opentelemetry.io/otel/attribute"

	"github.com/sharegap/grasp-gitea/internal/metrics"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/relaydial"

	"github.com/sharegap/grasp-gitea/internal/store"
	"github.com/sharegap/grasp-gitea/internal/telemetry"
)

// Service republishes NIP-34 repository announcement and state events
// to Nostr relays when Gitea mirror syncs complete.
type Service struct {
	stateHeadExclusions func(context.Context, int64) (map[string]bool, error)
	store               *store.SQLiteStore
	logger              *slog.Logger
	repositoriesDir     string
	relayURLs           []string
	privatePublish      func(context.Context, nostr.Event) error
	privateRead         func(context.Context, nostr.ID) (*nostr.Event, error)
	additionalRelayURLs []string

	bridgeSigner      ServerSigner
	bridgePubKey      string
	bridgePubKeyBytes nostr.PubKey

	ownerStateSigner StateSigner
	ownerStateOutbox StateOutbox

	repoMu    sync.Mutex
	repoLocks map[int64]*sync.Mutex

	policy *policy.Store
}

// StateSigner reports whether user grant signing is available.
type StateSigner interface {
	Enabled() bool
}

// StateOutbox persists unsigned state events for asynchronous owner signing.
type StateOutbox interface {
	Enqueue(ctx context.Context, kind int, authorPubkey string, scope string, unsignedEvent *nostr.Event, dedupeKey string) error
}

// ProposedRepositoryState is an administrator-authorized ref transition. The
// current digest is an optimistic concurrency guard; branches and tags describe
// the exact state the GRASP hook may accept next.
type ProposedRepositoryState struct {
	ExpectedCurrentDigest string
	Head                  string
	Branches              map[string]string
	Tags                  map[string]string
}

var (
	gitObjectIDPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
	stateDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	gitRefPartPattern  = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

// ServerSigner signs bridge/operator-authored outbound events without exposing
// the private key to the publisher. Production should provide a Signet/NIP-46
// implementation; local nsec signing is retained only as an explicit dev fallback.
type ServerSigner interface {
	PublicKey() string
	SignEvent(ctx context.Context, ev *nostr.Event) error
}

// New creates a publisher service. If bridgeNsec is empty, bridge-signed
// publishing is disabled, but owner-signed outbox publishing can still be wired
// with SetOwnerStateSigning. This legacy constructor is the dev/test fallback.
func New(bridgeNsec string, st *store.SQLiteStore, relayURLs []string, repositoriesDir string, logger *slog.Logger) (*Service, error) {
	var signer ServerSigner
	if bridgeNsec != "" {
		local, err := NewLocalServerSigner(bridgeNsec)
		if err != nil {
			return nil, err
		}
		signer = local
	}
	return NewWithServerSigner(signer, st, relayURLs, repositoriesDir, logger), nil
}

// NewWithServerSigner creates a publisher with an already-constructed bridge
// signer, typically backed by Signet/NIP-46.
func NewWithServerSigner(signer ServerSigner, st *store.SQLiteStore, relayURLs []string, repositoriesDir string, logger *slog.Logger) *Service {
	s := &Service{
		store:           st,
		logger:          logger,
		repositoriesDir: repositoriesDir,
		relayURLs:       relayURLs,
		bridgeSigner:    signer,
		repoLocks:       make(map[int64]*sync.Mutex),
	}
	if signer != nil {
		s.bridgePubKey = signer.PublicKey()
		if pk, err := nostr.PubKeyFromHex(s.bridgePubKey); err == nil {
			s.bridgePubKeyBytes = pk
		}
		logger.Info("publisher initialized", "bridge_pubkey", s.bridgePubKey)
	}
	return s
}

// Enabled reports whether the publisher has a bridge/server signer configured.
func (s *Service) Enabled() bool {
	return s != nil && s.bridgeSigner != nil
}

// SetOwnerStateSigning wires the outbox and signer availability check
// used to enqueue owner-authored kind:30618 state events for user signing.
func (s *Service) SetOwnerStateSigning(signer StateSigner, outbox StateOutbox) {
	s.ownerStateSigner = signer
	s.ownerStateOutbox = outbox
}

func (s *Service) ownerStateSigningConfigured() bool {
	return s.ownerStateSigner != nil && s.ownerStateSigner.Enabled() && s.ownerStateOutbox != nil && s.store != nil
}

// EnqueueProposedState validates and queues an exact future repository state
// for signing by the repository owner's existing NIP-46 grant. It never falls
// back to bridge signing and does not update Git refs; the pre-receive hook
// remains the authority that admits the subsequent matching push.
func (s *Service) EnqueueProposedState(ctx context.Context, giteaRepoID int64, proposed ProposedRepositoryState) (string, error) {
	if !s.ownerStateSigningConfigured() {
		return "", fmt.Errorf("owner state signing is not configured")
	}
	if giteaRepoID <= 0 {
		return "", fmt.Errorf("gitea repository id must be positive")
	}
	if err := validateProposedState(proposed); err != nil {
		return "", err
	}

	mu := s.lockRepo(giteaRepoID)
	defer mu.Unlock()

	mapping, err := s.store.GetMappingByGiteaRepoID(ctx, giteaRepoID)
	if err != nil {
		return "", fmt.Errorf("lookup mapping by gitea repo id %d: %w", giteaRepoID, err)
	}
	repoPath := filepath.Join(s.repositoriesDir, mapping.Owner, mapping.RepoName+".git")
	if s.stateHeadExclusions != nil {
		excluded, err := s.stateHeadExclusions(ctx, mapping.GiteaRepoID)
		if err != nil {
			return "", err
		}
		for branch := range proposed.Branches {
			if reflectedStateHead(branch, excluded) {
				return "", fmt.Errorf("proposed state cannot claim reflected head %q", branch)
			}
		}
	}
	currentHead, currentBranches, currentTags, err := s.snapshotStateRefs(ctx, repoPath, mapping.GiteaRepoID)
	if err != nil {
		return "", fmt.Errorf("snapshot current refs: %w", err)
	}
	currentDigest := nostrstate.RepositoryStateDigest(currentHead, currentBranches, currentTags)
	if proposed.ExpectedCurrentDigest != currentDigest {
		return "", fmt.Errorf("current repository state changed: digest=%s", currentDigest)
	}

	digest := nostrstate.RepositoryStateDigest(proposed.Head, proposed.Branches, proposed.Tags)
	stateEvent, err := s.buildStateEvent(mapping.Pubkey, mapping.RepoID, proposed.Head, proposed.Branches, proposed.Tags)
	if err != nil {
		return "", fmt.Errorf("build proposed state event: %w", err)
	}
	enqueued, err := s.enqueueOwnerSignedState(ctx, &mapping, stateEvent, digest, false)
	if err != nil {
		return "", fmt.Errorf("enqueue proposed owner-signed state: %w", err)
	}
	if !enqueued {
		return "", fmt.Errorf("repository owner has no active signing grant")
	}
	s.logger.Info("enqueued administrator-authorized proposed repository state",
		"owner", mapping.Owner, "repo", mapping.RepoID, "digest", digest,
		"branches", len(proposed.Branches), "tags", len(proposed.Tags))
	return digest, nil
}

func validateProposedState(proposed ProposedRepositoryState) error {
	if !stateDigestPattern.MatchString(proposed.ExpectedCurrentDigest) {
		return fmt.Errorf("expected_current_digest must be 64 lowercase hex characters")
	}
	if proposed.Head == "" || !gitRefPartPattern.MatchString(proposed.Head) || strings.Contains(proposed.Head, "..") ||
		strings.HasPrefix(proposed.Head, "/") || strings.HasSuffix(proposed.Head, "/") {
		return fmt.Errorf("head must name a valid branch")
	}
	if len(proposed.Branches) == 0 {
		return fmt.Errorf("at least one branch is required")
	}
	if _, ok := proposed.Branches[proposed.Head]; !ok {
		return fmt.Errorf("head branch %q is not present in branches", proposed.Head)
	}
	for kind, refs := range map[string]map[string]string{"branch": proposed.Branches, "tag": proposed.Tags} {
		for name, objectID := range refs {
			if name == "" || !gitRefPartPattern.MatchString(name) || strings.Contains(name, "..") ||
				strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
				return fmt.Errorf("%s %q is invalid", kind, name)
			}
			if !gitObjectIDPattern.MatchString(objectID) {
				return fmt.Errorf("%s %q object id must be 40 lowercase hex characters", kind, name)
			}
		}
	}
	return nil
}

// lockRepo acquires a per-repo mutex for serializing concurrent callbacks.
func (s *Service) lockRepo(giteaRepoID int64) *sync.Mutex {
	s.repoMu.Lock()
	mu, ok := s.repoLocks[giteaRepoID]
	if !ok {
		mu = &sync.Mutex{}
		s.repoLocks[giteaRepoID] = mu
	}
	s.repoMu.Unlock()
	mu.Lock()
	return mu
}

// RepublishForGiteaRepo looks up the mapping for a Gitea repo, republishes
// the cached owner-signed announcement if new, snapshots current refs, and
// publishes a NIP-34 state event if the digest changed. State events prefer the
// owner's signer grant via the outbox and fall back to bridge signing when the
// signer path is unavailable or no owner grant exists yet.
func (s *Service) RepublishForGiteaRepo(ctx context.Context, giteaRepoID int64) (retErr error) {
	if !s.Enabled() && !s.ownerStateSigningConfigured() {
		return nil
	}

	mu := s.lockRepo(giteaRepoID)
	defer mu.Unlock()

	mapping, err := s.store.GetMappingByGiteaRepoID(ctx, giteaRepoID)
	if err == sql.ErrNoRows {
		s.logger.Debug("mirror sync callback for unknown repo", "gitea_repo_id", giteaRepoID)
		return nil
	}
	if err != nil {
		return fmt.Errorf("lookup mapping by gitea repo id %d: %w", giteaRepoID, err)
	}

	now := time.Now().UTC()

	if mapping.AnnouncementEventJSON == "" {
		s.logger.Debug("continuing state publish without cached announcement", "owner", mapping.Owner, "repo", mapping.RepoID)
	}

	// Republish the cached owner-signed announcement if not already done.
	if mapping.AnnouncementEventID != "" && mapping.AnnouncementEventID != mapping.LastRepublishedAnnouncementID {
		if err := s.republishAnnouncement(ctx, &mapping, now); err != nil {
			s.logger.Warn("failed to republish announcement", "owner", mapping.Owner, "repo", mapping.RepoID, "error", err)
			// Continue to state publishing regardless.
		}
	}

	ctx, stateSpan := telemetry.Start(ctx, "grasp.nip34.state.publish",
		attribute.Int64("gitea.repository.id", giteaRepoID),
		attribute.String("repo.id", mapping.RepoID),
	)
	defer func() { telemetry.End(stateSpan, retErr) }()

	// Snapshot current repo refs from disk.
	repoPath := filepath.Join(s.repositoriesDir, mapping.Owner, mapping.RepoName+".git")
	head, branches, tags, err := s.snapshotStateRefs(ctx, repoPath, mapping.GiteaRepoID)
	if err != nil {
		return fmt.Errorf("snapshot refs for %s/%s: %w", mapping.Owner, mapping.RepoName, err)
	}

	digest := nostrstate.RepositoryStateDigest(head, branches, tags)
	if digest == mapping.LastStateDigest {
		s.logger.Debug("state unchanged, skipping publish", "owner", mapping.Owner, "repo", mapping.RepoID, "digest", digest)
		return nil
	}

	// Build a new unsigned owner-authored state event.
	stateEvent, err := s.buildStateEvent(mapping.Pubkey, mapping.RepoID, head, branches, tags)
	if err != nil {
		return fmt.Errorf("build state event: %w", err)
	}
	stampTraceContext(ctx, stateEvent)

	enqueued, err := s.enqueueOwnerSignedState(ctx, &mapping, stateEvent, digest, true)
	if err != nil {
		return fmt.Errorf("enqueue owner-signed state event: %w", err)
	}
	if enqueued {
		s.logger.Info("enqueued owner-signed NIP-34 state event",
			"owner", mapping.Owner, "repo", mapping.RepoID,
			"author_pubkey", mapping.Pubkey, "digest", digest,
			"branches", len(branches), "tags", len(tags))
		return nil
	}

	return s.publishBridgeSignedState(ctx, &mapping, stateEvent, digest, now, branches, tags)
}

// SnapshotStateDedupePrefix marks an outbox row as a state the bridge built
// from the repository's own refs after a push. The outbox records the signed
// event before publishing it, and such an event is never applied back onto the
// repository (see proactivesync.Service.OwnSnapshot). A proposed state, which
// is meant to move refs, uses the plain "repo-state:" prefix.
const SnapshotStateDedupePrefix = "repo-state-snapshot:"

func (s *Service) enqueueOwnerSignedState(ctx context.Context, mapping *store.Mapping, ev *nostr.Event, digest string, snapshot bool) (bool, error) {
	if mapping == nil || ev == nil {
		return false, fmt.Errorf("state event and mapping are required")
	}
	if !s.ownerStateSigningConfigured() {
		return false, nil
	}
	grant, err := s.store.GetSignerGrant(ctx, mapping.Pubkey)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("lookup owner signer grant: %w", err)
	}
	if grant.Status != "active" || grant.RevokedAt != nil {
		return false, nil
	}

	prefix := "repo-state:"
	if snapshot {
		prefix = SnapshotStateDedupePrefix
	}
	dedupeKey := fmt.Sprintf("%s%d:%s:%s", prefix, mapping.GiteaRepoID, mapping.RepoID, digest)
	scope := fmt.Sprintf("repo:%s/%s", mapping.Owner, mapping.RepoName)
	if err := s.ownerStateOutbox.Enqueue(ctx, int(nostr.KindRepositoryState), mapping.Pubkey, scope, ev, dedupeKey); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Service) publishBridgeSignedState(ctx context.Context, mapping *store.Mapping, unsigned *nostr.Event, digest string, now time.Time, branches map[string]string, tags map[string]string) error {
	if !s.Enabled() {
		s.logger.Warn("skipping NIP-34 state fallback because bridge signing is disabled", "owner", mapping.Owner, "repo", mapping.RepoID, "digest", digest)
		return nil
	}

	stateEvent := cloneStateEvent(unsigned)
	stateEvent.PubKey = s.bridgePubKeyBytes
	stateEvent.ID = nostr.ID{}
	stateEvent.Sig = [64]byte{}
	if err := s.signOutbound(ctx, stateEvent); err != nil {
		return fmt.Errorf("sign state event with bridge signer: %w", err)
	}

	metrics.IncBridgeSignedFallback()
	s.logger.Warn("bridge-signed fallback for NIP-34 state event", "owner", mapping.Owner, "repo", mapping.RepoID, "digest", digest)

	// Before the first publish: the event must be recognised when it comes
	// back through admission, or it would be applied over a later push.
	if err := s.store.RecordBridgeStateSnapshotEvent(ctx, stateEvent.ID.Hex(), now); err != nil {
		return fmt.Errorf("record state snapshot event: %w", err)
	}
	if err := s.publishToRelays(ctx, stateEvent); err != nil {
		return fmt.Errorf("publish state event: %w", err)
	}

	if err := s.store.RecordStatePublished(ctx, mapping.Npub, mapping.RepoID, digest, stateEvent.ID.Hex(), now); err != nil {
		s.logger.Warn("failed to record state publish", "error", err)
	}

	s.logger.Info("published bridge-signed NIP-34 state event",
		"owner", mapping.Owner, "repo", mapping.RepoID,
		"event_id", stateEvent.ID.Hex(), "digest", digest,
		"branches", len(branches), "tags", len(tags))
	return nil
}

func cloneStateEvent(ev *nostr.Event) *nostr.Event {
	if ev == nil {
		return nil
	}
	clone := *ev
	clone.Tags = make(nostr.Tags, len(ev.Tags))
	for i, tag := range ev.Tags {
		clone.Tags[i] = append(nostr.Tag(nil), tag...)
	}
	return &clone
}

// republishAnnouncement publishes the cached owner-signed announcement event.
func (s *Service) republishAnnouncement(ctx context.Context, mapping *store.Mapping, now time.Time) (retErr error) {
	ctx, span := telemetry.Start(ctx, "grasp.nip34.announcement.publish",
		attribute.Int64("gitea.repository.id", mapping.GiteaRepoID),
		attribute.String("repo.id", mapping.RepoID),
	)
	defer func() { telemetry.End(span, retErr) }()

	var ev nostr.Event
	if err := json.Unmarshal([]byte(mapping.AnnouncementEventJSON), &ev); err != nil {
		return fmt.Errorf("unmarshal cached announcement: %w", err)
	}

	if err := s.publishToRelays(ctx, &ev); err != nil {
		return err
	}

	if err := s.store.RecordAnnouncementRepublished(ctx, mapping.Npub, mapping.RepoID, ev.ID.Hex(), now); err != nil {
		s.logger.Warn("failed to record announcement republish", "error", err)
	}

	s.logger.Info("republished owner-signed announcement",
		"owner", mapping.Owner, "repo", mapping.RepoID, "event_id", ev.ID.Hex())
	return nil
}

func stampTraceContext(ctx context.Context, ev *nostr.Event) {
	if ev == nil {
		return
	}
	traceparent, tracestate := telemetry.TraceTags(ctx)
	if traceparent != "" {
		ev.Tags = append(ev.Tags, nostr.Tag{"traceparent", traceparent})
	}
	if tracestate != "" {
		ev.Tags = append(ev.Tags, nostr.Tag{"tracestate", tracestate})
	}
}

// buildStateEvent creates a new unsigned owner-authored NIP-34 repository state event.
func (s *Service) buildStateEvent(ownerPubkey string, repoID string, head string, branches map[string]string, tags map[string]string) (*nostr.Event, error) {
	var ownerPK nostr.PubKey
	if ownerPubkey != "" {
		pk, err := nostr.PubKeyFromHex(ownerPubkey)
		if err != nil {
			return nil, fmt.Errorf("invalid owner pubkey %q: %w", ownerPubkey, err)
		}
		ownerPK = pk
	}

	// Build tags in deterministic order.
	eventTags := make(nostr.Tags, 0, 3+len(branches)+len(tags))
	eventTags = append(eventTags, nostr.Tag{"d", repoID})
	if ownerPubkey != "" {
		eventTags = append(eventTags,
			nostr.Tag{"p", ownerPubkey},
			nostr.Tag{"a", fmt.Sprintf("%d:%s:%s", nostr.KindRepositoryAnnouncement, ownerPubkey, repoID)},
		)
	}

	branchNames := slices.Sorted(maps.Keys(branches))
	for _, name := range branchNames {
		eventTags = append(eventTags, nostr.Tag{"refs/heads/" + name, branches[name]})
	}

	tagNames := slices.Sorted(maps.Keys(tags))
	for _, name := range tagNames {
		eventTags = append(eventTags, nostr.Tag{"refs/tags/" + name, tags[name]})
	}

	if head != "" {
		eventTags = append(eventTags, nostr.Tag{"HEAD", "ref: refs/heads/" + head})
	}

	return &nostr.Event{
		PubKey:    ownerPK,
		CreatedAt: nostr.Now(),
		Kind:      nostr.KindRepositoryState,
		Tags:      eventTags,
	}, nil
}

// PublishEvent signs and publishes an arbitrary event to all configured relays.
// Used by the webhook handler to publish NIP-34 events (PRs, issues, patches, labels).
func (s *Service) PublishEvent(ctx context.Context, ev *nostr.Event) error {
	if !s.Enabled() {
		return fmt.Errorf("publisher not enabled")
	}

	// Set pubkey and sign with the configured server signer.
	ev.PubKey = s.bridgePubKeyBytes
	if err := s.signOutbound(ctx, ev); err != nil {
		return fmt.Errorf("sign event: %w", err)
	}

	return s.publishToRelays(ctx, ev)
}

func (s *Service) signOutbound(ctx context.Context, ev *nostr.Event) error {
	if !s.Enabled() {
		return fmt.Errorf("publisher not enabled")
	}
	ev.PubKey = s.bridgePubKeyBytes
	ev.ID = nostr.ID{}
	ev.Sig = [64]byte{}
	return s.bridgeSigner.SignEvent(ctx, ev)
}

// PublishSigned publishes an already-signed event to all configured relays.
// It intentionally does not sign or mutate the event; outbox rows are
// signed by the user's NIP-46 grant before reaching this method.
func (s *Service) PublishSigned(ctx context.Context, ev *nostr.Event) error {
	if ev == nil {
		return fmt.Errorf("event is required")
	}
	return s.publishToRelays(ctx, ev)
}

func (s *Service) SetAdditionalRelayURLs(urls ...string) {
	s.additionalRelayURLs = append([]string(nil), urls...)
}

// SetPolicyStore makes relay selection consult the live policy snapshot.
func (s *Service) SetPolicyStore(store *policy.Store) {
	s.policy = store
}

// SetPrivateRelay selects local admission and disables all network fallback.
func (s *Service) SetPrivateRelay(publish func(context.Context, nostr.Event) error, read func(context.Context, nostr.ID) (*nostr.Event, error)) {
	s.privatePublish, s.privateRead = publish, read
}

func (s *Service) currentRelayURLs() []string {
	if s.privatePublish != nil {
		return nil
	}
	if snapshot := s.policy.Current(); snapshot != nil {
		urls := append([]string(nil), snapshot.RelayURLs...)
		if snapshot.EmbeddedRelay {
			urls = appendUnique(urls, s.additionalRelayURLs...)
		}
		return urls
	}
	return appendUnique(append([]string(nil), s.relayURLs...), s.additionalRelayURLs...)
}

func appendUnique(urls []string, additions ...string) []string {
	for _, addition := range additions {
		if addition == "" {
			continue
		}
		found := false
		for _, existing := range urls {
			if existing == addition {
				found = true
				break
			}
		}
		if !found {
			urls = append(urls, addition)
		}
	}
	return urls
}

// FetchEvent retrieves a single event by ID from the configured relays.
// It queries relays in order and returns the first match. It returns
// (nil, nil) when the event is not found on any relay (a normal condition,
// not an error), and a non-nil error only when no relay could be queried.
func (s *Service) FetchEvent(ctx context.Context, id string) (*nostr.Event, error) {
	if s.privateRead != nil {
		eid, err := nostr.IDFromHex(id)
		if err != nil {
			return nil, err
		}
		return s.privateRead(ctx, eid)
	}
	relayURLs := s.currentRelayURLs()
	if len(relayURLs) == 0 {
		return nil, fmt.Errorf("no relay URLs configured")
	}

	eid, err := nostr.IDFromHex(id)
	if err != nil {
		return nil, fmt.Errorf("invalid event id %q: %w", id, err)
	}

	var queried int
	for _, url := range relayURLs {
		qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		r, err := relaydial.Connect(qCtx, url, nostr.RelayOptions{})
		if err != nil {
			cancel()
			s.logger.Warn("relay connect failed for fetch", "relay", url, "error", err)
			continue
		}
		queried++
		var found *nostr.Event
		for ev := range r.QueryEvents(nostr.Filter{IDs: []nostr.ID{eid}, Limit: 1}) {
			e := ev
			found = &e
			break
		}
		r.Close()
		cancel()
		if found != nil {
			return found, nil
		}
	}

	if queried == 0 {
		return nil, fmt.Errorf("event %s: all %d relays unreachable", id, len(relayURLs))
	}
	return nil, nil // queried successfully but not found
}

// BridgePubKey is the hex public key the bridge signs with.
func (s *Service) BridgePubKey() string { return s.bridgePubKeyBytes.Hex() }

// PublishEventToEveryRelay signs and publishes an event and reports an error
// unless every configured relay took it. It is for what is said once and
// then recorded as said: a relay that was away or limiting must not be left
// without it. The caller keeps the event's content and time stable, so a
// repeat is the same event and a relay that has it already accepts it again.
func (s *Service) PublishEventToEveryRelay(ctx context.Context, ev *nostr.Event) error {
	if !s.Enabled() {
		return fmt.Errorf("publisher not enabled")
	}
	if err := s.signOutbound(ctx, ev); err != nil {
		return fmt.Errorf("sign event: %w", err)
	}
	if s.privatePublish != nil {
		return s.privatePublish(ctx, *ev)
	}
	succeeded, total, err := s.publishCounting(ctx, ev)
	if err != nil {
		return err
	}
	if succeeded < total {
		return fmt.Errorf("event %s taken by %d of %d relays", ev.ID.Hex(), succeeded, total)
	}
	return nil
}

// publishToRelays publishes an event to all configured relays.
// Returns an error only if no relay accepted the event.
func (s *Service) publishToRelays(ctx context.Context, ev *nostr.Event) error {
	if s.privatePublish != nil {
		return s.privatePublish(ctx, *ev)
	}
	succeeded, total, err := s.publishCounting(ctx, ev)
	if err != nil {
		return err
	}
	if succeeded == 0 {
		return fmt.Errorf("event %s rejected by all %d relays", ev.ID.Hex(), total)
	}
	return nil
}

// publishCounting offers an event to each configured relay in turn and
// reports how many took it.
func (s *Service) publishCounting(ctx context.Context, ev *nostr.Event) (succeeded, total int, err error) {
	relayURLs := s.currentRelayURLs()
	if len(relayURLs) == 0 {
		return 0, 0, fmt.Errorf("no relay URLs configured")
	}

	for _, url := range relayURLs {
		pubCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		r, err := relaydial.Connect(pubCtx, url, nostr.RelayOptions{})
		if err != nil {
			cancel()
			s.logger.Warn("relay connect failed", "relay", url, "error", err)
			continue
		}
		err = r.Publish(pubCtx, *ev)
		r.Close()
		cancel()
		if err != nil {
			s.logger.Warn("relay publish failed", "relay", url, "event", ev.ID.Hex(), "error", err)
			continue
		}
		succeeded++
	}
	return succeeded, len(relayURLs), nil
}

// SetStateHeadExclusions is used by parity so reflector-owned heads never
// enter outbound signed state or the current-state digest.
func (s *Service) SetStateHeadExclusions(fn func(context.Context, int64) (map[string]bool, error)) {
	s.stateHeadExclusions = fn
}

func (s *Service) snapshotStateRefs(ctx context.Context, path string, id int64) (string, map[string]string, map[string]string, error) {
	head, branches, tags, err := snapshotRefs(ctx, path)
	if err != nil || s.stateHeadExclusions == nil {
		return head, branches, tags, err
	}
	excluded, err := s.stateHeadExclusions(ctx, id)
	if err != nil {
		return "", nil, nil, err
	}
	for branch := range branches {
		if reflectedStateHead(branch, excluded) {
			delete(branches, branch)
			if head == branch {
				head = ""
			}
		}
	}
	return head, branches, tags, nil
}

func reflectedStateHead(branch string, excluded map[string]bool) bool {
	return excluded["refs/heads/"+branch] || nostrstate.IsReflectedBranch(branch)
}

// snapshotRefs reads the current HEAD, branches, and tags from a bare git repo.
func snapshotRefs(ctx context.Context, repoPath string) (head string, branches map[string]string, tags map[string]string, err error) {
	branches = make(map[string]string)
	tags = make(map[string]string)

	// Read HEAD.
	headOut, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "symbolic-ref", "--quiet", "--short", "HEAD").Output()
	if err == nil {
		head = strings.TrimSpace(string(headOut))
	}
	// Failure is OK for empty repos.

	// Read all refs.
	refsOut, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "for-each-ref", "--format=%(refname) %(objectname)", "refs/heads", "refs/tags").Output()
	if err != nil {
		return "", nil, nil, fmt.Errorf("for-each-ref: %w", err)
	}

	for _, line := range strings.Split(strings.TrimSpace(string(refsOut)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			continue
		}
		refName, sha := parts[0], parts[1]
		if strings.HasSuffix(refName, "^{}") {
			continue
		}
		if strings.HasPrefix(refName, "refs/heads/") {
			branches[strings.TrimPrefix(refName, "refs/heads/")] = sha
		} else if strings.HasPrefix(refName, "refs/tags/") {
			tags[strings.TrimPrefix(refName, "refs/tags/")] = sha
		}
	}

	return head, branches, tags, nil
}
