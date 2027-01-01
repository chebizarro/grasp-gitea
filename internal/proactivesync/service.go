package proactivesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"fiatjaf.com/nostr/nip34"

	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/relaydial"

	"github.com/sharegap/grasp-gitea/internal/safefetch"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const (
	DefaultSyncInterval = time.Hour
	relayQueryTimeout   = 5 * time.Second
	stateQueryLimit     = 200
	prQueryLimit        = 500
)

var (
	validRef          = regexp.MustCompile(`^refs/(heads|tags)/[a-zA-Z0-9][a-zA-Z0-9._/\-]*$`)
	validHex          = regexp.MustCompile(`^[0-9a-f]{4,64}$`)
	validNostrEventID = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// OrgResolver looks up the Gitea org name for a given npub/repoID.
// Returns empty string if not found.
type OrgResolver interface {
	GetMapping(ctx context.Context, npub string, repoID string) (store.Mapping, error)
}

type MappingLister interface {
	ListMappings(ctx context.Context) ([]store.Mapping, error)
}

type gitRunner interface {
	ObjectExists(ctx context.Context, repoPath string, sha string) (bool, error)
	UpdateRef(ctx context.Context, repoPath string, ref string, sha string) error
	SetSymbolicHEAD(ctx context.Context, repoPath string, ref string) error
	ListRefs(ctx context.Context, repoPath string, prefix string) ([]string, error)
	DeleteRef(ctx context.Context, repoPath string, ref string) error
	ProtectedRef(ctx context.Context, repoPath string) (string, error)
	// AdvancesRef reports whether setting ref to sha only adds to what the
	// ref has: the ref is new, already there, or a branch sha descends from.
	AdvancesRef(ctx context.Context, repoPath string, ref string, sha string) (bool, error)
	Fetch(ctx context.Context, repoPath string, remoteURL string, refspecs []string) error
}

type relayQueryFunc func(ctx context.Context, relayURL string, filter nostr.Filter) ([]*nostr.Event, error)

type syncTicker interface {
	C() <-chan time.Time
	Stop()
}

type realTicker struct {
	*time.Ticker
}

func (t realTicker) C() <-chan time.Time { return t.Ticker.C }

type Service struct {
	repositoriesDir string
	orgResolver     OrgResolver
	mappingLister   MappingLister
	logger          *slog.Logger
	git             gitRunner
	queryRelay      relayQueryFunc
	snapshots       SnapshotLedger
	newTicker       func(time.Duration) syncTicker
}

func New(repositoriesDir string, orgResolver OrgResolver, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Service{
		repositoriesDir: repositoriesDir,
		orgResolver:     orgResolver,
		logger:          logger,
		git:             execGitRunner{},
		queryRelay:      queryRelaySync,
		newTicker: func(interval time.Duration) syncTicker {
			return realTicker{Ticker: time.NewTicker(interval)}
		},
	}
	if lister, ok := orgResolver.(MappingLister); ok {
		s.mappingLister = lister
	}
	return s
}

func (s *Service) HandleStateEvent(ctx context.Context, ev *nostr.Event) error {
	if ev == nil || ev.Kind != nostr.KindRepositoryState {
		return nil
	}
	if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
		return err
	}
	if ev.Tags.GetD() == "" {
		return fmt.Errorf("state event missing d tag")
	}

	// Resolve the provisioned owner coordinate first, then authorize the signer
	// against that owner's recursive maintainer set. Event p/a tags only help
	// disambiguate candidates; they never confer authority.
	mapping, err := s.resolveStateMapping(ctx, ev)
	if err != nil {
		if err == errStateMappingNotFound {
			return nil // The repository is not provisioned on this bridge.
		}
		return err
	}

	repoPath := repoPathForMapping(s.repositoriesDir, mapping)
	if st, err := os.Stat(repoPath); err != nil || !st.IsDir() {
		return nil
	}
	if err := s.requireStateObjects(ctx, repoPath, ev); err != nil {
		return err
	}
	return s.applyStateEvent(ctx, repoPath, ev)
}

// AuthorizeStateEvent validates a live kind:30618 signer without mutating
// repository state. Callers that perform CI/change detection before
// HandleStateEvent should invoke this gate first and skip all state handling on
// error. Unprovisioned repositories are ignored.
func (s *Service) AuthorizeStateEvent(ctx context.Context, ev *nostr.Event) error {
	if ev == nil || ev.Kind != nostr.KindRepositoryState {
		return nil
	}
	if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
		return err
	}
	if ev.Tags.GetD() == "" {
		return fmt.Errorf("state event missing d tag")
	}
	_, err := s.resolveStateMapping(ctx, ev)
	if err == errStateMappingNotFound {
		return nil
	}
	return err
}

// IsWorkflowAuthorAuthorized resolves owner and recursive-maintainer authority
// from the same validated announcement pool used by state synchronization.
func (s *Service) IsWorkflowAuthorAuthorized(ctx context.Context, mapping store.Mapping, author string) (bool, error) {
	authorKey, err := nostr.PubKeyFromHex(strings.TrimSpace(author))
	if err != nil {
		return false, fmt.Errorf("invalid workflow author: %w", err)
	}
	events, confirmedCurrentOwner, err := s.authorityEvents(ctx, mapping)
	if err != nil {
		if errors.Is(err, nostrauthz.ErrAuthorityUnavailable) && authorKey.Hex() == mapping.Pubkey {
			return true, nil
		}
		return false, err
	}
	ok, err := nostrauthz.NewResolver(events).IsAuthorized(authorKey.Hex(), repoCoordinate(mapping))
	if err != nil || !ok {
		return ok, err
	}
	if authorKey.Hex() != mapping.Pubkey && !confirmedCurrentOwner {
		return false, fmt.Errorf("%w: current maintainer announcements unavailable", nostrauthz.ErrAuthorityUnavailable)
	}
	return true, nil
}

// OwnerAnnouncement is the owner's newest valid announcement of a repository:
// the one stored at provisioning, or a later one held by a relay that one
// names. It is what the maintainer check above resolves roles from.
func (s *Service) OwnerAnnouncement(ctx context.Context, mapping store.Mapping) (*nostr.Event, error) {
	events, _, err := s.authorityEvents(ctx, mapping)
	if err != nil {
		return nil, err
	}
	var newest *nostr.Event
	for i := range events {
		ev := &events[i]
		if ev.Kind != nostr.KindRepositoryAnnouncement || ev.PubKey.Hex() != mapping.Pubkey || ev.Tags.GetD() != mapping.RepoID {
			continue
		}
		if newest != nil && (ev.CreatedAt < newest.CreatedAt || (ev.CreatedAt == newest.CreatedAt && ev.ID.Hex() >= newest.ID.Hex())) {
			continue
		}
		if nostrverify.ValidateEventIDAndSignature(ev) != nil {
			continue
		}
		newest = ev
	}
	return newest, nil
}

var errStateMappingNotFound = fmt.Errorf("state mapping not found")

func (s *Service) resolveStateMapping(ctx context.Context, ev *nostr.Event) (store.Mapping, error) {
	if s.orgResolver == nil {
		return store.Mapping{}, errStateMappingNotFound
	}
	repoID := ev.Tags.GetD()
	signer := ev.PubKey.Hex()
	hints := stateOwnerHints(ev, repoID)

	candidates := map[string]store.Mapping{}
	add := func(mapping store.Mapping) {
		if mapping.RepoID != repoID || mapping.Pubkey == "" {
			return
		}
		pk, err := nostr.PubKeyFromHex(mapping.Pubkey)
		if err != nil {
			return
		}
		mapping.Pubkey = pk.Hex()
		candidates[mapping.Pubkey+"\x00"+mapping.RepoID] = mapping
	}
	lookup := func(pubkey string) {
		pk, err := nostr.PubKeyFromHex(pubkey)
		if err != nil {
			return
		}
		mapping, err := s.orgResolver.GetMapping(ctx, nip19.EncodeNpub(pk), repoID)
		if err == nil {
			add(mapping)
		}
	}

	// The signer and signed owner hints are efficient candidate lookups only.
	lookup(signer)
	for owner := range hints {
		lookup(owner)
	}
	if s.mappingLister != nil {
		mappings, err := s.mappingLister.ListMappings(ctx)
		if err != nil {
			return store.Mapping{}, fmt.Errorf("list state mapping candidates: %w", err)
		}
		for _, mapping := range mappings {
			add(mapping)
		}
	}
	if len(candidates) == 0 {
		return store.Mapping{}, errStateMappingNotFound
	}

	var authorized []store.Mapping
	var resolvedAuthority bool
	var authorityErr error
	for _, mapping := range candidates {
		events, confirmedCurrentOwner, err := s.authorityEvents(ctx, mapping)
		if err != nil {
			if errors.Is(err, nostrauthz.ErrAuthorityUnavailable) && signer == mapping.Pubkey {
				resolvedAuthority = true
				authorized = append(authorized, mapping)
				continue
			}
			authorityErr = err
			continue
		}
		ok, err := nostrauthz.NewResolver(events).IsAuthorized(signer, repoCoordinate(mapping))
		if err != nil {
			authorityErr = err
			continue
		}
		resolvedAuthority = true
		if ok && signer != mapping.Pubkey && !confirmedCurrentOwner {
			authorityErr = fmt.Errorf("%w: current maintainer announcements unavailable", nostrauthz.ErrAuthorityUnavailable)
			continue
		}
		if ok {
			authorized = append(authorized, mapping)
		}
	}
	if len(authorized) == 0 {
		if !resolvedAuthority && authorityErr != nil {
			return store.Mapping{}, authorityErr
		}
		return store.Mapping{}, fmt.Errorf("%w: signer %s for repository id %q", nostrauthz.ErrUnauthorized, signer, repoID)
	}
	if len(authorized) == 1 {
		return authorized[0], nil
	}

	// A signed p/a owner value can disambiguate multiple already-authorized
	// repositories, but it cannot make an unauthorized candidate valid.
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

func (s *Service) authorityEvents(ctx context.Context, mapping store.Mapping) ([]nostr.Event, bool, error) {
	cached, err := cachedAnnouncement(mapping)
	if err != nil {
		return nil, false, err
	}
	if cached == nil {
		return nil, false, fmt.Errorf("%w: cached owner announcement missing", nostrauthz.ErrAuthorityUnavailable)
	}

	pool := []nostr.Event{*cached}
	seen := map[string]struct{}{cached.ID.Hex(): {}}
	filter := nostr.Filter{
		Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement, nostr.KindRepositoryState},
		Tags:  nostr.TagMap{"d": []string{mapping.RepoID}},
		Limit: stateQueryLimit,
	}
	confirmedCurrentOwner := false
	for _, relayURL := range announcementRelayURLs(cached) {
		events, err := s.queryRelayHistory(ctx, relayURL, filter, stateQueryLimit)
		if err != nil {
			s.logger.Warn("state authority relay query failed", "relay", relayURL, "repo_id", mapping.RepoID, "error", err)
			continue
		}
		for _, event := range events {
			if event == nil || event.Kind != nostr.KindRepositoryAnnouncement || event.Tags.GetD() != mapping.RepoID {
				continue
			}
			if event.PubKey.Hex() == mapping.Pubkey && nostrverify.ValidateEventIDAndSignature(event) == nil {
				confirmedCurrentOwner = true
			}
			if _, ok := seen[event.ID.Hex()]; ok {
				continue
			}
			seen[event.ID.Hex()] = struct{}{}
			pool = append(pool, *event)
		}
	}
	return pool, confirmedCurrentOwner, nil
}

func stateOwnerHints(ev *nostr.Event, repoID string) map[string]struct{} {
	hints := map[string]struct{}{}
	if ev == nil {
		return hints
	}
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

func (s *Service) requireStateObjects(ctx context.Context, repoPath string, ev *nostr.Event) error {
	state := nip34.ParseRepositoryState(*ev)
	check := func(ref, sha string) error {
		if !validRef.MatchString(ref) || !validHex.MatchString(sha) {
			return fmt.Errorf("invalid repository state ref %q or object %q", ref, sha)
		}
		exists, err := s.git.ObjectExists(ctx, repoPath, sha)
		if err != nil {
			return fmt.Errorf("check repository state object %s: %w", sha, err)
		}
		if !exists {
			return fmt.Errorf("repository state object %s is not present locally", sha)
		}
		return nil
	}
	for branch, sha := range state.Branches {
		if err := check("refs/heads/"+branch, sha); err != nil {
			return err
		}
	}
	for tag, sha := range state.Tags {
		if strings.HasSuffix(tag, "^{}") {
			continue
		}
		if err := check("refs/tags/"+tag, sha); err != nil {
			return err
		}
	}
	return nil
}

// Run starts the scheduled GRASP-02 backfill worker. It intentionally waits for
// the first tick instead of running immediately, so startup remains bounded and
// tests can deterministically drive the tick.
func (s *Service) Run(ctx context.Context, interval time.Duration) {
	interval = NormalizeSyncInterval(interval)
	ticker := s.newTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C():
			if err := s.SyncOnce(ctx); err != nil {
				s.logger.Warn("proactive sync scheduled tick failed", "error", err)
			}
		}
	}
}

// NormalizeSyncInterval enforces GRASP-02's at-least-hourly cadence. Operators
// may configure a more frequent interval, but values above 1h are clamped.
func NormalizeSyncInterval(interval time.Duration) time.Duration {
	if interval <= 0 || interval > DefaultSyncInterval {
		return DefaultSyncInterval
	}
	return interval
}

// SyncOnce performs one historic backfill pass across all accepted repository
// mappings. For each cached accepted announcement, it queries the announcement's
// relay set for state and PR events, fetches missing git objects from clone
// servers, applies state refs, and materialises PR tips under refs/nostr/<id>.
func (s *Service) SyncOnce(ctx context.Context) error {
	if s.mappingLister == nil {
		return nil
	}
	mappings, err := s.mappingLister.ListMappings(ctx)
	if err != nil {
		return fmt.Errorf("list mappings: %w", err)
	}
	var errs []string
	for _, mapping := range mappings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.syncMapping(ctx, mapping); err != nil {
			errs = append(errs, fmt.Sprintf("%s/%s: %v", mapping.Owner, mapping.RepoID, err))
			s.logger.Warn("proactive sync mapping failed", "owner", mapping.Owner, "repo_id", mapping.RepoID, "error", err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func (s *Service) syncMapping(ctx context.Context, mapping store.Mapping) error {
	announcement, err := cachedAnnouncement(mapping)
	if err != nil {
		return err
	}
	cloneURLs := announcementCloneURLs(mapping, announcement)
	relayURLs := announcementRelayURLs(announcement)
	if len(cloneURLs) == 0 && len(relayURLs) == 0 {
		return nil
	}

	repoPath := repoPathForMapping(s.repositoriesDir, mapping)
	if st, err := os.Stat(repoPath); err != nil || !st.IsDir() {
		return nil
	}

	if len(relayURLs) > 0 {
		latestState := s.fetchLatestStateEvent(ctx, mapping, relayURLs)
		if latestState != nil {
			state := nip34.ParseRepositoryState(*latestState)
			if err := s.fetchMissingStateObjects(ctx, repoPath, cloneURLs, state); err != nil {
				s.logger.Warn("proactive sync state object fetch failed", "repo", repoPath, "error", err)
			} else if err := s.requireStateObjects(ctx, repoPath, latestState); err != nil {
				s.logger.Warn("proactive sync state objects incomplete; refs left unchanged", "repo", repoPath, "event", latestState.ID, "error", err)
			} else if err := s.applyStateEvent(ctx, repoPath, latestState); err != nil {
				s.logger.Warn("proactive sync state ref reconciliation failed", "repo", repoPath, "event", latestState.ID, "error", err)
			}
		}

		prEvents := s.fetchPREvents(ctx, mapping, relayURLs)
		for _, ev := range prEvents {
			if err := s.fetchPRTip(ctx, repoPath, ev); err != nil {
				s.logger.Warn("proactive sync PR tip fetch failed", "repo", repoPath, "event", ev.ID.Hex(), "error", err)
			}
		}
	}
	return nil
}

func (s *Service) fetchLatestStateEvent(ctx context.Context, mapping store.Mapping, relayURLs []string) *nostr.Event {
	// GRASP-02: state events signed by any member of the recursive maintainer
	// set are authoritative, not only owner-authored state. Query both
	// announcements (to derive the maintainer set) and state events.
	filter := nostr.Filter{
		Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement, nostr.KindRepositoryState},
		Tags:  nostr.TagMap{"d": []string{mapping.RepoID}},
		Limit: stateQueryLimit,
	}
	var pool []nostr.Event
	confirmedCurrentOwner := false
	for _, relayURL := range relayURLs {
		events, err := s.queryRelayHistory(ctx, relayURL, filter, stateQueryLimit)
		if err != nil {
			s.logger.Warn("proactive sync state relay query failed", "relay", relayURL, "repo_id", mapping.RepoID, "error", err)
			continue
		}
		for _, ev := range events {
			if !stateEventMatchesMapping(ev, mapping) {
				continue
			}
			if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
				continue
			}
			if ev.Kind == nostr.KindRepositoryAnnouncement && ev.PubKey.Hex() == mapping.Pubkey {
				confirmedCurrentOwner = true
			}
			pool = append(pool, *ev)
		}
	}
	// Ensure the cached owner announcement participates even when a relay has
	// dropped it, so the maintainer set can always be derived.
	if cached, err := cachedAnnouncement(mapping); err == nil && cached != nil {
		pool = append(pool, *cached)
	}

	authority, err := nostrauthz.NewResolver(pool).Resolve(repoCoordinate(mapping))
	if err != nil {
		s.logger.Warn("proactive sync repository authority unavailable", "repo_id", mapping.RepoID, "owner_pubkey", mapping.Pubkey, "error", err)
		return nil
	}
	maintainerSet := make(map[string]struct{}, len(authority.Maintainers))
	for _, maintainer := range authority.Maintainers {
		maintainerSet[maintainer] = struct{}{}
	}
	latest := nostrstate.SelectLatest(pool, maintainerSet)
	if latest == nil {
		return nil
	}
	if latest.PubKey.Hex() != mapping.Pubkey && !confirmedCurrentOwner {
		s.logger.Warn("proactive sync cannot confirm current maintainer authority", "repo_id", mapping.RepoID, "signer", latest.PubKey.Hex())
		return nil
	}
	resolved, err := s.resolveStateMapping(ctx, latest)
	if err != nil || resolved.Pubkey != mapping.Pubkey || resolved.RepoID != mapping.RepoID {
		s.logger.Warn("proactive sync state did not resolve uniquely to mapping", "repo_id", mapping.RepoID, "owner_pubkey", mapping.Pubkey, "error", err)
		return nil
	}
	return latest
}

func (s *Service) fetchPREvents(ctx context.Context, mapping store.Mapping, relayURLs []string) []*nostr.Event {
	coord := repoCoordinate(mapping)
	filter := nostr.Filter{
		Kinds: []nostr.Kind{nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate},
		Tags:  nostr.TagMap{"a": []string{coord}},
		Limit: prQueryLimit,
	}
	seen := map[string]bool{}
	var out []*nostr.Event
	for _, relayURL := range relayURLs {
		events, err := s.queryRelayHistory(ctx, relayURL, filter, prQueryLimit)
		if err != nil {
			s.logger.Warn("proactive sync PR relay query failed", "relay", relayURL, "repo_id", mapping.RepoID, "error", err)
			continue
		}
		for _, ev := range events {
			if !prEventMatchesRepo(ev, coord) || seen[ev.ID.Hex()] {
				continue
			}
			if err := nostrverify.ValidateEventIDAndSignature(ev); err != nil {
				continue
			}
			seen[ev.ID.Hex()] = true
			out = append(out, cloneEvent(ev))
		}
	}
	return out
}

func (s *Service) queryRelayHistory(ctx context.Context, relayURL string, base nostr.Filter, pageLimit int) ([]*nostr.Event, error) {
	if pageLimit <= 0 {
		pageLimit = 100
	}
	var all []*nostr.Event
	var until nostr.Timestamp // 0 means no upper bound
	for {
		filter := base.Clone()
		filter.Limit = pageLimit
		filter.Until = until
		events, err := s.queryRelay(ctx, relayURL, filter)
		if err != nil {
			if len(all) > 0 {
				return all, nil
			}
			return nil, err
		}
		if len(events) == 0 {
			break
		}
		all = append(all, events...)
		if len(events) < pageLimit {
			break
		}
		var oldest nostr.Timestamp
		for _, ev := range events {
			if ev == nil {
				continue
			}
			if oldest == 0 || ev.CreatedAt < oldest {
				oldest = ev.CreatedAt
			}
		}
		if oldest <= 0 || (until != 0 && oldest >= until) {
			break
		}
		until = oldest - 1
	}
	return all, nil
}

func (s *Service) fetchMissingStateObjects(ctx context.Context, repoPath string, cloneURLs []string, state nip34.RepositoryState) error {
	missing := uniqueStateSHAs(ctx, s.git, repoPath, state)
	if len(missing) == 0 || len(cloneURLs) == 0 {
		return nil
	}
	var errs []string
	for _, cloneURL := range cloneURLs {
		if err := s.git.Fetch(ctx, repoPath, cloneURL, missing); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		return nil
	}
	return fmt.Errorf("all clone fetches failed: %s", strings.Join(errs, "; "))
}

func (s *Service) fetchPRTip(ctx context.Context, repoPath string, ev *nostr.Event) error {
	if ev == nil || !validNostrEventID.MatchString(ev.ID.Hex()) {
		return nil
	}
	tip := ev.Tags.Find("c")
	if tip == nil || !validHex.MatchString(tip[1]) {
		return nil
	}
	cloneURLs := tagValues(ev.Tags, "clone")
	if len(cloneURLs) == 0 {
		return nil
	}
	// A tip that is already here is not fetched again. Most are: a pull
	// request puts its tip here by its own push, and a merged one is part
	// of its branch. Fetching them anyway asked this server's public name
	// for every pull request of every repository each hour, which the fetch
	// policy refuses wherever that name resolves to a private address.
	if here, err := s.git.ObjectExists(ctx, repoPath, tip[1]); err == nil && here {
		return nil
	}
	ref := "refs/nostr/" + ev.ID.Hex()
	refspec := "+" + tip[1] + ":" + ref
	var errs []string
	for _, cloneURL := range cloneURLs {
		if err := s.git.Fetch(ctx, repoPath, cloneURL, []string{refspec}); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		return nil
	}
	return fmt.Errorf("all PR clone fetches failed: %s", strings.Join(errs, "; "))
}

func (s *Service) applyStateEvent(ctx context.Context, repoPath string, ev *nostr.Event) error {
	state := nip34.ParseRepositoryState(*ev)
	// See applyAdmittedState: the merge bot's branch is not ours to move, and
	// in its repository a state only adds refs and moves branches forward.
	protected, err := s.git.ProtectedRef(ctx, repoPath)
	if err != nil {
		return err
	}
	var kept []string
	for branch, sha := range state.Branches {
		ref := "refs/heads/" + branch
		if protected != "" && ref == protected {
			continue
		}
		if !validRef.MatchString(ref) || !validHex.MatchString(sha) {
			s.logger.Warn("proactive sync skipped invalid ref or sha", "repo", repoPath, "ref", ref, "sha", sha)
			continue
		}
		if protected != "" && !s.advances(ctx, repoPath, ref, sha) {
			kept = append(kept, ref)
			continue
		}
		if err := s.updateRefIfObjectExists(ctx, repoPath, ref, sha); err != nil {
			s.logger.Warn("proactive sync branch update failed", "repo", repoPath, "ref", branch, "error", err)
		}
	}
	for tag, sha := range state.Tags {
		if strings.HasSuffix(tag, "^{}") {
			continue
		}
		ref := "refs/tags/" + tag
		if !validRef.MatchString(ref) || !validHex.MatchString(sha) {
			s.logger.Warn("proactive sync skipped invalid ref or sha", "repo", repoPath, "ref", ref, "sha", sha)
			continue
		}
		if protected != "" && !s.advances(ctx, repoPath, ref, sha) {
			kept = append(kept, ref)
			continue
		}
		if err := s.updateRefIfObjectExists(ctx, repoPath, ref, sha); err != nil {
			s.logger.Warn("proactive sync tag update failed", "repo", repoPath, "ref", tag, "error", err)
		}
	}

	s.reconcileHEAD(ctx, repoPath, state)
	if protected == "" {
		s.reconcileDeletedRefs(ctx, repoPath, state, protected)
	} else if len(kept) > 0 {
		s.logger.Info("proactive sync left refs the state would rewind", "repo", repoPath, "event", ev.ID.Hex(), "refs", kept)
	}

	s.logger.Info("proactive sync applied state event", "repo", repoPath, "event", ev.ID.Hex())
	return nil
}

// reconcileDeletedRefs removes local refs/heads/* and refs/tags/* that the
// authoritative signed state no longer declares. Repository state represents
// deletion by omission, so a ref present locally but absent from the latest
// state has been deleted upstream. Other namespaces (refs/nostr, refs/pull,
// internal refs) are never touched.
func (s *Service) reconcileDeletedRefs(ctx context.Context, repoPath string, state nip34.RepositoryState, protected string) {
	prune := func(prefix string, declared func(name string) bool) {
		refs, err := s.git.ListRefs(ctx, repoPath, prefix)
		if err != nil {
			s.logger.Warn("proactive sync ref listing failed", "repo", repoPath, "prefix", prefix, "error", err)
			return
		}
		for _, ref := range refs {
			name := strings.TrimPrefix(ref, prefix)
			if name == "" || declared(name) || (protected != "" && ref == protected) {
				continue
			}
			if err := s.git.DeleteRef(ctx, repoPath, ref); err != nil {
				s.logger.Warn("proactive sync ref deletion failed", "repo", repoPath, "ref", ref, "error", err)
				continue
			}
			s.logger.Info("proactive sync deleted ref omitted from state", "repo", repoPath, "ref", ref)
		}
	}
	prune("refs/heads/", func(name string) bool {
		_, ok := state.Branches[name]
		return ok
	})
	prune("refs/tags/", func(name string) bool {
		if _, ok := state.Tags[name]; ok {
			return true
		}
		_, ok := state.Tags[name+"^{}"]
		return ok
	})
}

// reconcileHEAD updates the bare repository's symbolic HEAD to match the
// state event's HEAD tag. The target must name a branch the state declares
// (refs/heads/*), pass ref validation, and point at an object that exists
// locally — otherwise HEAD is left untouched.
func (s *Service) reconcileHEAD(ctx context.Context, repoPath string, state nip34.RepositoryState) {
	branch := strings.TrimSpace(state.HEAD)
	if branch == "" {
		return
	}
	ref := "refs/heads/" + branch
	if !validRef.MatchString(ref) {
		s.logger.Warn("proactive sync skipped invalid HEAD target", "repo", repoPath, "head", branch)
		return
	}
	sha, declared := state.Branches[branch]
	if !declared {
		s.logger.Warn("proactive sync HEAD names undeclared branch", "repo", repoPath, "head", branch)
		return
	}
	if !validHex.MatchString(sha) {
		s.logger.Warn("proactive sync HEAD branch has invalid sha", "repo", repoPath, "head", branch, "sha", sha)
		return
	}
	exists, err := s.git.ObjectExists(ctx, repoPath, sha)
	if err != nil || !exists {
		s.logger.Warn("proactive sync HEAD target object missing", "repo", repoPath, "head", branch, "sha", sha, "error", err)
		return
	}
	if err := s.git.SetSymbolicHEAD(ctx, repoPath, ref); err != nil {
		s.logger.Warn("proactive sync HEAD update failed", "repo", repoPath, "head", branch, "error", err)
	}
}

func (s *Service) updateRefIfObjectExists(ctx context.Context, repoPath string, ref string, sha string) error {
	exists, err := s.git.ObjectExists(ctx, repoPath, sha)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("object %s not present locally", sha)
	}
	return s.git.UpdateRef(ctx, repoPath, ref, sha)
}

func cachedAnnouncement(mapping store.Mapping) (*nostr.Event, error) {
	if strings.TrimSpace(mapping.AnnouncementEventJSON) == "" {
		return nil, nil
	}
	var ev nostr.Event
	if err := json.Unmarshal([]byte(mapping.AnnouncementEventJSON), &ev); err != nil {
		return nil, fmt.Errorf("decode cached announcement event: %w", err)
	}
	if ev.Kind != nostr.KindRepositoryAnnouncement {
		return nil, nil
	}
	if err := nostrverify.ValidateEventIDAndSignature(&ev); err != nil {
		return nil, fmt.Errorf("cached announcement signature invalid: %w", err)
	}
	if ev.PubKey.Hex() != mapping.Pubkey {
		return nil, fmt.Errorf("cached announcement pubkey %s does not match mapping pubkey %s", ev.PubKey.Hex(), mapping.Pubkey)
	}
	if ev.Tags.GetD() != mapping.RepoID {
		return nil, fmt.Errorf("cached announcement d tag does not match repo id %s", mapping.RepoID)
	}
	return &ev, nil
}

func announcementCloneURLs(mapping store.Mapping, announcement *nostr.Event) []string {
	var urls []string
	if announcement != nil {
		urls = append(urls, tagValues(announcement.Tags, "clone")...)
	}
	if mapping.AnnouncedCloneURL != "" {
		urls = append(urls, mapping.AnnouncedCloneURL)
	}
	return uniqueNonEmpty(urls)
}

func announcementRelayURLs(announcement *nostr.Event) []string {
	if announcement == nil {
		return nil
	}
	var urls []string
	for _, tag := range announcement.Tags {
		if len(tag) < 2 || tag[0] != "relays" {
			continue
		}
		urls = append(urls, tag[1:]...)
	}
	// An announcement names the relays its author likes; only the fleet's
	// own are asked.
	return relaydial.Allowed(uniqueNonEmpty(urls))
}

func uniqueStateSHAs(ctx context.Context, git gitRunner, repoPath string, state nip34.RepositoryState) []string {
	seen := map[string]bool{}
	var out []string
	add := func(sha string) {
		if !validHex.MatchString(sha) || seen[sha] {
			return
		}
		seen[sha] = true
		exists, err := git.ObjectExists(ctx, repoPath, sha)
		if err == nil && !exists {
			out = append(out, sha)
		}
	}
	for _, sha := range state.Branches {
		add(sha)
	}
	for tag, sha := range state.Tags {
		if strings.HasSuffix(tag, "^{}") {
			continue
		}
		add(sha)
	}
	return out
}

func stateEventMatchesMapping(ev *nostr.Event, mapping store.Mapping) bool {
	if ev == nil {
		return false
	}
	if ev.Kind != nostr.KindRepositoryState && ev.Kind != nostr.KindRepositoryAnnouncement {
		return false
	}
	// Signer authorization happens against the recursive maintainer set in
	// fetchLatestStateEvent; here we only bind the repository identifier.
	return ev.Tags.GetD() == mapping.RepoID
}

func prEventMatchesRepo(ev *nostr.Event, coord string) bool {
	if ev == nil || (ev.Kind != nostr.KindGitPullRequest && ev.Kind != nostr.KindGitPullRequestUpdate) {
		return false
	}
	var eventCoord string
	if tag := ev.Tags.Find("a"); tag != nil {
		eventCoord = tag[1]
	}
	tip := ev.Tags.Find("c")
	return eventCoord == coord && tip != nil && tip[1] != "" && len(tagValues(ev.Tags, "clone")) > 0
}

func repoCoordinate(mapping store.Mapping) string {
	return (nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}).String()
}

func repoPathForMapping(repositoriesDir string, mapping store.Mapping) string {
	repoName := mapping.RepoName
	if repoName == "" {
		repoName = mapping.RepoID
	}
	return filepath.Join(repositoriesDir, mapping.Owner, repoName+".git")
}

func tagValues(tags nostr.Tags, key string) []string {
	var out []string
	for tag := range tags.FindAll(key) {
		out = append(out, tag[1])
	}
	return uniqueNonEmpty(out)
}

func uniqueNonEmpty(values []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(strings.TrimRight(v, "/"))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func cloneEvent(ev *nostr.Event) *nostr.Event {
	if ev == nil {
		return nil
	}
	copy := *ev
	copy.Tags = append(nostr.Tags{}, ev.Tags...)
	return &copy
}

type execGitRunner struct{}

func (execGitRunner) ObjectExists(ctx context.Context, repoPath string, sha string) (bool, error) {
	if err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "cat-file", "-e", sha).Run(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return false, ctxErr
		}
		return false, nil
	}
	return true, nil
}

func (execGitRunner) UpdateRef(ctx context.Context, repoPath string, ref string, sha string) error {
	if out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "update-ref", "--no-deref", ref, sha).CombinedOutput(); err != nil {
		return fmt.Errorf("update-ref failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (execGitRunner) ListRefs(ctx context.Context, repoPath string, prefix string) ([]string, error) {
	out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "for-each-ref", "--format=%(refname)", prefix).Output()
	if err != nil {
		return nil, fmt.Errorf("for-each-ref failed: %w", err)
	}
	var refs []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			refs = append(refs, line)
		}
	}
	return refs, nil
}

func (execGitRunner) ProtectedRef(ctx context.Context, repoPath string) (string, error) {
	return mergeBotProtectedRef(ctx, repoPath)
}

func (execGitRunner) AdvancesRef(ctx context.Context, repoPath string, ref string, sha string) (bool, error) {
	out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "rev-parse", "--verify", "--quiet", ref).Output()
	have := strings.TrimSpace(string(out))
	if err != nil || have == "" {
		return true, nil // no such ref yet
	}
	return advancesRef(ctx, repoPath, ref, have, sha), nil
}

// advancesRef reports whether moving ref from have to want loses nothing:
// they are equal, or ref is a branch and want descends from have. A tag that
// would point somewhere else never qualifies.
func advancesRef(ctx context.Context, repoPath, ref, have, want string) bool {
	if have == want {
		return true
	}
	if !strings.HasPrefix(ref, "refs/heads/") {
		return false
	}
	return exec.CommandContext(ctx, "git", "--git-dir", repoPath, "merge-base", "--is-ancestor", have, want).Run() == nil
}

// advances is AdvancesRef with an unreadable repository counted as "would
// not advance": when in doubt the ref is left as it is.
func (s *Service) advances(ctx context.Context, repoPath, ref, sha string) bool {
	ok, err := s.git.AdvancesRef(ctx, repoPath, ref, sha)
	return err == nil && ok
}

func (execGitRunner) DeleteRef(ctx context.Context, repoPath string, ref string) error {
	if out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "update-ref", "--no-deref", "-d", ref).CombinedOutput(); err != nil {
		return fmt.Errorf("update-ref -d failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (execGitRunner) SetSymbolicHEAD(ctx context.Context, repoPath string, ref string) error {
	if out, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "symbolic-ref", "HEAD", ref).CombinedOutput(); err != nil {
		return fmt.Errorf("symbolic-ref HEAD failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (execGitRunner) Fetch(ctx context.Context, repoPath string, remoteURL string, refspecs []string) error {
	// Validate immediately before invoking Git so every production clone fetch
	// uses the shared SSRF policy. Injected test runners remain network-free.
	if err := safefetch.ValidateGitCloneURL(ctx, remoteURL); err != nil {
		return fmt.Errorf("unsafe git clone URL: %w", err)
	}
	if len(refspecs) == 0 {
		return nil
	}
	args := []string{"--git-dir", repoPath, "fetch", "--no-tags", remoteURL}
	args = append(args, refspecs...)
	if out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("git fetch failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func queryRelaySync(ctx context.Context, relayURL string, filter nostr.Filter) ([]*nostr.Event, error) {
	qCtx, cancel := context.WithTimeout(ctx, relayQueryTimeout)
	defer cancel()
	r, err := relaydial.Connect(qCtx, relayURL, nostr.RelayOptions{})
	if err != nil {
		return nil, err
	}
	defer r.Close()
	var events []*nostr.Event
	for ev := range r.QueryEvents(filter) {
		e := ev
		events = append(events, &e)
	}
	return events, nil
}
