package repoadmission

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type HeldStateScope struct {
	Announcement nostr.Event
	FinalExpiry  time.Time
}

// HeldStateScopes is a private planner input, never a visibility or feed
// API. Revalidate non-Git policy before held bytes can influence a relay dial.
func (s *Service) HeldStateScopes(ctx context.Context) ([]HeldStateScope, error) {
	if !s.hydration {
		return nil, nil
	}
	now := s.now()
	holds, err := s.ledger.HeldAnnouncements(ctx, now)
	if err != nil {
		return nil, err
	}
	var out []HeldStateScope
	for _, hold := range holds {
		ev, err := s.checkHeldAnnouncement(ctx, hold)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return nil, err
		}
		final := hold.Expires
		if !hold.SoftExpired {
			final = final.Add(24 * time.Hour)
		}
		if at := nip40.GetExpiration(ev.Tags); at != -1 {
			if expiry := time.Unix(int64(at), 0); expiry.Before(final) {
				final = expiry
			}
		}
		out = append(out, HeldStateScope{ev, final})
	}
	return out, nil
}

// HeldListedAnnouncements feeds only the internal Git authority and discovery
// paths. It must not be used for relay reads, membership, or CI.
func (s *Service) HeldListedAnnouncements(ctx context.Context, identifier string, listed func(nostr.Event) bool) ([]nostr.Event, error) {
	holds, err := s.ledger.HeldAnnouncementCandidates(ctx, s.now(), "", identifier)
	if err != nil {
		return nil, err
	}
	var roots []nostr.Event
	for _, h := range holds {
		var root nostr.Event
		if h.SoftExpired || !h.Expires.After(s.now()) || json.Unmarshal(h.Raw, &root) != nil || root.Tags.GetD() != identifier || !listed(root) {
			continue
		}
		ev, err := s.checkHeldAnnouncement(ctx, h)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return nil, err
		}
		roots = append(roots, ev)
	}
	return roots, nil
}

// CurrentHeldAnnouncement requires the row to be the current eligible
// revision, including while its scratch object database is soft-expired.
func (s *Service) CurrentHeldAnnouncement(ctx context.Context, id string) (store.HeldAnnouncement, nostr.Event, error) {
	holds, err := s.ledger.HeldAnnouncementCandidates(ctx, s.now(), id, "")
	if err != nil {
		return store.HeldAnnouncement{}, nostr.Event{}, err
	}
	for _, h := range holds {
		if h.ID == id {
			ev, err := s.checkHeldAnnouncement(ctx, h)
			return h, ev, err
		}
	}
	return store.HeldAnnouncement{}, nostr.Event{}, rejected("announcement hold is no longer current")
}

func (s *Service) checkHeldAnnouncement(ctx context.Context, h store.HeldAnnouncement) (nostr.Event, error) {
	var ev nostr.Event
	if err := json.Unmarshal(h.Raw, &ev); err != nil || ev.ID.Hex() != h.ID {
		return ev, rejected("invalid held announcement encoding")
	}
	if err := nostrverify.ValidateEventIDAndSignature(&ev); err != nil || expired(ev, s.now()) {
		return ev, rejected("invalid or expired held announcement")
	}
	if err := validateHydrationAnnouncement(ev); err != nil {
		return ev, err
	}
	denied, err := s.ledger.AnnouncementTombstoned(ctx, h.AdmissionRecord, ev.PubKey.Hex(), s.now())
	if err != nil {
		return ev, err
	}
	if denied {
		return ev, rejected("held announcement tombstoned")
	}
	if err := s.lifecycleGate(ctx, ev, false); err != nil {
		return ev, err
	}
	d, err := s.policy(ctx, Input{Event: ev, Origin: Origin(h.Origin), SourceRelay: h.Source, ReceivedAt: time.UnixMilli(h.Received)})
	if err != nil {
		return ev, err
	}
	if key(d.Coordinate) != h.Coordinate || d.Disposition == "" {
		return ev, rejected("held announcement no longer eligible")
	}
	return ev, nil
}

func validHydrationOID(oid string) bool {
	if (len(oid) != 40 && len(oid) != 64) || strings.Trim(oid, "0") == "" || strings.ToLower(oid) != oid {
		return false
	}
	var bytes [32]byte
	_, err := hex.Decode(bytes[:], []byte(oid))
	return err == nil
}

func validateHydrationAnnouncement(ev nostr.Event) error {
	dCount := 0
	for _, tag := range ev.Tags {
		if len(tag) == 0 {
			continue
		}
		if tag[0] == "d" {
			dCount++
		}
		if tag[0] == "maintainers" {
			for _, raw := range tag[1:] {
				if _, err := nostr.PubKeyFromHex(raw); err != nil {
					return rejected("invalid announcement maintainer")
				}
			}
		}
	}
	if dCount != 1 {
		return rejected("announcement requires exactly one d tag")
	}
	if ev.Kind != nostr.KindRepositoryAnnouncement || strings.TrimSpace(ev.Tags.GetD()) != ev.Tags.GetD() || ev.Tags.GetD() == "" || strings.ContainsAny(ev.Tags.GetD(), "/\\\\\x00") || ev.Tags.GetD() == "." || ev.Tags.GetD() == ".." {
		return rejected("invalid held repository announcement")
	}
	return nil
}

// PendingGitRead permits an empty transport view, not repository or event
// visibility. Unlike receive-pack this needs no signed state yet.
func (s *Service) PendingGitRead(ctx context.Context, coordinate nostrauthz.RepositoryCoordinate) (bool, error) {
	return s.pendingGitView(ctx, coordinate, false)
}

// PendingGitReceiveDenial allows Git to report a ref-level refusal for an
// otherwise writable pending path. A read-only archive does not offer writes.
func (s *Service) PendingGitReceiveDenial(ctx context.Context, coordinate nostrauthz.RepositoryCoordinate) (bool, error) {
	return s.pendingGitView(ctx, coordinate, true)
}

func (s *Service) pendingGitView(ctx context.Context, coordinate nostrauthz.RepositoryCoordinate, listedOnly bool) (bool, error) {
	coord := key(coordinate)
	if coord == "" || !s.hydration || s.ledger.RepositoryBlacklisted(coord) {
		return false, nil
	}
	parked, err := s.ledger.IsCoordinateParked(ctx, coord)
	if err != nil || parked {
		return false, err
	}
	pending, err := s.ledger.PendingInitialHydration(ctx, coord)
	if err != nil || !pending {
		return false, err
	}
	now := s.now()
	holds, err := s.ledger.HeldAnnouncementAt(ctx, now, coord)
	if err != nil {
		return false, err
	}
	for _, hold := range holds {
		if hold.SoftExpired || !hold.Expires.After(now) {
			continue
		}
		ev, err := s.checkHeldAnnouncement(ctx, hold)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil || !listedOnly {
			return err == nil, err
		}
		d, err := s.policy(ctx, Input{Event: ev, Origin: Origin(hold.Origin), SourceRelay: hold.Source, ReceivedAt: time.UnixMilli(hold.Received)})
		if errors.Is(err, ErrRejected) {
			continue
		}
		return d.Disposition == "listed" && err == nil, err
	}
	return false, nil
}

// PendingGitOffer is used only by the receive-only initial push endpoint.
// It does not relax normal read visibility and never trusts a stored path.
func (s *Service) PendingGitOffer(ctx context.Context, coordinate nostrauthz.RepositoryCoordinate) (nostr.Event, nostr.Event, bool, error) {
	pending, err := s.ledger.PendingHydration(ctx, coordinate.String())
	if err != nil || !pending {
		return nostr.Event{}, nostr.Event{}, false, err
	}
	rows, err := s.ledger.HydrationRecords(ctx, coordinate.String())
	if err != nil {
		return nostr.Event{}, nostr.Event{}, false, err
	}
	for _, row := range rows {
		if row.Kind != int(nostr.KindRepositoryState) || row.Phase != "held" {
			continue
		}
		d, err := s.CurrentGitDemand(ctx, row)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return nostr.Event{}, nostr.Event{}, false, err
		}
		if d.PendingAnnouncement == "" || d.Coordinate != coordinate {
			continue
		}
		held, ann, err := s.CurrentHeldAnnouncement(ctx, d.PendingAnnouncement)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return nostr.Event{}, nostr.Event{}, false, err
		}
		if !held.SoftExpired && held.Expires.After(s.now()) {
			decision, err := s.policy(ctx, Input{Event: ann, Origin: Origin(held.Origin), SourceRelay: held.Source})
			if errors.Is(err, ErrRejected) || decision.Disposition == "archive" {
				continue
			}
			if err != nil {
				return nostr.Event{}, nostr.Event{}, false, err
			}
			return ann, d.Event, true, nil
		}
	}
	return nostr.Event{}, nostr.Event{}, false, nil
}

const HydrationContentRef = "refs/grasp-hydration/content"

func (s *Service) announcementGitReady(ctx context.Context, d Decision) bool {
	if d.RepoPath == "" || !HasArchiveProof(ctx, s.HydrationStage(d.input.Event.ID), d.ArchiveSources) {
		return false
	}
	if out, err := exec.CommandContext(ctx, "git", "--git-dir", d.RepoPath, "for-each-ref", "--count=1", "--format=%(objectname)", "refs/heads/", "refs/tags/", "refs/nostr/").Output(); err == nil && s.objectType(ctx, d.RepoPath, strings.TrimSpace(string(out))) != "" {
		return true
	}
	stage := s.HydrationStage(d.input.Event.ID)
	out, err := exec.CommandContext(ctx, "git", "--git-dir", stage, "rev-parse", "--verify", HydrationContentRef).Output()
	return err == nil && s.objectType(ctx, d.RepoPath, strings.TrimSpace(string(out))) != ""
}

func (s *Service) HydrationStage(id nostr.ID) string {
	return filepath.Join(s.staging, id.Hex()+".git")
}

func (s *Service) pendingState(ctx context.Context, ev nostr.Event) (Decision, error) {
	holds, err := s.ledger.HeldAnnouncementCandidates(ctx, s.now(), "", ev.Tags.GetD())
	if err != nil {
		return Decision{}, err
	}
	var candidate Decision
	for _, h := range holds {
		c, err := nostrauthz.ParseRepositoryCoordinate(h.Coordinate)
		if err != nil || c.RepoID != ev.Tags.GetD() {
			continue
		}
		ann, err := s.checkHeldAnnouncement(ctx, h)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return Decision{}, err
		}
		allowed := ann.PubKey == ev.PubKey
		for _, tag := range ann.Tags {
			if len(tag) > 1 && tag[0] == "maintainers" {
				for _, author := range tag[1:] {
					if author == ev.PubKey.Hex() {
						allowed = true
					}
				}
			}
		}
		if !allowed {
			continue
		}
		if candidate.pendingAnnouncement != "" {
			return Decision{}, rejected("ambiguous pending repository state")
		}
		candidate = Decision{Coordinate: c, RepoPath: s.HydrationStage(ann.ID), pendingAnnouncement: h.ID}
	}
	return candidate, nil
}

func (s *Service) checkHoldDeadline(ctx context.Context, a store.AdmissionRecord, stillHeld bool) error {
	if stillHeld {
		return nil
	}
	if a.Kind != int(nostr.KindRepositoryAnnouncement) {
		if !time.UnixMilli(a.Received).Add(purgatory.DefaultTTL).After(s.now()) {
			return rejected("Git hold expired")
		}
		return nil
	}
	held, err := s.ledger.HeldAnnouncementByID(ctx, a)
	if err != nil {
		return err
	}
	if held.SoftExpired || !held.Expires.After(s.now()) {
		return rejected("announcement hold needs eligible state revival")
	}
	return nil
}

func HydrationDue(origin Origin, receivedAt time.Time) time.Time {
	if origin == Sync {
		return receivedAt.Add(500 * time.Millisecond)
	}
	return receivedAt.Add(3 * time.Minute)
}

type GitDemand struct {
	LifecycleSources    []string
	ArchiveSources      []string
	Disposition         string
	Event               nostr.Event
	Coordinate          nostrauthz.RepositoryCoordinate
	RepoPath            string
	Generation          int64
	Held                bool
	Origin              Origin
	ReceivedAt          time.Time
	SourceRelay         string
	PendingAnnouncement string
}

// ProposedState returns a Git-capable held proposal for the exact hosted
// coordinate. CurrentGitDemand revalidates the accepted-state resolver,
// including signer membership and the current physical mapping.
func (s *Service) ProposedState(ctx context.Context, c nostrauthz.RepositoryCoordinate) (*nostr.Event, error) {
	return s.gitPushState(ctx, c, true)
}

// GitPushState selects both accepted and held state from one coordinate journal.
func (s *Service) GitPushState(ctx context.Context, c nostrauthz.RepositoryCoordinate) (*nostr.Event, error) {
	return s.gitPushState(ctx, c, false)
}

func (s *Service) gitPushState(ctx context.Context, c nostrauthz.RepositoryCoordinate, heldOnly bool) (*nostr.Event, error) {
	rows, err := s.ledger.GitStateRecords(ctx, c.String())
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Kind != int(nostr.KindRepositoryState) || row.Origin == lifecycleRevivalOrigin {
			continue
		}
		d, err := s.CurrentGitDemand(ctx, row)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if d.Coordinate != c || d.PendingAnnouncement != "" || d.RepoPath == "" {
			continue
		}
		if err := s.lifecycleGate(ctx, d.Event, false); errors.Is(err, ErrRejected) {
			continue
		} else if err != nil {
			return nil, err
		}
		// Rows are newest first; never let an older proposal supersede a
		// currently authorized accepted state.
		if heldOnly && !d.Held {
			return nil, sql.ErrNoRows
		}
		return &d.Event, nil
	}
	return nil, sql.ErrNoRows
}

var ErrInertState = errors.Join(ErrRejected, errors.New("state names an abbreviated object ID"))

func inertState(ev nostr.Event) bool {
	if ev.Kind != nostr.KindRepositoryState {
		return false
	}
	_, _, err := nostrstate.ParseParitySignedRefs(ev)
	if err == nil {
		return false
	}
	_, _, err = nostrstate.ParseHoldableParitySignedRefs(ev)
	return err == nil
}

// CurrentGitDemand authorizes acquisition using only authenticated journal
// entries, rechecking the signature, policy and current coordinate. This is
// not a publication decision or permission to install at the returned path.
func (s *Service) CurrentGitDemand(ctx context.Context, a store.AdmissionRecord) (GitDemand, error) {
	if a.Origin == lifecycleRelistOrigin {
		return s.lifecycleRelistDemand(ctx, a)
	}
	if a.Origin == lifecycleRevivalOrigin {
		demand, _, err := s.lifecycleGitDemand(ctx, a)
		return demand, err
	}
	var ev nostr.Event
	if err := json.Unmarshal(a.Raw, &ev); err != nil {
		return GitDemand{}, err
	}
	if ev.ID.Hex() != a.ID {
		return GitDemand{}, errors.New("hydration record ID mismatch")
	}
	if s.hydration && ev.Kind == nostr.KindRepositoryState {
		if _, _, err := nostrstate.ParseParitySignedRefs(ev); err != nil {
			if _, _, err := nostrstate.ParseHoldableParitySignedRefs(ev); err == nil {
				return GitDemand{}, ErrInertState
			}
			return GitDemand{}, rejected("state does not name usable full object IDs")
		}
	}
	held := a.Phase == "held"
	received := time.UnixMilli(a.Received)
	if a.Phase != "active" && !held {
		return GitDemand{}, rejected("not current hydration demand")
	}
	if !held {
		if _, ok, err := s.Visible(ctx, ev); err != nil {
			return GitDemand{}, err
		} else if !ok {
			return GitDemand{}, rejected("hydration event no longer visible")
		}
	}
	if held && ev.Kind != nostr.KindRepositoryAnnouncement && !received.Add(purgatory.DefaultTTL).After(s.now()) {
		return GitDemand{}, rejected("hydration hold expired")
	}
	if held && ev.Kind == nostr.KindRepositoryAnnouncement {
		if _, _, err := s.CurrentHeldAnnouncement(ctx, a.ID); err != nil {
			return GitDemand{}, err
		}
	}
	origin := Origin(a.Origin)
	d, err := s.evaluatePolicy(ctx, Input{Event: ev, Origin: origin, SourceRelay: a.Source, ReceivedAt: received})
	if err != nil {
		return GitDemand{}, err
	}
	if key(d.Coordinate) != a.Coordinate {
		return GitDemand{}, rejected("hydration coordinate changed")
	}
	return GitDemand{ArchiveSources: d.ArchiveSources, Disposition: d.Disposition, Event: ev, Coordinate: d.Coordinate, RepoPath: d.RepoPath, Generation: d.PlacementGeneration, Held: held, Origin: origin, ReceivedAt: received, SourceRelay: a.Source, PendingAnnouncement: d.pendingAnnouncement}, nil
}

// WithGitDestination is the local installation gate, not the fetch gate.
// Downloading must finish in isolated scratch storage before entering it.
func (s *Service) WithGitDestination(ctx context.Context, expect GitDemand, install func(string) error) error {
	check := func() error {
		if fence := s.wireFence(expect.Event); fence != nil {
			fence.Lock()
			defer fence.Unlock()
		}
		a, err := s.ledger.Admission(ctx, expect.Event.ID.Hex())
		if err != nil {
			return err
		}
		current, err := s.CurrentGitDemand(ctx, a)
		if err != nil {
			return err
		}
		if current.Coordinate != expect.Coordinate || current.Generation != expect.Generation || current.RepoPath != expect.RepoPath || current.RepoPath == "" {
			return errors.New("hydration destination moved")
		}
		return install(current.RepoPath)
	}
	if s.placement != nil {
		return s.placement(expect.Coordinate, check)
	}
	return check()
}

// PromoteGitDemand retries the original signed input after local object
// arrival. Submit rechecks current authority and takes the placement fence.
func (s *Service) PromoteGitDemand(ctx context.Context, id string) error {
	a, err := s.ledger.Admission(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil || a.Phase != "held" {
		return err
	}
	if a.Origin == lifecycleRelistOrigin {
		return nil
	}
	if a.Origin == lifecycleRevivalOrigin {
		return s.promoteLifecycleState(ctx, a)
	}
	d, err := s.CurrentGitDemand(ctx, a)
	if err != nil {
		return err
	}
	accepted, err := s.Submit(ctx, Input{Event: d.Event, Origin: d.Origin, SourceRelay: d.SourceRelay, ReceivedAt: d.ReceivedAt})
	if accepted && s.broadcast != nil {
		s.broadcast(d.Event)
	}
	return err
}

// WithCurrentReflection fences materialization and native PR creation against
// bridge-owned placement and lifecycle changes. Recheck the generation and
// authority after any backend readiness I/O, before the name-addressed POST.
func (s *Service) WithCurrentReflection(ctx context.Context, ev nostr.Event, m store.Mapping, apply func(func() error) error) (bool, error) {
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}
	var applied bool
	var generation int64
	var validated bool
	validate := func() error {
		c, visible, err := s.Visible(ctx, ev)
		if err != nil {
			return err
		}
		if !visible {
			return ErrRejected
		}
		if c != coord.String() {
			return errors.New("reflection coordinate changed")
		}
		currentGen, _, writable, err := s.ledger.RepositoryAccess(ctx, c)
		if err != nil {
			return err
		}
		if !writable {
			return ErrRejected
		}
		if validated && currentGen != generation {
			return errors.New("reflection generation changed")
		}
		generation, validated = currentGen, true
		current, err := s.ledger.GetProvisionedMappingByRepoAddr(ctx, m.Pubkey, m.RepoID)
		if err != nil {
			return err
		}
		if current.Migrating || current.GiteaRepoID != m.GiteaRepoID || current.Owner != m.Owner || current.RepoName != m.RepoName {
			return errors.New("reflection placement changed")
		}
		return nil
	}
	check := func() error {
		if err := validate(); err != nil {
			return err
		}
		if err := apply(validate); err != nil {
			return err
		}
		applied = true
		return nil
	}
	var err error
	if s.placement != nil {
		err = s.placement(coord, check)
	} else {
		err = check()
	}
	if errors.Is(err, ErrRejected) {
		return false, nil
	}
	return applied, err
}

func (s *Service) ReflectedHeads(ctx context.Context, c nostrauthz.RepositoryCoordinate) (map[string]bool, error) {
	m, err := s.ledger.GetProvisionedMappingByRepoAddr(ctx, c.OwnerPubkey, c.RepoID)
	if err != nil {
		return nil, err
	}
	return s.ledger.ReflectedHeads(ctx, m.GiteaRepoID)
}

// WithCurrentPR guarantees the event, coordinate and commit remain admitted
// while a local refs/nostr update is made. No remote operation belongs here.
func (s *Service) WithCurrentPR(ctx context.Context, item FeedItem, apply func(string, string) error) error {
	if !item.Visible || (item.Event.Kind != nostr.KindGitPullRequest && item.Event.Kind != nostr.KindGitPullRequestUpdate) {
		return nil
	}
	check := func() error {
		a, err := s.ledger.Admission(ctx, item.Event.ID.Hex())
		if err != nil {
			return err
		}
		d, err := s.CurrentGitDemand(ctx, a)
		if errors.Is(err, ErrRejected) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.Coordinate != item.Coordinate || d.Held || d.RepoPath == "" {
			return nil
		}
		oids := purgatory.RequiredSHAs(&item.Event)
		if len(oids) != 1 {
			return nil
		}
		if s.objectType(ctx, d.RepoPath, oids[0]) != "commit" {
			return errors.New("admitted PR commit not available")
		}
		return apply(d.RepoPath, oids[0])
	}
	if s.placement != nil {
		return s.placement(item.Coordinate, check)
	}
	return check()
}
