// Package repoadmission owns the embedded relay's admission commit boundary.
package repoadmission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"fiatjaf.com/nostr/eventstore/codec/betterbinary"
	"fiatjaf.com/nostr/nip70"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type Origin string

const (
	Client     Origin = "client"
	Sync       Origin = "sync"
	Promotion  Origin = "promotion"
	historical Origin = "backfill"
)

type Input struct {
	Event             nostr.Event
	Origin            Origin
	TransportIdentity nostr.PubKey
	SourceRelay       string
	ReceivedAt        time.Time
}
type Decision struct {
	Coordinate          nostrauthz.RepositoryCoordinate
	Disposition         string
	ArchiveSources      []string
	SuspendsListing     bool
	PlacementGeneration int64
	RepoPath            string
	Parents             []string
	Requirements        []string
	Held                bool
	pendingAnnouncement string
	contributor         *ContributorPolicy
	input               Input
}

type Backend interface {
	QueryEvents(nostr.Filter, int) iter.Seq[nostr.Event]
	CountEvents(nostr.Filter) (uint32, error)
	SaveEvent(nostr.Event) error
	ReplaceEvent(nostr.Event) ([]nostr.Event, error)
	DeleteEvent(nostr.ID) error
}
type Policy func(context.Context, Input) (Decision, error)
type PlacementGate func(nostrauthz.RepositoryCoordinate, func() error) error

type Service struct {
	lifecycle              *repolifecycle.Service
	lifecycleHolding       time.Duration
	lifecycleArchive       func(context.Context, store.LifecycleHeldRecord) error
	lifecyclePRRetire      func(context.Context, store.LifecycleHeldRecord) error
	lifecycleRollback      func(context.Context, string, nostr.Event, func() error) error
	lifecycleRemoveArchive func(string) error
	lifecycleArchiveMu     sync.Mutex
	lifecycleArchived      sync.Map
	lifecycleArchiveError  func(error)
	mailboxEligible        func(context.Context, nostrauthz.RepositoryCoordinate) bool
	ledger                 *store.SQLiteStore
	backend                Backend
	policy                 Policy
	placement              PlacementGate
	objectType             func(context.Context, string, string) string
	hydration              bool
	staging                string
	archiveTransition      func(context.Context, store.AdmissionRecord) error
	archiveInFlight        map[string]bool // guarded by writer
	archiveReserve         func(context.Context, string, string, string, bool) error
	now                    func() time.Time
	// LMDB has one designated writer. Wire replacements may span more than
	// one admitted repository coordinate, so the journal also serializes them.
	writer                       sync.Mutex
	wireLocks                    [256]sync.Mutex
	blocked                      bool
	feedMu                       sync.Mutex
	changed                      chan struct{}
	announcementVisibilityChange func(func() error) error
	checkpoint                   func(string) error
	broadcast                    func(nostr.Event)
	liveSecretMu                 sync.RWMutex
	liveSecret                   func(context.Context, nostr.Event, string) error
}

type Option func(*Service)

func WithHydration(enabled bool) Option { return func(s *Service) { s.hydration = enabled } }

func WithHydrationStaging(root string) Option { return func(s *Service) { s.staging = root } }

// WithAnnouncementVisibilityFence lets a private boundary publish membership
// under the same fence as the durable announcement visibility transaction.
func WithAnnouncementVisibilityFence(fn func(func() error) error) Option {
	return func(s *Service) { s.announcementVisibilityChange = fn }
}

func (s *Service) announcementTransition(kind int, fn func() error) error {
	if kind == int(nostr.KindRepositoryAnnouncement) && s.announcementVisibilityChange != nil {
		return s.announcementVisibilityChange(fn)
	}
	return fn()
}

func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

func New(ledger *store.SQLiteStore, backend Backend, policy Policy, placement PlacementGate, opts ...Option) *Service {
	s := &Service{ledger: ledger, backend: backend, policy: policy, placement: placement, objectType: localObjectType, now: time.Now, changed: make(chan struct{})}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

var ErrRejected = errors.New("admission rejected")
var errArchiveTransitionPending = errors.New("Gitea archive transition is pending")

// ErrPrerequisite marks sync refusals that may be accepted after a mapping or
// referenced event appears. It is still a rejection for the current attempt.
var ErrPrerequisite = errors.New("admission prerequisite unavailable")

type prerequisite string

func (e prerequisite) Error() string   { return string(e) }
func (e prerequisite) Unwrap() []error { return []error{ErrRejected, ErrPrerequisite} }

type hostedStateUnauthorized string

func (e hostedStateUnauthorized) Error() string { return string(e) }
func (e hostedStateUnauthorized) Unwrap() []error {
	return []error{ErrRejected, nostrauthz.ErrUnauthorized}
}

type rejected string

func (e rejected) Error() string { return string(e) }
func (e rejected) Unwrap() error { return ErrRejected }

func localObjectType(ctx context.Context, path, oid string) string {
	out, err := exec.CommandContext(ctx, "git", "--git-dir", path, "cat-file", "-t", "--", oid).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func key(c nostrauthz.RepositoryCoordinate) string {
	if c.OwnerPubkey == "" || c.RepoID == "" {
		return ""
	}
	return c.String()
}

func (s *Service) Evaluate(ctx context.Context, in Input) (Decision, error) {
	if in.Origin == "" {
		in.Origin = Client
	}
	if in.ReceivedAt.IsZero() {
		in.ReceivedAt = s.now()
	}
	// Clone tags by way of the canonical wire decoder so callers cannot alter
	// signed input between evaluation and commitment.
	raw, err := json.Marshal(in.Event)
	if err != nil {
		return Decision{}, err
	}
	const maxSize = 512 * 1024
	if len(raw) > maxSize {
		return Decision{}, rejected("invalid: event too large")
	}
	var ev nostr.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return Decision{}, err
	}
	if err := checkStorageEncoding(ev); err != nil {
		return Decision{}, err
	}
	in.Event = ev
	return s.evaluate(ctx, in)
}
func checkStorageEncoding(ev nostr.Event) error {
	buf := make([]byte, betterbinary.Measure(ev))
	if err := betterbinary.Marshal(ev, buf); err != nil {
		return rejected("invalid: event cannot be stored: " + err.Error())
	}
	// The codec's aggregate tag offsets are 16-bit, even when individual
	// fields fit. Verify that the actual encoding preserves the signed ID.
	var decoded nostr.Event
	if err := betterbinary.Unmarshal(buf, &decoded); err != nil || decoded.ID != ev.ID || !decoded.CheckID() {
		return rejected("invalid: event exceeds storage encoding limits")
	}
	return nil
}

func (s *Service) evaluate(ctx context.Context, in Input) (Decision, error) {
	d, err := s.evaluatePolicy(ctx, in)
	if err != nil {
		return d, err
	}
	return s.checkGit(ctx, d)
}

func (s *Service) evaluatePolicy(ctx context.Context, in Input) (Decision, error) {
	if err := nostrverify.ValidateEventIDAndSignature(&in.Event); err != nil {
		return Decision{}, err
	}
	if expired(in.Event, s.now()) {
		return Decision{}, rejected("invalid: event has expired")
	}
	if s.hydration && s.staging != "" && in.Origin != historical && in.Event.Kind == nostr.KindRepositoryAnnouncement {
		if err := validateHydrationAnnouncement(in.Event); err != nil {
			return Decision{}, err
		}
		coordinate := coordinate(in.Event.PubKey, in.Event.Tags.GetD())
		_, active, err := s.Visible(ctx, in.Event)
		if err != nil {
			return Decision{}, err
		}
		// A held successor supersedes other holds, not the published source
		// topology. Keep the current visible source until actual replacement.
		if !active {
			newer, err := s.ledger.AnnouncementSuperseded(ctx, key(coordinate), in.Event.ID.Hex(), int64(in.Event.CreatedAt))
			if err != nil {
				return Decision{}, err
			}
			if newer {
				return Decision{}, rejected("repository announcement superseded")
			}
		}
		denied, err := s.ledger.AnnouncementTombstoned(ctx, store.AdmissionRecord{ID: in.Event.ID.Hex(), Coordinate: key(coordinate), Created: int64(in.Event.CreatedAt)}, in.Event.PubKey.Hex(), s.now())
		if err != nil {
			return Decision{}, err
		}
		if denied {
			return Decision{}, rejected("repository announcement tombstoned")
		}
	}
	d, err := s.policy(ctx, in)
	if err != nil && s.hydration && s.staging != "" && in.Origin != historical && in.Event.Kind == nostr.KindRepositoryState && (errors.Is(err, ErrPrerequisite) || errors.Is(err, nostrauthz.ErrUnauthorized)) {
		pending, pendingErr := s.pendingState(ctx, in.Event)
		if pendingErr != nil {
			return Decision{}, pendingErr
		}
		if pending.pendingAnnouncement != "" {
			d, err = pending, nil
		}
	}
	if err != nil {
		return Decision{}, err
	}
	if (lifecycleKind(in.Event.Kind) && s.lifecycle == nil) || in.Event.Kind.IsEphemeral() {
		return Decision{}, rejected("blocked: event kind requires a dedicated policy")
	}
	d.input = in
	if coord := key(d.Coordinate); coord != "" {
		gen, visible, err := s.ledger.RepositoryVisibility(ctx, coord)
		if err != nil {
			return Decision{}, err
		}
		if !visible && d.Disposition != "maintainer" {
			if s.ledger.ArchiveAccessEnabled() && in.Event.Kind == nostr.KindRepositoryAnnouncement && d.Disposition == "listed" && !s.ledger.RepositoryBlacklisted(coord) {
				parked, err := s.ledger.ArchiveDelisted(ctx, coord)
				if err != nil {
					return Decision{}, err
				}
				if parked {
					d.PlacementGeneration = gen
					return d, nil
				}
			}
			if !s.hydration || s.staging == "" || (in.Event.Kind != nostr.KindRepositoryAnnouncement && d.pendingAnnouncement == "") {
				return Decision{}, rejected("blocked: repository is not visible")
			}
			pending, err := s.ledger.PendingHydration(ctx, coord)
			if err != nil {
				return Decision{}, err
			}
			if !pending {
				return Decision{}, rejected("blocked: repository is not pending hydration")
			}
		}
		d.PlacementGeneration = gen
	}
	return d, nil
}

// SetLiveSecretHandler enables the separate live-only path. It does not
// alter Submit, IngestSync, visibility, or accepted feed semantics.
func (s *Service) SetLiveSecretHandler(handle func(context.Context, nostr.Event, string) error) {
	s.liveSecretMu.Lock()
	defer s.liveSecretMu.Unlock()
	s.liveSecret = handle
}

func (s *Service) LiveSecretEnabled() bool {
	s.liveSecretMu.RLock()
	defer s.liveSecretMu.RUnlock()
	return s.liveSecret != nil
}

func (s *Service) RouteLiveSecret(ctx context.Context, in Input) error {
	s.liveSecretMu.RLock()
	handle := s.liveSecret
	s.liveSecretMu.RUnlock()
	if handle == nil || in.Origin != Client || in.Event.Kind != wire.SecretUpdate {
		return rejected("blocked: live secret routing unavailable")
	}
	if len(in.Event.Content) > 100*1024 || nostrverify.ValidateEventIDAndSignature(&in.Event) != nil || expired(in.Event, s.now()) {
		return rejected("invalid: secret update event")
	}
	decision, err := s.policy(ctx, in)
	if err != nil {
		return err
	}
	coordinate := key(decision.Coordinate)
	if coordinate == "" {
		return rejected("blocked: secret update requires a visible repository")
	}
	_, visible, err := s.ledger.RepositoryVisibility(ctx, coordinate)
	if err != nil {
		return err
	}
	if !visible {
		return rejected("blocked: repository is not visible")
	}
	// Relay policy and coordinator application are separate. A refusal
	// by this coordinator must not prevent other authorized live recipients.
	_ = handle(ctx, in.Event, in.SourceRelay)
	return nil
}

func (s *Service) checkGit(ctx context.Context, d Decision) (Decision, error) {
	if d.Disposition == "delisted" || d.Disposition == "maintainer" {
		return d, nil
	}
	in := d.input
	if s.hydration && inertState(in.Event) {
		d.Held = true
		return d, nil
	}
	if d.contributor != nil {
		ready, err := d.contributor.Ready(ctx, in.Event, d.Coordinate)
		d.Held = !ready
		return d, err
	}
	if s.hydration && s.staging != "" && in.Origin != historical && in.Event.Kind == nostr.KindRepositoryAnnouncement {
		d.Held = !s.announcementGitReady(ctx, d)
		return d, nil
	}
	if d.pendingAnnouncement != "" {
		d.Requirements = purgatory.RequiredSHAs(&in.Event)
		d.Held = true
		return d, nil
	}
	if d.RepoPath != "" {
		d.Requirements = purgatory.RequiredSHAs(&in.Event)
		branches := map[string]bool{}
		for _, tag := range in.Event.Tags {
			if len(tag) > 1 && strings.HasPrefix(tag[0], "refs/heads/") {
				branches[tag[1]] = true
			}
		}
		pr := in.Event.Kind == nostr.KindGitPullRequest || in.Event.Kind == nostr.KindGitPullRequestUpdate
		if s.hydration && pr {
			count := 0
			for _, tag := range in.Event.Tags {
				if len(tag) > 0 && tag[0] == "c" {
					count++
				}
			}
			if count != 1 || len(d.Requirements) != 1 || !validHydrationOID(d.Requirements[0]) {
				return Decision{}, rejected("invalid: PR must name one full commit OID")
			}
		}
		for _, oid := range d.Requirements {
			kind := s.objectType(ctx, d.RepoPath, oid)
			if kind == "" {
				d.Held = true
				continue
			}
			if (branches[oid] || pr) && kind != "commit" {
				return Decision{}, rejected("invalid: branch or PR tip does not name a commit")
			}
		}
	}
	return d, nil
}

// SetBroadcast installs the post-finalization delivery callback before listeners start.
func (s *Service) SetBroadcast(fn func(nostr.Event)) { s.broadcast = fn }

func (s *Service) IngestSync(ctx context.Context, ev nostr.Event, source string) error {
	if nip70.IsProtected(ev) || nip70.HasEmbeddedProtected(ev) {
		return rejected("blocked: protected event may not be relayed by sync")
	}
	accepted, err := s.Submit(ctx, Input{Event: ev, Origin: Sync, SourceRelay: source})
	if accepted && s.broadcast != nil {
		s.broadcast(ev)
	}
	return err
}

func (s *Service) Submit(ctx context.Context, in Input) (bool, error) {
	if err := nostrverify.ValidateEventIDAndSignature(&in.Event); err != nil {
		return false, err
	}
	if s.lifecycle != nil {
		s.writer.Lock()
		err := s.lifecycleGate(ctx, in.Event, true)
		s.writer.Unlock()
		if err != nil {
			return false, err
		}
	}
	if s.lifecycle != nil && lifecycleKind(in.Event.Kind) {
		return s.submitLifecycle(ctx, in)
	}
	if staged, err := s.stageLifecycleRelist(ctx, in); staged || err != nil {
		return false, err
	}
	if staged, err := s.submitNewLifecycleState(ctx, in); staged || err != nil {
		return false, err
	}
	// Active duplicates never re-run the policy or enter the feed twice.
	a, err := s.ledger.Admission(ctx, in.Event.ID.Hex())
	if err == nil && a.Phase == "expired" && s.hydration {
		return false, rejected("previously expired Git hold")
	}
	if err == nil && a.Phase != "held" && a.Phase != "intent" {
		return false, nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil && a.Phase == "intent" {
		s.writer.Lock()
		defer s.writer.Unlock()
		return s.finishDurable(ctx, a)
	}
	s.writer.Lock()
	var recoveryErr error
	var recovered []nostr.Event
	if s.blocked {
		recovered, recoveryErr = s.recoverPending(ctx)
	}
	s.writer.Unlock()
	s.broadcastRecovered(recovered)
	if recoveryErr != nil {
		return false, recoveryErr
	}
	d, err := s.Evaluate(ctx, in)
	if err != nil {
		return false, err
	}
	return s.Commit(ctx, d)
}

func (s *Service) Commit(ctx context.Context, decision Decision) (accepted bool, err error) {
	var recovered []nostr.Event
	defer func() { s.broadcastRecovered(recovered) }()
	commit := func() error {
		checked, checkErr := s.evaluate(ctx, decision.input)
		if checkErr != nil {
			return checkErr
		}
		if s.archiveReserve != nil && !checked.Held && checked.Disposition == "archive" {
			if err := s.archiveReserve(ctx, key(checked.Coordinate), checked.RepoPath, "", true); err != nil {
				return err
			}
		}
		if fence := s.wireFence(decision.input.Event); fence != nil {
			fence.Lock()
			defer fence.Unlock()
		}
		s.writer.Lock()
		defer s.writer.Unlock()
		a, lookupErr := s.ledger.Admission(ctx, decision.input.Event.ID.Hex())
		if lookupErr == nil && a.Phase != "held" {
			if a.Phase == "intent" {
				accepted, err = s.finishDurable(ctx, a)
				return err
			}
			return nil
		}
		if lookupErr != nil && !errors.Is(lookupErr, sql.ErrNoRows) {
			return lookupErr
		}
		if s.blocked {
			var recoveryErr error
			recovered, recoveryErr = s.recoverPending(ctx)
			if recoveryErr != nil {
				return recoveryErr
			}
		}
		if s.archiveInFlight[key(checked.Coordinate)] {
			return errArchiveTransitionPending
		}
		if s.archiveTransition != nil && s.ledger.ArchiveAccessEnabled() && key(checked.Coordinate) != "" {
			pending, err := s.ledger.ArchiveTransitionInProgress(ctx, key(checked.Coordinate))
			if err != nil {
				return err
			}
			if pending {
				return prerequisite("blocked: native archive transition pending")
			}
		}
		if err := s.lifecycleGate(ctx, decision.input.Event, true); err != nil {
			return err
		}
		d, err := s.evaluatePolicy(ctx, decision.input)
		if err != nil {
			return err
		}
		if key(d.Coordinate) != key(decision.Coordinate) {
			return errors.New("repository authority changed during admission")
		}
		if lookupErr == nil && s.hydration && a.Phase == "held" {
			if err := s.checkHoldDeadline(ctx, a, checked.Held); err != nil {
				return err
			}
		}
		if lookupErr == nil && key(d.Coordinate) != a.Coordinate {
			return errors.New("held repository authority changed")
		}
		if !slices.Equal(d.ArchiveSources, checked.ArchiveSources) || d.Disposition != checked.Disposition || d.RepoPath != checked.RepoPath || d.pendingAnnouncement != checked.pendingAnnouncement || d.PlacementGeneration != checked.PlacementGeneration || key(d.Coordinate) != key(checked.Coordinate) {
			return errors.New("repository placement changed during Git checks")
		}
		d.Requirements, d.Held = checked.Requirements, checked.Held
		ev := d.input.Event
		if s.hydration && d.contributor == nil && d.RepoPath != "" && len(d.Requirements) == 1 && (ev.Kind == nostr.KindGitPullRequest || ev.Kind == nostr.KindGitPullRequestUpdate) {
			if _, err := discardMismatchedPRRef(ctx, d.RepoPath, ev.ID, d.Requirements[0]); err != nil {
				return err
			}
		}
		if d.contributor != nil && !d.Held {
			release, err := d.contributor.Prepare(ctx, d.input.Event, d.Coordinate)
			if err != nil {
				return err
			}
			defer release()
		}
		accepted, err = s.commit(ctx, d)
		if err == nil && d.Held && d.contributor != nil && lookupErr != nil && d.contributor.Notify != nil {
			d.contributor.Notify()
		}
		if err == nil && d.Disposition == "delisted" {
			return rejected("blocked: repository de-listed")
		}
		if s.hydration && d.Held && err == nil && errors.Is(lookupErr, sql.ErrNoRows) {
			s.signalFeed()
		}
		return err
	}
	if s.placement != nil && key(decision.Coordinate) != "" {
		err = s.placement(decision.Coordinate, commit)
	} else {
		err = commit()
	}
	return
}

// A NIP-01 wire replacement may span different canonical repositories.
// Always acquire this after placement and before the global writer. Recovery
// only finishes an existing intent: its suppression already happened under
// this fence, before the SQLite intent committed.
func (s *Service) wireFence(ev nostr.Event) *sync.Mutex {
	key, _ := replacement(ev)
	if key == "" {
		return nil
	}
	hash := sha256.Sum256([]byte(key))
	return &s.wireLocks[hash[0]]
}

func replacement(ev nostr.Event) (string, nostr.Filter) {
	if ev.Kind.IsRegular() {
		return "", nostr.Filter{}
	}
	d := ev.Tags.GetD()
	f := nostr.Filter{Kinds: []nostr.Kind{ev.Kind}, Authors: []nostr.PubKey{ev.PubKey}}
	if ev.Kind.IsAddressable() {
		f.Tags = nostr.TagMap{"d": []string{d}}
	} else {
		d = ""
	}
	return fmt.Sprintf("%d:%s:%s", ev.Kind, ev.PubKey.Hex(), d), f
}

func (s *Service) commit(ctx context.Context, d Decision) (bool, error) {
	ev := d.input.Event
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	parents := d.Parents
	if parents == nil {
		parents = []string{}
	}
	parentJSON, err := json.Marshal(parents)
	if err != nil {
		return false, err
	}
	repl, f := replacement(ev)
	a := store.AdmissionRecord{ID: ev.ID.Hex(), Coordinate: key(d.Coordinate), Kind: int(ev.Kind), Created: int64(ev.CreatedAt), Raw: raw, Phase: "intent", Disposition: d.Disposition, Generation: d.PlacementGeneration, Received: d.input.ReceivedAt.UnixMilli(), Origin: string(d.input.Origin), Source: d.input.SourceRelay, Parents: string(parentJSON), Replacement: repl}
	if d.contributor == nil && s.ledger.ArchiveAccessEnabled() && a.Coordinate != "" && ev.Kind != nostr.KindRepositoryAnnouncement {
		disposition, err := s.ledger.ArchiveDisposition(ctx, a.Coordinate)
		if err != nil {
			return false, err
		}
		if disposition == "archive" {
			a.Disposition = "archive"
		}
	}
	if d.Held {
		a.Phase = "held"
		a.SuspendsListing = d.SuspendsListing
		var suppress []string
		if a.SuspendsListing {
			for prior := range s.backend.QueryEvents(f, 10) {
				if prior.ID == ev.ID {
					continue
				}
				if !nostr.IsOlder(prior, ev) {
					return false, nil
				}
				suppress = append(suppress, prior.ID.Hex())
			}
		}
		held := &store.PurgatoryEvent{Pubkey: ev.PubKey.Hex(), DTag: ev.Tags.GetD(), RepoPath: d.RepoPath, RequiredSHAs: d.Requirements, AcceptedAt: d.input.ReceivedAt}
		if s.hydration && d.contributor == nil {
			due := HydrationDue(d.input.Origin, d.input.ReceivedAt)
			if inertState(ev) {
				due = d.input.ReceivedAt.Add(purgatory.DefaultTTL)
			}
			if err := s.announcementTransition(a.Kind, func() error { return s.ledger.WriteAdmission(ctx, a, held, suppress, due) }); err != nil {
				return false, err
			}
			if a.SuspendsListing && s.archiveTransition != nil {
				s.signalFeed()
				a.Disposition = "delisted" // Lock native Git while approved-source proof is pending.
				return false, s.runArchiveTransition(ctx, a, "held")
			}
			return false, nil
		}
		if d.contributor != nil {
			return false, s.ledger.WriteSubmissionAdmission(ctx, a, held)
		}
		return false, s.ledger.WriteAdmission(ctx, a, held, nil)
	}
	var suppress []string
	if repl != "" {
		for previous := range s.backend.QueryEvents(f, 10) {
			if previous.ID == ev.ID {
				continue
			}
			if !expired(previous, s.now()) && !nostr.IsOlder(previous, ev) {
				return false, nil
			}
			suppress = append(suppress, previous.ID.Hex())
		}
	}
	if err := s.at("before-intent"); err != nil {
		return false, err
	}
	if d.contributor != nil {
		err = s.ledger.WriteSubmissionAdmission(ctx, a, nil)
	} else {
		err = s.announcementTransition(a.Kind, func() error {
			if s.lifecycle != nil && len(suppress) != 0 {
				return s.ledger.WriteAdmissionWithHistory(ctx, a, suppress, time.UnixMilli(1<<63-1))
			}
			return s.ledger.WriteAdmission(ctx, a, nil, suppress)
		})
	}
	if err != nil {
		return false, err
	}
	s.signalFeed() // suppression is already authoritative
	s.blocked = true
	if err := s.at("intent"); err != nil {
		return false, err
	}
	return s.finishDurable(ctx, a)
}

func (s *Service) at(phase string) error {
	if s.checkpoint != nil {
		return s.checkpoint(phase)
	}
	return nil
}

// Once intent is committed, finish even if the originating request leaves.
// The same writer can recover it before handling unrelated live traffic.
func (s *Service) finishDurable(ctx context.Context, a store.AdmissionRecord) (bool, error) {
	if lifecycleKind(nostr.Kind(a.Kind)) {
		// Archives may exceed the short LMDB-only deadline. If a client
		// disconnects, the parked intent remains recoverable by the worker.
		return s.recoverOne(ctx, a)
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.recoverOne(ctx, a)
}

func (s *Service) recoverOne(ctx context.Context, a store.AdmissionRecord) (bool, error) {
	// Re-read while owning the writer: another caller may have finalized.
	a, err := s.ledger.Admission(ctx, a.ID)
	if err != nil || a.Phase != "intent" {
		return false, err
	}
	if s.archiveInFlight[a.Coordinate] {
		return false, errArchiveTransitionPending
	}
	var ev nostr.Event
	if err := json.Unmarshal(a.Raw, &ev); err != nil {
		return false, err
	}
	if ev.ID.Hex() != a.ID {
		return false, errors.New("admission journal ID mismatch")
	}
	if err := nostrverify.ValidateEventIDAndSignature(&ev); err != nil {
		return false, err
	}
	if lifecycleKind(ev.Kind) {
		if err := s.finishLifecycle(ctx, a, ev); err != nil {
			return false, err
		}
	} else if gate := s.lifecycleGate(ctx, ev, false); gate != nil {
		if !errors.Is(gate, ErrRejected) {
			return false, gate
		}
		// A covered intent must never finalize or restore its predecessors.
		if err := s.announcementTransition(a.Kind, func() error { return s.ledger.AbortAdmission(ctx, a.ID, nil) }); err != nil {
			return false, err
		}
		s.signalFeed()
		if s.hasRaw(ev.ID) {
			if err := s.backend.DeleteEvent(ev.ID); err != nil {
				return false, err
			}
		}
		return false, gate
	}
	if !s.hasRaw(ev.ID) {
		if permanent := checkStorageEncoding(ev); permanent != nil {
			// Older builds could journal an unwritable payload. Restore only
			// this intent's predecessors whose original bytes are still present.
			ids, err := s.ledger.AdmissionPredecessors(ctx, a.ID)
			if err != nil {
				return false, err
			}
			var present []string
			for _, rawID := range ids {
				id, err := nostr.IDFromHex(rawID)
				if err != nil {
					return false, err
				}
				if s.hasRaw(id) {
					present = append(present, rawID)
				}
			}
			if err := s.announcementTransition(a.Kind, func() error { return s.ledger.AbortAdmission(ctx, a.ID, present) }); err != nil {
				return false, err
			}
			s.blocked = false
			s.signalFeed()
			return false, permanent
		}
		if ev.Kind.IsRegular() {
			err = s.backend.SaveEvent(ev)
		} else {
			// Expired incumbents were suppressed with the intent. Retire their
			// raw bytes before NIP-01 replacement ordering is evaluated by LMDB.
			_, filter := replacement(ev)
			var retired []nostr.ID
			for previous := range s.backend.QueryEvents(filter, 10) {
				if expired(previous, s.now()) {
					retired = append(retired, previous.ID)
				}
			}
			for _, id := range retired {
				if err := s.backend.DeleteEvent(id); err != nil {
					return false, err
				}
			}
			if len(retired) > 0 {
				if err := s.at("expiry-retired"); err != nil {
					return false, err
				}
			}
			_, err = s.backend.ReplaceEvent(ev)
		}
		if err != nil && !errors.Is(err, eventstore.ErrDupEvent) {
			return false, err
		}
	}
	if err := s.at("lmdb"); err != nil {
		return false, err
	}
	if !s.hasRaw(ev.ID) {
		// LMDB's iterator cannot distinguish a read failure from an absent
		// record. Retain the intent so neither case can finalize visibility.
		return false, errors.New("cannot verify admission bytes in LMDB")
	}
	if a.Kind == int(nostr.KindRepositoryAnnouncement) && a.Disposition == "" && a.Origin != string(historical) {
		delist, err := s.ledger.ArchiveDelistIntent(ctx, a.ID)
		if err != nil {
			return false, err
		}
		if delist {
			a.Disposition = "delisted"
		}
	}
	if s.archiveTransition != nil && a.Kind == int(nostr.KindRepositoryAnnouncement) && a.Origin != string(historical) {
		if err := s.runArchiveTransition(ctx, a, "intent"); err != nil {
			return false, err
		}
	}
	if err := s.announcementTransition(a.Kind, func() error { return s.ledger.FinishAdmission(ctx, a, a.Origin == string(historical)) }); err != nil {
		return false, err
	}
	if lifecycleKind(ev.Kind) {
		s.clearLifecycleArchiveKeys(a.ID)
	}
	s.blocked = false
	s.signalFeed()
	if err := s.at("finalize"); err != nil {
		return false, err
	}
	return a.Origin != string(historical) && a.Disposition != "delisted", nil
}

// Run the durable forge operation without the relay-wide writer. Callers
// that hold placement keep it, and other recoverers cannot finish this
// coordinate's intent while its native transition is in flight.
func (s *Service) runArchiveTransition(ctx context.Context, a store.AdmissionRecord, phase string) error {
	generation, _, err := s.ledger.RepositoryVisibility(ctx, a.Coordinate)
	if err != nil {
		return err
	}
	if generation != a.Generation || s.archiveInFlight[a.Coordinate] {
		return errArchiveTransitionPending
	}
	if s.archiveInFlight == nil {
		s.archiveInFlight = make(map[string]bool)
	}
	s.archiveInFlight[a.Coordinate] = true
	s.writer.Unlock()
	defer func() { delete(s.archiveInFlight, a.Coordinate) }()
	func() {
		defer s.writer.Lock()
		err = s.archiveTransition(ctx, a)
	}()
	if err != nil {
		return fmt.Errorf("%w: %v", errArchiveTransitionPending, err)
	}
	current, err := s.ledger.Admission(ctx, a.ID)
	if err != nil {
		return err
	}
	generation, _, err = s.ledger.RepositoryVisibility(ctx, a.Coordinate)
	if err != nil {
		return err
	}
	if current.Phase != phase || current.Coordinate != a.Coordinate || current.Generation != a.Generation || generation != a.Generation {
		return errArchiveTransitionPending
	}
	var ev nostr.Event
	if err := json.Unmarshal(current.Raw, &ev); err != nil {
		return err
	}
	return s.lifecycleGate(ctx, ev, false)
}

func (s *Service) hasRaw(id nostr.ID) bool {
	for ev := range s.backend.QueryEvents(nostr.Filter{IDs: []nostr.ID{id}, Limit: 1}, 1) {
		if ev.ID == id {
			return true
		}
	}
	return false
}

func (s *Service) Recover(ctx context.Context) error {
	if err := s.prepareLifecycleArchives(ctx); err != nil {
		return err
	}
	s.writer.Lock()
	events, err := s.recoverPending(ctx)
	s.writer.Unlock()
	s.broadcastRecovered(events)
	return err
}

func (s *Service) broadcastRecovered(events []nostr.Event) {
	if s.broadcast != nil {
		for _, ev := range events {
			s.broadcast(ev)
		}
	}
}

func (s *Service) recoverPending(ctx context.Context) ([]nostr.Event, error) {
	intents, err := s.ledger.AdmissionIntents(ctx)
	if err != nil {
		return nil, err
	}
	var recovered []nostr.Event
	for _, a := range intents {
		accepted, err := s.finishDurable(ctx, a)
		if errors.Is(err, ErrRejected) || errors.Is(err, errArchiveTransitionPending) || errors.Is(err, errLifecycleArchivePending) || errors.Is(err, errLifecycleGitPending) {
			continue
		}
		if err != nil {
			return recovered, err
		}
		if accepted {
			var ev nostr.Event
			if err := json.Unmarshal(a.Raw, &ev); err != nil {
				return recovered, err
			}
			recovered = append(recovered, ev)
		}
	}
	s.blocked = false
	return recovered, nil
}

// ImportStored validates legacy LMDB bytes before indexing them. It never
// manufactures feed work from retained history.
func (s *Service) ImportStored(ctx context.Context, classify Policy) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	n, err := s.backend.CountEvents(nostr.Filter{})
	if err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	for ev := range s.backend.QueryEvents(nostr.Filter{}, int(n)) {
		if _, err := s.ledger.Admission(ctx, ev.ID.Hex()); err == nil {
			continue
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if nostrverify.ValidateEventIDAndSignature(&ev) != nil || expired(ev, s.now()) {
			continue
		}
		in := Input{Event: ev, Origin: historical, ReceivedAt: s.now()}
		d, err := classify(ctx, in)
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return fmt.Errorf("classify retained event %s: %w", ev.ID.Hex(), err)
		}
		d.input = in
		// The exact bytes already exist in LMDB; no replacement is necessary.
		if _, err := s.commit(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) Promote(ctx context.Context, broadcast func(nostr.Event)) error {
	held, err := s.ledger.ListPurgatoryEvents(ctx)
	if err != nil {
		return err
	}
	var failures error
	for _, h := range held {
		if s.hydration && h.Kind == int(nostr.KindRepositoryAnnouncement) {
			continue
		}
		if s.now().Sub(h.AcceptedAt) >= purgatory.DefaultTTL {
			s.writer.Lock()
			var err error
			if s.hydration {
				err = s.ledger.ExpireHydrationHold(ctx, h.EventID, h.AcceptedAt.Add(purgatory.DefaultTTL))
			} else {
				err = s.ledger.ExpireAdmissionHold(ctx, h.EventID)
			}
			s.writer.Unlock()
			failures = errors.Join(failures, err)
			continue
		}
		var ev nostr.Event
		if err := json.Unmarshal([]byte(h.EventJSON), &ev); err != nil || ev.ID.Hex() != h.EventID {
			failures = errors.Join(failures, fmt.Errorf("invalid purgatory record %s", h.EventID))
			continue
		}
		accepted, err := s.Submit(ctx, Input{Event: ev, Origin: Promotion, ReceivedAt: h.AcceptedAt})
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if accepted {
			broadcast(ev)
		}
	}
	return failures
}

// ApplyCIStatusWithdrawal is the narrow lifecycle integration seam for an
// existing status. It is not wired by default; W8 owns general deletion,
// preemptive tombstones, history, and wire admission of kind 5.
func (s *Service) ApplyCIStatusWithdrawal(ctx context.Context, deletion nostr.Event) error {
	if deletion.Kind != nostr.KindDeletion || nostrverify.ValidateEventIDAndSignature(&deletion) != nil {
		return rejected("invalid: CI status withdrawal")
	}
	idTag, coordTag := deletion.Tags.Find("e"), deletion.Tags.Find("a")
	if len(idTag) < 2 || len(coordTag) < 2 {
		return rejected("invalid: CI status withdrawal target")
	}
	id, err := nostr.IDFromHex(idTag[1])
	if err != nil {
		return rejected("invalid: CI status withdrawal id")
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	for status := range s.backend.QueryEvents(nostr.Filter{Kinds: []nostr.Kind{wire.RepositoryStatus}, IDs: []nostr.ID{id}}, 1) {
		address := "39844:" + status.PubKey.Hex() + ":" + status.Tags.GetD()
		if status.ID == id && status.PubKey == deletion.PubKey && address == coordTag[1] && status.CreatedAt <= deletion.CreatedAt {
			err := s.ledger.SuppressCIRepositoryStatus(ctx, id.Hex())
			if err == nil {
				s.signalFeed()
			}
			return err
		}
	}
	return rejected("blocked: CI status withdrawal author or target mismatch")
}
