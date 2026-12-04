package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func WithLifecycle(service *repolifecycle.Service, holding time.Duration) Option {
	return func(s *Service) { s.lifecycle = service; s.lifecycleHolding = holding }
}

func WithLifecycleArchive(fn func(context.Context, store.LifecycleHeldRecord) error) Option {
	return func(s *Service) { s.lifecycleArchive = fn }
}

func (s *Service) LifecycleEnforcing() bool {
	return s.lifecycle != nil && s.lifecycle.Enforcing() && s.lifecycleArchive != nil && s.lifecycleRollback != nil
}

func lifecycleKind(kind nostr.Kind) bool {
	return kind == repolifecycle.KindDeletion || kind == repolifecycle.KindVanish
}

// BroadcastLifecycleTransition delivers newly visible signed events only
// after the durable feed consumer has rechecked visibility.
func (s *Service) BroadcastLifecycleTransition(_ context.Context, item FeedItem) error {
	if s.lifecycle != nil && s.broadcast != nil && item.Visible && (strings.HasPrefix(item.TransitionID, "lifecycle-rollback:") || strings.HasPrefix(item.TransitionID, "lifecycle-request-visible:")) {
		s.broadcast(item.Event)
	}
	return nil
}

func lifecycleCandidate(ev nostr.Event) store.LifecycleCandidate {
	return store.LifecycleCandidate{Author: ev.PubKey.Hex(), ID: ev.ID.Hex(), Address: repolifecycle.WireAddress(ev), Kind: int(ev.Kind), Created: int64(ev.CreatedAt)}
}

func (s *Service) lifecycleGate(ctx context.Context, ev nostr.Event, use bool) error {
	if s.lifecycle == nil || !s.lifecycle.Enforcing() {
		return nil
	}
	candidate := lifecycleCandidate(ev)
	now := s.now().UnixMilli()
	matched, err := s.ledger.LifecycleGate(ctx, candidate, now)
	if err != nil || matched == "" {
		return err
	}
	if use {
		serve, retain := s.lifecycle.Deadlines(true)
		// Restore exact bytes while the request is still unserved; a crash
		// before renewal leaves the copy invisible and safely removable.
		if err := s.restoreLifecycleRequestBytes(ctx, matched); err != nil {
			return err
		}
		id, err := s.ledger.UseLifecycleGate(ctx, candidate, now, store.LifecycleRequestWindows{ServedUntil: serve, RetainUntil: retain})
		if err != nil || id == "" {
			return err
		}
		s.signalFeed()
	}
	return rejected("blocked: lifecycle tombstone")
}

func (s *Service) restoreLifecycleRequestBytes(ctx context.Context, rawID string) error {
	id, err := nostr.IDFromHex(rawID)
	if err != nil {
		return err
	}
	if s.hasRaw(id) {
		return nil
	}
	a, err := s.ledger.Admission(ctx, rawID)
	if err != nil {
		return err
	}
	if a.Phase != "active" {
		return nil
	} // Pending intent will publish its own bytes.
	var ev nostr.Event
	if err := json.Unmarshal(a.Raw, &ev); err != nil {
		return err
	}
	if ev.ID != id || !lifecycleKind(ev.Kind) {
		return errors.New("invalid lifecycle request journal identity")
	}
	if err := nostrverify.ValidateEventIDAndSignature(&ev); err != nil {
		return err
	}
	if err := s.backend.SaveEvent(ev); err != nil && !errors.Is(err, eventstore.ErrDupEvent) {
		return err
	}
	if !s.hasRaw(id) {
		return errors.New("lifecycle request copy not restored")
	}
	return nil
}

type lifecycleArchiveKey struct{ request, path string }

func WithLifecyclePRRetirement(retire func(context.Context, store.LifecycleHeldRecord) error) Option {
	return func(s *Service) { s.lifecyclePRRetire = retire }
}
func lifecycleNeedsPRRetirement(r store.LifecycleHeldRecord) bool {
	return r.Coordinate != "" && (r.Kind == int(nostr.KindGitPullRequest) || r.Kind == int(nostr.KindGitPullRequestUpdate))
}

func (s *Service) clearLifecycleArchiveKeys(id string) {
	s.lifecycleArchived.Range(func(key, value any) bool {
		if key.(lifecycleArchiveKey).request == id {
			s.lifecycleArchived.Delete(key)
		}
		return true
	})
}

var errLifecyclePlanChanged = errors.New("lifecycle graph snapshot changed")
var errLifecycleArchivePending = errors.New("repository lifecycle archive is pending")
var errLifecycleGitPending = errors.New("repository lifecycle Git transition is pending")

func WithLifecycleArchiveError(report func(error)) Option {
	return func(s *Service) { s.lifecycleArchiveError = report }
}

func (s *Service) prepareLifecycleArchives(ctx context.Context) error {
	if s.lifecycle == nil {
		return nil
	}
	intents, err := s.ledger.AdmissionIntents(ctx)
	if err != nil {
		return err
	}
	for _, a := range intents {
		if !lifecycleKind(nostr.Kind(a.Kind)) {
			continue
		}
		if err := s.prepareLifecycleArchive(ctx, a.ID, true); err != nil && s.lifecycleArchiveError != nil {
			s.lifecycleArchiveError(err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

// Slow filesystem work is serialized separately, never under the relay writer.
// A restart rechecks physical artifacts by replaying the idempotent callback.
func (s *Service) prepareLifecycleArchive(ctx context.Context, id string, maintenance bool) error {
	s.lifecycleArchiveMu.Lock()
	defer s.lifecycleArchiveMu.Unlock()
	a, err := s.ledger.Admission(ctx, id)
	if err != nil || a.Phase != "intent" {
		return err
	}
	held, err := s.ledger.LifecycleHeldForRequest(ctx, id)
	if err != nil {
		return err
	}
	for _, target := range held {
		if lifecycleNeedsPRRetirement(target) {
			key := lifecycleArchiveKey{id, "pr:" + target.ID}
			if _, done := s.lifecycleArchived.Load(key); !done {
				if !maintenance {
					return errLifecycleArchivePending
				}
				if s.lifecyclePRRetire == nil {
					return errLifecycleArchivePending
				}
				if err := s.lifecyclePRRetire(ctx, target); err != nil {
					return err
				}
				if err := s.at("lifecycle-pr-ref"); err != nil {
					return err
				}
				s.lifecycleArchived.Store(key, true)
			}
		}
		if target.ArchivePath == "" {
			continue
		}
		if _, ok := s.lifecycleArchived.Load(lifecycleArchiveKey{id, target.ArchivePath}); ok {
			continue
		}
		if s.lifecycleArchive == nil {
			return errLifecycleArchivePending
		}
		if err := s.lifecycleArchive(ctx, target); err != nil {
			return fmt.Errorf("archive lifecycle placement %s: %w", target.Coordinate, err)
		}
		if err := s.at("lifecycle-archive"); err != nil {
			return err
		}
		s.lifecycleArchived.Store(lifecycleArchiveKey{id, target.ArchivePath}, true)
	}
	return nil
}

func (s *Service) submitLifecycle(ctx context.Context, in Input) (bool, error) {
	accepted, err := s.journalLifecycle(ctx, in, true)
	if errors.Is(err, errLifecyclePlanChanged) {
		accepted, err = s.journalLifecycle(ctx, in, false)
	}
	if !errors.Is(err, errLifecycleArchivePending) {
		return accepted, err
	}
	id := in.Event.ID.Hex()
	if err := s.prepareLifecycleArchive(ctx, id, false); err != nil {
		return false, err
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	a, err := s.ledger.Admission(ctx, id)
	if err != nil {
		return false, err
	}
	return s.finishDurable(ctx, a)
}

func (s *Service) journalLifecycle(ctx context.Context, in Input, graph bool) (accepted bool, err error) {
	var recovered []nostr.Event
	defer func() { s.broadcastRecovered(recovered) }()
	d, err := s.Evaluate(ctx, in)
	if err != nil {
		return false, err
	}
	in = d.input
	s.writer.Lock()
	defer s.writer.Unlock()
	if s.blocked {
		recovered, err = s.recoverPending(ctx)
		if err != nil {
			return false, err
		}
	}
	ev := in.Event
	a, err := s.ledger.Admission(ctx, ev.ID.Hex())
	if err == nil {
		if a.Phase == "intent" {
			return s.finishDurable(ctx, a)
		}
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := s.lifecycleGate(ctx, ev, true); err != nil {
		return false, err
	}
	if _, err := s.evaluatePolicy(ctx, in); err != nil {
		return false, err
	}
	req, err := s.lifecycle.Parse(ev)
	if err != nil {
		return false, rejected("invalid: " + err.Error())
	}
	known, eligible, err := s.lifecycleDirect(ctx, ev, req)
	if err != nil {
		return false, err
	}
	direct, err := req.SelectTargets(ev, known)
	if err != nil {
		return false, rejected("invalid: " + err.Error())
	}
	selected := make(map[nostr.ID]bool)
	for _, id := range direct {
		if eligible[id] {
			selected[id] = true
		}
	}
	now := s.now()
	effects := store.LifecycleEffects{HoldingUntil: now.Add(s.lifecycleHolding).UnixMilli()}
	if req.Enforce {
		var seeds []nostr.Event
		for _, target := range known {
			if !selected[target.ID] {
				continue
			}
			if target.Kind == nostr.KindRepositoryAnnouncement || target.Kind == nostr.KindRepositoryState {
				row, err := s.ledger.Admission(ctx, target.ID.Hex())
				if err != nil {
					return false, err
				}
				if (row.Phase == "active" || (row.Phase == "intent" && target.Kind == nostr.KindRepositoryAnnouncement)) && row.Coordinate != "" {
					c, err := nostrauthz.ParseRepositoryCoordinate(row.Coordinate)
					if err != nil {
						return false, err
					}
					// Authority over one's signed event is not authority to park
					// another owner's physical repository or advance its cutoff.
					if c.OwnerPubkey != target.PubKey.Hex() {
						effects.Hold = append(effects.Hold, target.ID.Hex())
						continue
					}
					if row.Phase == "intent" {
						incumbent, err := s.ledger.LifecycleActiveAnnouncement(ctx, row.Coordinate)
						if err != nil && !errors.Is(err, sql.ErrNoRows) {
							return false, err
						}
						if err == nil {
							id, e := nostr.IDFromHex(incumbent.ID)
							if e != nil {
								return false, e
							}
							if !selected[id] {
								effects.Hold = append(effects.Hold, target.ID.Hex())
								continue
							}
						}
					}
					if idOnlyAnnouncementDeletion(req, ev, target) {
						prior, _, err := s.announcementPredecessor(ctx, row.Coordinate, target, req, ev)
						if err != nil {
							return false, err
						}
						if prior.ID != "" {
							effects.Park = append(effects.Park, store.LifecycleParking{Coordinate: row.Coordinate, AnchorID: row.ID, AnnouncementRollback: true})
							effects.Hold = append(effects.Hold, target.ID.Hex())
							continue
						}
					}
					states, err := s.lifecycleStates(ctx, row.Coordinate)
					if err != nil {
						return false, err
					}
					if target.Kind == nostr.KindRepositoryState && slices.ContainsFunc(states, func(state nostr.Event) bool { return !selected[state.ID] && nostr.IsOlder(target, state) }) {
						effects.Hold = append(effects.Hold, target.ID.Hex())
						continue
					}
					for _, state := range states {
						if selected[state.ID] {
							continue
						}
						if target.Kind == nostr.KindRepositoryAnnouncement {
							effects.Hold = append(effects.Hold, state.ID.Hex())
						} else {
							effects.RetainStates = append(effects.RetainStates, state.ID.Hex())
						}
					}
					if s.lifecycleArchive == nil {
						return false, errors.New("repository lifecycle Git transition not available")
					}
					owner, err := nostr.PubKeyFromHex(c.OwnerPubkey)
					if err != nil {
						return false, err
					}
					path, err := repolifecycle.ArchiveRequestPath(owner, c.RepoID, now, ev.ID)
					if err != nil {
						return false, err
					}
					if !slices.ContainsFunc(effects.Park, func(p store.LifecycleParking) bool { return p.Coordinate == row.Coordinate }) {
						effects.Park = append(effects.Park, store.LifecycleParking{Coordinate: row.Coordinate, AnchorID: row.ID, ArchivePath: path})
					}
					if target.Kind == nostr.KindRepositoryAnnouncement {
						seeds = append(seeds, target)
					}
				}
			}
			effects.Hold = append(effects.Hold, target.ID.Hex())
		}
		if len(seeds) > 0 && graph {
			head, err := s.ledger.AdmissionFeedHead(ctx)
			if err != nil {
				return false, err
			}
			budget := 16384
			s.writer.Unlock()
			cascade, graphErr := repolifecycle.AcceptancePaths(ctx, seeds, selected, func(ctx context.Context, ev nostr.Event) ([]nostr.Event, error) {
				return s.lifecycleNeighbors(ctx, ev, &budget)
			})
			s.writer.Lock()
			if err := ctx.Err(); err != nil {
				return false, err
			}
			after, err := s.ledger.AdmissionFeedHead(ctx)
			if err != nil {
				return false, err
			}
			if graphErr != nil || after != head {
				return false, errLifecyclePlanChanged
			}
			if _, err := s.evaluatePolicy(ctx, in); err != nil {
				return false, err
			}
			if err := s.lifecycleGate(ctx, ev, false); err != nil {
				return false, err
			}
			for _, id := range cascade.Orphaned {
				effects.Hold = append(effects.Hold, id.Hex())
			}
			if err := s.lifecycleRehome(ctx, cascade, &effects); err != nil {
				return false, err
			}
		}
	}
	slices.Sort(effects.Hold)
	effects.Hold = slices.Compact(effects.Hold)
	slices.Sort(effects.RetainStates)
	effects.RetainStates = slices.Compact(effects.RetainStates)
	effects.RetainStates = slices.DeleteFunc(effects.RetainStates, func(id string) bool { _, held := slices.BinarySearch(effects.Hold, id); return held })
	var targets []store.LifecycleTarget
	if req.Enforce {
		for _, id := range req.IDs {
			kind := "preemptive"
			if slices.ContainsFunc(known, func(ev nostr.Event) bool { return ev.ID == id }) {
				kind = "event"
			}
			targets = append(targets, store.LifecycleTarget{Type: kind, Value: id.Hex()})
		}
		for _, address := range req.Addresses {
			targets = append(targets, store.LifecycleTarget{Type: "address", Value: address, Cutoff: int64(ev.CreatedAt)})
		}
		if ev.Kind == repolifecycle.KindVanish {
			targets = append(targets, store.LifecycleTarget{Type: "author", Value: ev.PubKey.Hex(), Scope: req.Scope})
		}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	a = store.AdmissionRecord{ID: ev.ID.Hex(), Kind: int(ev.Kind), Created: int64(ev.CreatedAt), Received: now.UnixMilli(), Raw: raw, Origin: string(in.Origin), Source: in.SourceRelay, Parents: "[]"}
	// A disrespector records observed utility without installing any gates.
	used := req.Local && !req.Enforce && len(selected) > 0
	serve, retain := s.lifecycle.Deadlines(used)
	if err := s.at("before-intent"); err != nil {
		return false, err
	}
	if err := s.announcementTransition(int(nostr.KindRepositoryAnnouncement), func() error {
		return s.ledger.WriteLifecycleIntent(ctx, a, ev.PubKey.Hex(), store.LifecycleRequestWindows{ServedUntil: serve, RetainUntil: retain, Used: used}, targets, effects)
	}); err != nil {
		return false, err
	}
	s.signalFeed()
	s.blocked = true
	if err := s.at("intent"); err != nil {
		return false, err
	}
	return s.finishDurable(ctx, a)
}

func WithLifecycleArchiveExpiry(remove func(string) error) Option {
	return func(s *Service) { s.lifecycleRemoveArchive = remove }
}

// ExpireLifecycleRequests is storage maintenance, not a relay query loop.
func (s *Service) ExpireLifecycleRequests(ctx context.Context) error {
	if s.lifecycle == nil {
		return nil
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	unserved, err := s.ledger.UnservedLifecycleRequests(ctx, s.now().UnixMilli(), s.lifecycle.Enforcing(), 128)
	if err != nil {
		return err
	}
	for _, raw := range unserved {
		id, err := nostr.IDFromHex(raw)
		if err != nil {
			return err
		}
		if s.hasRaw(id) {
			if err := s.backend.DeleteEvent(id); err != nil {
				return err
			}
		}
		if err := s.ledger.MarkLifecycleUnserved(ctx, raw); err != nil {
			return err
		}
	}
	held, err := s.ledger.ExpiredLifecycleHolding(ctx, s.now().UnixMilli(), 128)
	if err != nil {
		return err
	}
	for _, target := range held {
		if target.ArchivePath != "" {
			if s.lifecycleRemoveArchive == nil {
				return errors.New("lifecycle archive cleanup unavailable")
			}
			if err := s.lifecycleRemoveArchive(target.ArchivePath); err != nil {
				return err
			}
		}
		if err := s.ledger.ForgetLifecycleHolding(ctx, target); err != nil {
			return err
		}
	}
	ids, err := s.ledger.ExpiredLifecycleRequests(ctx, s.now().UnixMilli(), s.lifecycle.Enforcing(), 128)
	if err != nil {
		return err
	}
	for _, raw := range ids {
		id, err := nostr.IDFromHex(raw)
		if err != nil {
			return err
		}
		if s.hasRaw(id) {
			if err := s.backend.DeleteEvent(id); err != nil {
				return err
			}
		}
		if err := s.ledger.ForgetLifecycleRequest(ctx, raw); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) finishLifecycle(ctx context.Context, a store.AdmissionRecord, ev nostr.Event) error {
	if s.lifecycle == nil {
		return errors.New("cannot recover lifecycle intent with lifecycle disabled")
	}
	held, err := s.ledger.LifecycleHeldForRequest(ctx, ev.ID.Hex())
	if err != nil {
		return err
	}
	for _, target := range held {
		if lifecycleNeedsPRRetirement(target) {
			if _, ok := s.lifecycleArchived.Load(lifecycleArchiveKey{a.ID, "pr:" + target.ID}); !ok {
				return errLifecycleArchivePending
			}
		}
		if target.ArchivePath != "" {
			if _, ok := s.lifecycleArchived.Load(lifecycleArchiveKey{a.ID, target.ArchivePath}); !ok {
				return errLifecycleArchivePending
			}
		}
	}
	for _, target := range held {
		if target.Phase != "holding" {
			continue
		}
		id, err := nostr.IDFromHex(target.ID)
		if err != nil {
			return err
		}
		if s.hasRaw(id) {
			if err := s.backend.DeleteEvent(id); err != nil {
				return fmt.Errorf("retire lifecycle target: %w", err)
			}
		}
	}
	for _, target := range held {
		if strings.HasSuffix(target.Reason, ":announcement-rollback") {
			if err := s.finishAnnouncementRollback(ctx, ev, target); err != nil {
				return err
			}
		}
		if target.ArchivePath != "" {
			if err := s.rollbackLifecycle(ctx, a, target); err != nil {
				return err
			}
		}
	}
	if len(held) > 0 {
		serve, retain := repolifecycle.DeadlinesFrom(time.UnixMilli(a.Received), true)
		if err := s.ledger.MarkLifecycleUsed(ctx, a.ID, ev.PubKey.Hex(), store.LifecycleRequestWindows{ServedUntil: serve, RetainUntil: retain}); err != nil {
			return err
		}
	}
	return s.at("lifecycle-cleanup")
}
