package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const lifecycleRevivalOrigin = "lifecycle-revival"
const lifecycleRelistOrigin = "lifecycle-relist"

type rollbackAuthorityKey struct{}

func idOnlyAnnouncementDeletion(req repolifecycle.Request, request, target nostr.Event) bool {
	return request.Kind == repolifecycle.KindDeletion && target.Kind == nostr.KindRepositoryAnnouncement && slices.Contains(req.IDs, target.ID) && !(target.CreatedAt <= request.CreatedAt && slices.Contains(req.Addresses, repolifecycle.WireAddress(target)))
}

func (s *Service) announcementPredecessor(ctx context.Context, c string, target nostr.Event, req repolifecycle.Request, request nostr.Event) (store.AdmissionRecord, nostr.Event, error) {
	var none store.AdmissionRecord
	rows, err := s.ledger.LifecycleHistory(ctx, c, int(nostr.KindRepositoryAnnouncement), s.now(), 128)
	if err != nil {
		return none, nostr.Event{}, err
	}
	states, err := s.ledger.HydrationRecords(ctx, c)
	if err != nil {
		return none, nostr.Event{}, err
	}
	for _, row := range rows {
		var prior nostr.Event
		if err := json.Unmarshal(row.Raw, &prior); err != nil {
			return none, nostr.Event{}, err
		}
		if prior.ID.Hex() != row.ID || prior.PubKey != target.PubKey || !nostr.IsOlder(prior, target) || nostrverify.ValidateEventIDAndSignature(&prior) != nil || expired(prior, s.now()) {
			continue
		}
		if slices.Contains(req.IDs, prior.ID) || (prior.CreatedAt <= request.CreatedAt && slices.Contains(req.Addresses, repolifecycle.WireAddress(prior))) {
			continue
		}
		if err := s.lifecycleGate(ctx, prior, false); errors.Is(err, ErrRejected) {
			continue
		} else if err != nil {
			return none, nostr.Event{}, err
		}
		proof := context.WithValue(ctx, rollbackAuthorityKey{}, prior)
		d, err := s.policy(proof, Input{Event: prior, Origin: Promotion})
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return none, nostr.Event{}, err
		}
		if key(d.Coordinate) != c || d.Disposition == "delisted" || len(d.ArchiveSources) != 0 {
			continue
		}
		authorized := true
		for _, state := range states {
			if state.Kind != int(nostr.KindRepositoryState) || state.Phase != "active" {
				continue
			}
			var ev nostr.Event
			if err := json.Unmarshal(state.Raw, &ev); err != nil {
				return none, nostr.Event{}, err
			}
			decision, err := s.policy(proof, Input{Event: ev, Origin: Promotion})
			if errors.Is(err, ErrRejected) || (!nostrverifyEventOK(ev)) {
				authorized = false
				break
			}
			if err != nil {
				return none, nostr.Event{}, err
			}
			if key(decision.Coordinate) != c {
				authorized = false
				break
			}
		}
		if authorized {
			row.Disposition = d.Disposition
			return row, prior, nil
		}
	}
	return none, nostr.Event{}, nil
}

func nostrverifyEventOK(ev nostr.Event) bool {
	return nostrverify.ValidateEventIDAndSignature(&ev) == nil
}

func (s *Service) finishAnnouncementRollback(ctx context.Context, request nostr.Event, target store.LifecycleHeldRecord) error {
	var removed nostr.Event
	if err := json.Unmarshal(target.Raw, &removed); err != nil {
		return err
	}
	req, err := s.lifecycle.Parse(request)
	if err != nil {
		return err
	}
	row, prior, err := s.announcementPredecessor(ctx, target.Coordinate, removed, req, request)
	if err != nil {
		return err
	}
	if row.ID == "" {
		return fmt.Errorf("%w: viable announcement predecessor changed", errLifecycleGitPending)
	}
	if !s.hasRaw(prior.ID) {
		if _, err := s.backend.ReplaceEvent(prior); err != nil && !errors.Is(err, eventstore.ErrDupEvent) {
			return err
		}
	}
	if !s.hasRaw(prior.ID) {
		return errors.New("announcement predecessor not installed")
	}
	if err := s.at("lifecycle-announcement-lmdb"); err != nil {
		return err
	}
	return s.announcementTransition(int(prior.Kind), func() error {
		return s.ledger.RestoreLifecycleAnnouncement(ctx, request.ID.Hex(), row, s.now().UnixMilli())
	})
}

func (s *Service) installRetainedState(ctx context.Context, requestID, ownerID string, row store.AdmissionRecord, ev nostr.Event) error {
	// Revival must not evict a different placement's visible wire revision.
	// Ordinary admission owns cross-placement replacement; a parked view
	// needs a separate, unambiguous signed revision before it can reopen.
	_, filter := replacement(ev)
	var foreign bool
	if err := s.lifecycleRaw(filter, func(incumbent nostr.Event) error {
		if incumbent.ID == ev.ID {
			return nil
		}
		prior, err := s.ledger.Admission(ctx, incumbent.ID.Hex())
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		foreign = foreign || (prior.Phase == "active" && prior.Coordinate != row.Coordinate)
		return nil
	}); err != nil {
		return err
	}
	if foreign {
		return rejected("parked state wire address is occupied by another repository")
	}
	if err := s.checkLifecycleArchiveRelist(ctx, ownerID); err != nil {
		return err
	}
	gen, _, err := s.ledger.RepositoryVisibility(ctx, row.Coordinate)
	if err != nil {
		return err
	}
	enteredFinalize := false
	err = s.lifecycleRollback(ctx, row.Coordinate, ev, func() error {
		enteredFinalize = true
		if err := s.at("lifecycle-rollback-git"); err != nil {
			return err
		}
		if !s.hasRaw(ev.ID) {
			if _, err := s.backend.ReplaceEvent(ev); err != nil && !errors.Is(err, eventstore.ErrDupEvent) {
				return err
			}
		}
		if !s.hasRaw(ev.ID) {
			return errors.New("rollback signed state did not reach the relay store")
		}
		owner, err := s.ledger.Admission(ctx, ownerID)
		if err != nil {
			return err
		}
		if owner.Phase == "held" && owner.Origin == lifecycleRelistOrigin {
			var announcement nostr.Event
			if err := json.Unmarshal(owner.Raw, &announcement); err != nil {
				return err
			}
			if announcement.ID.Hex() != ownerID {
				return errors.New("relisting event ID disagrees with journal")
			}
			if s.archiveTransition != nil {
				if err := s.archiveTransition(ctx, owner); err != nil {
					return err
				}
			}
			if !s.hasRaw(announcement.ID) {
				if _, err := s.backend.ReplaceEvent(announcement); err != nil && !errors.Is(err, eventstore.ErrDupEvent) {
					return err
				}
			}
			if !s.hasRaw(announcement.ID) {
				return errors.New("relisting announcement did not reach the relay store")
			}
		}
		if err := s.at("lifecycle-rollback-lmdb"); err != nil {
			return err
		}
		if err := s.announcementTransition(int(nostr.KindRepositoryAnnouncement), func() error {
			return s.ledger.RestoreLifecycleState(ctx, requestID, ownerID, row, gen, s.now().UnixMilli())
		}); err != nil {
			return err
		}
		s.signalFeed()
		return nil
	})
	if err != nil && !enteredFinalize && !errors.Is(err, repolifecycle.ErrIncompleteState) {
		if s.lifecycleArchiveError != nil {
			s.lifecycleArchiveError(err)
		}
		return fmt.Errorf("%w: %w", errLifecycleGitPending, err)
	}
	return err
}

func (s *Service) lifecycleRelistDemand(ctx context.Context, a store.AdmissionRecord) (GitDemand, error) {
	h, ev, err := s.CurrentHeldAnnouncement(ctx, a.ID)
	if err != nil {
		return GitDemand{}, err
	}
	d, err := s.policy(ctx, Input{Event: ev, Origin: Promotion})
	if err != nil {
		return GitDemand{}, err
	}
	if key(d.Coordinate) != a.Coordinate || d.Disposition != a.Disposition || len(d.ArchiveSources) == 0 {
		return GitDemand{}, rejected("parked announcement requires an authorized state before Git revival")
	}
	return GitDemand{ArchiveSources: d.ArchiveSources, Disposition: d.Disposition, Event: ev, Coordinate: d.Coordinate, RepoPath: d.RepoPath, Generation: a.Generation, Held: true, Origin: Sync, ReceivedAt: time.UnixMilli(h.Received)}, nil
}

func (s *Service) checkLifecycleArchiveRelist(ctx context.Context, ownerID string) error {
	owner, err := s.ledger.Admission(ctx, ownerID)
	if err != nil || owner.Phase != "held" || owner.Origin != lifecycleRelistOrigin {
		return err
	}
	_, ev, err := s.CurrentHeldAnnouncement(ctx, ownerID)
	if err != nil {
		return err
	}
	d, err := s.policy(ctx, Input{Event: ev, Origin: Promotion})
	if err != nil {
		return err
	}
	if d.Disposition != owner.Disposition {
		return rejected("relisting disposition changed before revival")
	}
	if len(d.ArchiveSources) != 0 && !HasArchiveProof(ctx, s.HydrationStage(ev.ID), d.ArchiveSources) {
		return repolifecycle.ErrIncompleteState
	}
	return nil
}

func (s *Service) lifecycleGitDemand(ctx context.Context, a store.AdmissionRecord) (GitDemand, string, error) {
	var out GitDemand
	if s.lifecycle == nil || s.lifecycleRollback == nil || a.Phase != "held" || a.Kind != int(nostr.KindRepositoryState) || a.Origin != lifecycleRevivalOrigin {
		return out, "", rejected("not a held lifecycle state")
	}
	received := time.UnixMilli(a.Received)
	if !received.Add(purgatory.DefaultTTL).After(s.now()) {
		return out, "", rejected("lifecycle hold expired")
	}
	owner, err := s.ledger.LifecycleRevivalAnnouncement(ctx, a.Coordinate, s.now().UnixMilli())
	if errors.Is(err, sql.ErrNoRows) {
		return out, "", rejected("lifecycle announcement no longer admitted")
	}
	if err != nil {
		return out, "", err
	}
	var ev, ann nostr.Event
	if err := json.Unmarshal(owner.Raw, &ann); err != nil {
		return out, "", err
	}
	if err := json.Unmarshal(a.Raw, &ev); err != nil {
		return out, "", err
	}
	for _, signed := range []nostr.Event{ev, ann} {
		if nostrverify.ValidateEventIDAndSignature(&signed) != nil || expired(signed, s.now()) {
			return out, "", rejected("invalid revival proof")
		}
		if err := s.lifecycleGate(ctx, signed, false); err != nil {
			return out, "", err
		}
	}
	if owner.Phase == "held" && ev.CreatedAt < ann.CreatedAt {
		return out, "", rejected("state predates relisting announcement")
	}
	if ev.ID.Hex() != a.ID || ann.ID.Hex() != owner.ID {
		return out, "", errors.New("lifecycle proof ID disagrees with journal")
	}
	proof := context.WithValue(ctx, rollbackAuthorityKey{}, ann)
	listing, err := s.policy(proof, Input{Event: ann, Origin: Promotion})
	if err != nil {
		return out, "", err
	}
	if key(listing.Coordinate) != a.Coordinate || listing.Disposition == "delisted" {
		return out, "", rejected("no current announcement path for revival")
	}
	d, err := s.policy(proof, Input{Event: ev, Origin: Promotion})
	if err != nil {
		return out, "", err
	}
	if key(d.Coordinate) != a.Coordinate {
		return out, "", rejected("revival coordinate changed")
	}
	gen, visible, err := s.ledger.RepositoryVisibility(ctx, a.Coordinate)
	if err != nil {
		return out, "", err
	}
	if visible || gen != a.Generation {
		return out, "", rejected("parked repository generation changed")
	}
	var sources []string
	for _, tag := range ann.Tags {
		if len(tag) > 1 && tag[0] == "clone" {
			sources = append(sources, tag[1:]...)
		}
	}
	return GitDemand{Event: ev, Coordinate: d.Coordinate, RepoPath: d.RepoPath, Generation: gen, Held: true, Origin: Sync, ReceivedAt: received, SourceRelay: a.Source, LifecycleSources: sources}, owner.ID, nil
}

func (s *Service) stageLifecycleRelist(ctx context.Context, in Input) (bool, error) {
	if s.lifecycle == nil || !s.lifecycle.Enforcing() || in.Event.Kind != nostr.KindRepositoryAnnouncement {
		return false, nil
	}
	ev := in.Event
	coord := coordinate(ev.PubKey, ev.Tags.GetD()).String()
	parked, err := s.ledger.IsCoordinateParked(ctx, coord)
	if err != nil || !parked {
		return false, err
	}
	if err := validateHydrationAnnouncement(ev); err != nil {
		return true, err
	}
	if err := checkStorageEncoding(ev); err != nil {
		return true, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return true, err
	}
	if len(raw) > 512*1024 {
		return true, rejected("invalid: event too large")
	}
	var copy nostr.Event
	if err := json.Unmarshal(raw, &copy); err != nil {
		return true, err
	}
	in.Event = copy
	s.writer.Lock()
	defer s.writer.Unlock()
	cutoff, err := s.ledger.LifecycleRevivalCutoff(ctx, coord)
	if err != nil || !cutoff.Valid {
		return false, err
	}
	if int64(ev.CreatedAt) <= cutoff.Int64 {
		return true, rejected("stale relisting announcement")
	}
	if _, err := s.ledger.Admission(ctx, ev.ID.Hex()); err == nil {
		return true, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return true, err
	}
	if err := s.lifecycleGate(ctx, ev, false); err != nil {
		return true, err
	}
	newer, err := s.ledger.AnnouncementSuperseded(ctx, coord, ev.ID.Hex(), int64(ev.CreatedAt))
	if err != nil {
		return true, err
	}
	if newer {
		return true, rejected("repository announcement superseded")
	}
	d, err := s.policy(ctx, in)
	if err != nil {
		return true, err
	}
	if key(d.Coordinate) != coord || d.Disposition == "delisted" {
		return true, rejected("relisting announcement is not currently admissible")
	}
	gen, visible, err := s.ledger.RepositoryVisibility(ctx, coord)
	if err != nil {
		return true, err
	}
	if visible {
		return false, nil
	}
	now := s.now()
	wire, _ := replacement(ev)
	a := store.AdmissionRecord{ID: ev.ID.Hex(), Coordinate: coord, Kind: int(ev.Kind), Created: int64(ev.CreatedAt), Raw: raw, Phase: "held", Disposition: d.Disposition, Generation: gen, Origin: lifecycleRelistOrigin, Received: now.UnixMilli(), Source: in.SourceRelay, Parents: "[]", Replacement: wire}
	hold := store.PurgatoryEvent{Pubkey: ev.PubKey.Hex(), DTag: ev.Tags.GetD(), RepoPath: d.RepoPath, AcceptedAt: now}
	if err := s.ledger.WriteAdmission(ctx, a, &hold, nil, HydrationDue(in.Origin, now)); err != nil {
		return true, err
	}
	s.signalFeed()
	return true, nil
}

// submitNewLifecycleState stages a newer, authorized signed state against a
// surviving parked announcement when no usable predecessor is available.
func (s *Service) submitNewLifecycleState(ctx context.Context, in Input) (handled bool, err error) {
	if s.lifecycle == nil || !s.lifecycle.Enforcing() || in.Event.Kind != nostr.KindRepositoryState {
		return false, nil
	}
	if inertState(in.Event) {
		return false, nil
	}
	coords, err := s.ledger.LifecycleParkedCoordinates(ctx, in.Event.Tags.GetD(), 129)
	if err != nil || len(coords) == 0 {
		return false, err
	}
	if len(coords) > 128 {
		return false, errors.New("lifecycle revival scope exceeds its bound")
	}
	raw, err := json.Marshal(in.Event)
	if err != nil {
		return false, err
	}
	if len(raw) > 512*1024 {
		return true, rejected("invalid: event too large")
	}
	var ev nostr.Event
	if err := json.Unmarshal(raw, &ev); err != nil {
		return true, err
	}
	if err := checkStorageEncoding(ev); err != nil {
		return true, err
	}
	s.writer.Lock()
	defer s.writer.Unlock()
	if _, err := s.ledger.Admission(ctx, ev.ID.Hex()); err == nil {
		return false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err := s.lifecycleGate(ctx, ev, false); err != nil {
		return true, err
	}
	var candidate store.AdmissionRecord
	var demand GitDemand
	for _, coord := range coords {
		cutoff, err := s.ledger.LifecycleRevivalCutoff(ctx, coord)
		if err != nil {
			return true, err
		}
		if !cutoff.Valid || int64(ev.CreatedAt) <= cutoff.Int64 {
			continue
		}
		gen, visible, err := s.ledger.RepositoryVisibility(ctx, coord)
		if err != nil {
			return true, err
		}
		if visible {
			continue
		}
		wire, _ := replacement(ev)
		a := store.AdmissionRecord{ID: ev.ID.Hex(), Coordinate: coord, Kind: int(ev.Kind), Created: int64(ev.CreatedAt), Raw: raw, Phase: "held", Generation: gen, Origin: lifecycleRevivalOrigin, Received: s.now().UnixMilli(), Source: in.SourceRelay, Parents: "[]", Replacement: wire}
		d, _, err := s.lifecycleGitDemand(ctx, a)
		if errors.Is(err, ErrRejected) || errors.Is(err, ErrPrerequisite) {
			continue
		}
		if err != nil {
			return true, err
		}
		if candidate.ID != "" {
			return true, rejected("ambiguous parked repository state")
		}
		candidate, demand = a, d
	}
	if candidate.ID == "" {
		return false, nil
	}
	now := time.UnixMilli(candidate.Received)
	hold := store.PurgatoryEvent{Pubkey: ev.PubKey.Hex(), DTag: ev.Tags.GetD(), RepoPath: demand.RepoPath, RequiredSHAs: purgatory.RequiredSHAs(&ev), AcceptedAt: now}
	if err := s.ledger.WriteAdmission(ctx, candidate, &hold, nil, HydrationDue(in.Origin, now)); err != nil {
		return true, err
	}
	s.signalFeed()
	return true, nil
}

func (s *Service) promoteLifecycleState(ctx context.Context, a store.AdmissionRecord) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	cutoff, err := s.ledger.LifecycleRevivalCutoff(ctx, a.Coordinate)
	if err != nil || !cutoff.Valid {
		return err
	}
	cause := fmt.Sprintf("generation:%s:%d", a.Coordinate, a.Generation)
	demand, ownerID, err := s.lifecycleGitDemand(ctx, a)
	if err != nil {
		return err
	}
	_, filter := replacement(demand.Event)
	var newer bool
	if err := s.lifecycleRaw(filter, func(ev nostr.Event) error {
		if ev.ID != demand.Event.ID && !expired(ev, s.now()) && !nostr.IsOlder(ev, demand.Event) {
			newer = true
		}
		return nil
	}); err != nil {
		return err
	}
	if newer {
		return rejected("lifecycle state has been superseded")
	}
	return s.installRetainedState(ctx, cause, ownerID, a, demand.Event)
}

// PolicyQuery is for in-process admission policy and authority resolution,
// never a relay read. The sole parked announcement in this context can prove
// authority during rollback, without making its content client-visible.
func (s *Service) PolicyQuery(ctx context.Context, f nostr.Filter, limit int) iter.Seq[nostr.Event] {
	return func(yield func(nostr.Event) bool) {
		owner, ok := ctx.Value(rollbackAuthorityKey{}).(nostr.Event)
		if ok && f.Matches(owner) {
			if !yield(owner) {
				return
			}
			if limit == 1 {
				return
			}
			if limit > 1 {
				limit--
			}
		}
		s.Query(ctx, f, limit)(func(ev nostr.Event) bool {
			if ok && ev.Kind == owner.Kind && ev.PubKey == owner.PubKey && ev.Tags.GetD() == owner.Tags.GetD() {
				return true
			}
			return yield(ev)
		})
	}
}

func WithLifecycleRollback(fn func(context.Context, string, nostr.Event, func() error) error) Option {
	return func(s *Service) { s.lifecycleRollback = fn }
}

func (s *Service) rollbackLifecycle(ctx context.Context, request store.AdmissionRecord, held store.LifecycleHeldRecord) error {
	if s.lifecycleRollback == nil {
		return nil
	}
	anchor, err := s.ledger.Admission(ctx, held.ID)
	if err != nil {
		return err
	}
	if anchor.Kind != int(nostr.KindRepositoryState) {
		return nil
	}
	owner, err := s.ledger.LifecycleActiveAnnouncement(ctx, held.Coordinate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var announcement nostr.Event
	if err := json.Unmarshal(owner.Raw, &announcement); err != nil {
		return err
	}
	if nostrverify.ValidateEventIDAndSignature(&announcement) != nil || expired(announcement, s.now()) {
		return nil
	}
	if err := s.lifecycleGate(ctx, announcement, false); errors.Is(err, ErrRejected) {
		return nil
	} else if err != nil {
		return err
	}
	proof := context.WithValue(ctx, rollbackAuthorityKey{}, announcement)
	d, err := s.policy(proof, Input{Event: announcement, Origin: Promotion})
	if errors.Is(err, ErrRejected) {
		return nil
	}
	if err != nil {
		return err
	}
	if key(d.Coordinate) != held.Coordinate || d.Disposition == "delisted" {
		return nil
	}
	rows, err := s.ledger.LifecycleHistory(ctx, held.Coordinate, int(nostr.KindRepositoryState), s.now(), 128)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var ev nostr.Event
		if err := json.Unmarshal(row.Raw, &ev); err != nil {
			return err
		}
		if ev.ID.Hex() != row.ID || nostrverify.ValidateEventIDAndSignature(&ev) != nil || expired(ev, s.now()) {
			continue
		}
		if err := s.lifecycleGate(ctx, ev, false); errors.Is(err, ErrRejected) {
			continue
		} else if err != nil {
			return err
		}
		d, err := s.policy(proof, Input{Event: ev, Origin: Promotion})
		if errors.Is(err, ErrRejected) {
			continue
		}
		if err != nil {
			return err
		}
		if key(d.Coordinate) != held.Coordinate {
			continue
		}
		_, filter := replacement(ev)
		var newer bool
		if err := s.lifecycleRaw(filter, func(incumbent nostr.Event) error {
			if incumbent.ID != ev.ID && !expired(incumbent, s.now()) && !nostr.IsOlder(incumbent, ev) {
				newer = true
			}
			return nil
		}); err != nil {
			return err
		}
		if newer {
			continue
		}
		if err := s.installRetainedState(ctx, request.ID, owner.ID, row, ev); errors.Is(err, ErrRejected) {
			continue
		} else if errors.Is(err, repolifecycle.ErrIncompleteState) {
			err = s.ledger.QueueLifecycleRollback(ctx, row, store.PurgatoryEvent{Pubkey: ev.PubKey.Hex(), DTag: ev.Tags.GetD(), RepoPath: d.RepoPath, RequiredSHAs: purgatory.RequiredSHAs(&ev)}, time.UnixMilli(request.Received))
			if err == nil {
				s.signalFeed()
			}
			return err
		} else {
			return err
		}
	}
	return nil
}
