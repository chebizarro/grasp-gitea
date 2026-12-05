package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// FeedItem binds signed bytes to the coordinate chosen by admission, never
// to a physical Gitea path or to an unverified signer hint.
type FeedItem struct {
	Sequence            int64
	EventID             string
	Disposition         string
	TransitionID        string
	Event               nostr.Event
	Coordinate          nostrauthz.RepositoryCoordinate
	PlacementGeneration int64
	SourceRelay         string
	Visible             bool
	Contributor         bool
}

func (s *Service) signalFeed() {
	s.feedMu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.feedMu.Unlock()
}
func (s *Service) feedWake() <-chan struct{} {
	s.feedMu.Lock()
	defer s.feedMu.Unlock()
	return s.changed
}

// BootstrapConsumer installs a local snapshot and durable replay boundary under
// the admission writer gate. Do not perform network I/O in visit.
func (s *Service) BootstrapConsumer(ctx context.Context, name string, f nostr.Filter, visit func(nostr.Event, string)) error {
	s.writer.Lock()
	defer s.writer.Unlock()
	seq, err := s.ledger.AdmissionFeedHead(ctx)
	if err != nil {
		return err
	}
	if err := s.WalkVisibleCoordinates(ctx, f, visit); err != nil {
		return err
	}
	return s.ledger.AckAdmissionFeed(ctx, name, seq)
}

// DiscoveryOnly reports a visible announcement that must not seed a hosted
// repository's sync coverage.
func (s *Service) DiscoveryOnly(ctx context.Context, coordinate string) (bool, error) {
	disposition, err := s.ledger.ArchiveDisposition(ctx, coordinate)
	return disposition == "maintainer", err
}

// WalkVisibleCoordinates rechecks the current visibility of each indexed event
// without advancing a consumer's durable offset.
func (s *Service) WalkVisibleCoordinates(ctx context.Context, f nostr.Filter, visit func(nostr.Event, string)) error {
	var lookupErr error
	if err := s.WalkVisible(ctx, f, func(ev nostr.Event) bool {
		var coord string
		var visible bool
		coord, visible, lookupErr = s.Visible(ctx, ev)
		if visible {
			visit(ev, coord)
		}
		return lookupErr == nil
	}); err != nil {
		return err
	}
	return lookupErr
}

// SyncPrerequisiteChanges returns a notification closed when admission or
// repository provisioning may have satisfied a pending sync prerequisite.
// Subscribe before evaluating the event or retained page to avoid a lost wake.
func (s *Service) SyncPrerequisiteChanges() <-chan struct{} { return s.feedWake() }

// NotifySyncPrerequisiteChange wakes consumers after a mapping becomes usable
// outside the admission transaction. It does not acknowledge any feed item.
func (s *Service) NotifySyncPrerequisiteChange() { s.signalFeed() }

var errFeedEmpty = errors.New("accepted feed caught up")

func (s *Service) RunConsumer(ctx context.Context, name string, logger *slog.Logger, handle func(context.Context, FeedItem) error) {
	for ctx.Err() == nil {
		wake := s.feedWake() // register interest before checking the durable offset
		err := s.consume(ctx, name, handle)
		if errors.Is(err, errFeedEmpty) {
			select {
			case <-ctx.Done():
			case <-wake:
			}
			continue
		}
		if err != nil && ctx.Err() == nil {
			logger.Warn("accepted-feed consumer failed", "consumer", name, "error", err)
			timer := time.NewTimer(time.Second)
			select {
			case <-ctx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
	}
}

// WithCurrentState runs a local state mutation only for the latest visible,
// still-authorized revision for this canonical coordinate. The callback must
// not perform network I/O and receives current placement, not a persisted path.
func (s *Service) WithCurrentState(ctx context.Context, item FeedItem, apply func(string) error) error {
	if item.Event.Kind != nostr.KindRepositoryState || key(item.Coordinate) == "" {
		return nil
	}
	check := func() error {
		coord, visible, err := s.Visible(ctx, item.Event)
		if err != nil || !visible {
			return err
		}
		if coord != key(item.Coordinate) {
			return errors.New("admitted repository coordinate changed")
		}
		var newer bool
		var candidateErr error
		err = s.ledger.WalkRepositoryState(ctx, coord, func(raw []byte) bool {
			var ev nostr.Event
			if err := json.Unmarshal(raw, &ev); err != nil {
				candidateErr = err
				return false
			}
			if !nostr.IsOlder(item.Event, ev) {
				return false
			}
			if expired(ev, s.now()) {
				return true
			}
			candidate, err := s.policy(ctx, Input{Event: ev, Origin: Sync})
			if err != nil && !errors.Is(err, ErrRejected) {
				candidateErr = err
				return false
			}
			newer = err == nil && key(candidate.Coordinate) == coord
			return !newer
		})
		if err != nil {
			return err
		}
		if candidateErr != nil {
			return candidateErr
		}
		if newer {
			return nil
		}
		d, err := s.evaluate(ctx, Input{Event: item.Event, Origin: Sync})
		if errors.Is(err, ErrRejected) {
			return nil
		}
		if err != nil {
			return err
		}
		if key(d.Coordinate) != coord {
			return errors.New("state no longer authorized for admitted coordinate")
		}
		if d.Held {
			return errors.New("admitted state objects no longer available")
		}
		// Same-coordinate mutation is already fenced by placement. Hold
		// this wire fence too so another coordinate's replacement cannot
		// suppress the state between the final check and Git mutation.
		fence := s.wireFence(item.Event)
		fence.Lock()
		defer fence.Unlock()
		if _, visible, err := s.Visible(ctx, item.Event); err != nil || !visible {
			return err
		}
		return apply(d.RepoPath)
	}
	if s.placement != nil {
		return s.placement(item.Coordinate, check)
	}
	return check()
}

func (s *Service) consume(ctx context.Context, name string, handle func(context.Context, FeedItem) error) error {
	row, err := s.ledger.NextAdmissionFeed(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return errFeedEmpty
	}
	if err != nil {
		return err
	}
	if err := s.handleAdmissionFeed(ctx, row, handle); err != nil {
		return err
	}
	return s.ledger.AckAdmissionFeed(ctx, name, row.Seq)
}

func (s *Service) handleAdmissionFeed(ctx context.Context, row store.AdmissionFeedItem, handle func(context.Context, FeedItem) error) error {
	var err error
	item := FeedItem{Sequence: row.Seq, EventID: row.EventID, TransitionID: row.TransitionID, Disposition: row.Disposition, PlacementGeneration: row.Generation, SourceRelay: row.Source, Visible: row.Visible}
	if row.Coordinate != "" {
		item.Coordinate, err = nostrauthz.ParseRepositoryCoordinate(row.Coordinate)
		if err != nil {
			return err
		}
	}
	if row.Visible && !strings.HasPrefix(row.TransitionID, "restore:") {
		if err := json.Unmarshal(row.Raw, &item.Event); err != nil {
			return err
		}
		_, visible, err := s.Visible(ctx, item.Event)
		if err != nil {
			return err
		}
		if !visible {
			return nil
		}
	}
	if item.Visible && (item.Event.Kind == nostr.KindGitPullRequest || item.Event.Kind == nostr.KindGitPullRequestUpdate) {
		item.Contributor, err = s.ledger.IsContributorAdmission(ctx, item.EventID)
		if err != nil {
			return err
		}
	}
	return handle(ctx, item)
}
