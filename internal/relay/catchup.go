package relay

import (
	"context"
	"errors"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
)

// Frontier reports the retained pass result. Until and BoundaryIDs record an
// inclusive unresolved boundary, not a recovery floor. Since is retained for
// the persisted schema, but is not a relay delivery watermark.
type Frontier struct {
	Since           nostr.Timestamp
	Until           *nostr.Timestamp
	BoundaryIDs     []nostr.ID
	HistoryComplete bool
}

type FrontierStore interface {
	LoadRelayFrontier(context.Context, string, string) (Frontier, error)
	SaveRelayFrontier(context.Context, string, string, Frontier) error
}

type ProcessEvent func(context.Context, nostr.Event) error

type Snapshot func(context.Context, nostr.Filter, func(nostr.Event) bool) error

// ErrEventDeferred means the event was not durably handled because an
// admission prerequisite is missing. A pass may collect its older parents but
// must not commit coverage over it.
var ErrEventDeferred = errors.New("relay event has a missing admission prerequisite")

var ErrHistoryIncomplete = errors.New("relay history incomplete at inclusive timestamp boundary")

type retainedID struct {
	id nostr.ID
	ts nostr.Timestamp
}

// readPage processes signed bytes as they arrive, keeping only bounded ID
// evidence. The caller may save a cursor only after EOSE and processing.
func (s *Session) readPage(ctx context.Context, f nostr.Filter, process ProcessEvent) ([]retainedID, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	// Callers have validated the base scope; page filters preserve it.
	r, err := s.subscribe(ctx, f)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	events := make([]retainedID, 0, f.Limit)
	seen := make(map[nostr.ID]struct{}, f.Limit)
	for {
		frame, err := r.Next(ctx)
		if err != nil {
			return nil, err
		}
		switch frame.Type {
		case "EOSE":
			return events, nil
		case "CLOSED":
			if err = r.RetryAuth(ctx, frame.Reason); err != nil {
				return nil, err
			}
			events = events[:0]
			clear(seen)
		case "EVENT":
			if _, ok := seen[frame.Event.ID]; ok {
				continue
			}
			if len(events) >= f.Limit {
				return nil, errors.New("relay exceeded requested page size")
			}
			seen[frame.Event.ID] = struct{}{}
			if err := process(ctx, frame.Event); err != nil {
				return nil, err
			}
			events = append(events, retainedID{frame.Event.ID, frame.Event.CreatedAt})
		default:
			return nil, errors.New("unexpected history response")
		}
	}
}

// CatchUp reconciles the original scope after live registration. Signed times
// order retained pages; neither a receipt clock nor a previous history pass
// can bound the events missed while disconnected or while reauthenticating.
func (s *Session) CatchUp(ctx context.Context, base nostr.Filter, caps Capabilities, snapshot Snapshot, process ProcessEvent, save func(context.Context, Frontier) error) error {
	if !Scoped(base) {
		return errors.New("invalid catch-up scope")
	}
	return s.catchUp(ctx, base, caps, snapshot, process, save)
}

func (s *Session) CatchUpReferences(ctx context.Context, base nostr.Filter, caps Capabilities, snapshot Snapshot, process ProcessEvent, save func(context.Context, Frontier) error) error {
	if !referenceScope(base) {
		return errors.New("invalid mailbox reference scope")
	}
	return s.catchUp(ctx, base, caps, snapshot, process, save)
}

func (s *Session) catchUp(ctx context.Context, base nostr.Filter, caps Capabilities, snapshot Snapshot, process ProcessEvent, save func(context.Context, Frontier) error) error {
	f := base.Clone()
	f.Limit = 0
	f.LimitZero = false
	maxPage := 500
	if caps.Limitation.MaxLimit > 0 {
		maxPage = min(maxPage, caps.Limitation.MaxLimit)
	}
	var unresolved bool
	handle := func(ctx context.Context, ev nostr.Event) error {
		err := process(ctx, ev)
		if errors.Is(err, ErrEventDeferred) {
			unresolved = true
			return nil
		}
		return err
	}
	checkpoint := func(ctx context.Context, frontier Frontier) error {
		if unresolved {
			return nil
		}
		return save(ctx, frontier)
	}
	complete := func() error {
		if unresolved {
			return ErrEventDeferred
		}
		return save(ctx, Frontier{HistoryComplete: true})
	}
	if slices.Contains(caps.NIPs, 77) && snapshot != nil {
		err := s.reconcile(ctx, f, maxPage, snapshot, handle)
		if err == nil {
			return complete()
		}
		if !errors.Is(err, errNegIncompatible) || s.Err() != nil || ctx.Err() != nil {
			return err
		}
	}
	err := s.pageHistory(ctx, f, maxPage, slices.Contains(caps.NIPs, 45), handle, checkpoint)
	if unresolved && (err == nil || errors.Is(err, ErrHistoryIncomplete)) {
		return ErrEventDeferred
	}
	if err != nil {
		return err
	}
	return complete()
}

func (s *Session) pageHistory(ctx context.Context, f nostr.Filter, maxPage int, supportsCount bool, process ProcessEvent, save func(context.Context, Frontier) error) error {
	limit := min(64, maxPage)
	boundary := make(map[nostr.ID]bool)
	for {
		f.Limit = limit
		events, err := s.readPage(ctx, f, process)
		if err != nil {
			return err
		}
		if f.IDs != nil && len(events) == len(f.IDs) {
			return nil
		}
		if len(events) == 0 {
			// An empty short response also needs independent evidence.
			if !supportsCount {
				return ErrHistoryIncomplete
			}
			remaining := f.Clone()
			remaining.Limit = 0
			count, err := s.retainedCount(ctx, remaining)
			if err != nil {
				return err
			}
			if count != 0 {
				return ErrHistoryIncomplete
			}
			return nil
		}
		oldest := events[len(events)-1].ts
		for i := 1; i < len(events); i++ {
			if events[i].ts > events[i-1].ts {
				return ErrHistoryIncomplete
			}
		}
		if oldest != f.Until {
			clear(boundary)
		}
		if len(boundary) < maxPage {
			for _, event := range events {
				if event.ts == oldest && len(boundary) < maxPage {
					boundary[event.id] = true
				}
			}
		}
		ids := make([]nostr.ID, 0, len(boundary))
		for id := range boundary {
			ids = append(ids, id)
		}
		if err = save(ctx, Frontier{Until: &oldest, BoundaryIDs: ids}); err != nil {
			return err
		}
		if oldest <= 0 {
			return ErrHistoryIncomplete
		} // wire zero means no until
		if oldest != f.Until {
			f.Until = oldest // even a short page can have a truncated oldest second
			limit = min(64, maxPage)
			continue
		}
		if limit < maxPage {
			limit = min(limit*2, maxPage)
			continue
		}
		// Another short EOSE at the same second is not proof: relays may clamp.
		// An exact count can establish coverage independently of the page limit.
		if !supportsCount {
			return ErrHistoryIncomplete
		}
		second := f.Clone()
		second.Since = oldest
		second.Limit = 0
		count, err := s.retainedCount(ctx, second)
		if err != nil {
			return err
		}
		if count != uint64(len(events)) {
			return ErrHistoryIncomplete
		}
		if f.Since == oldest {
			return nil
		}
		if oldest == 1 {
			return ErrHistoryIncomplete
		} // cannot express an upper bound of zero

		f.Until = oldest - 1
		clear(boundary)
		limit = min(64, maxPage)
	}
}

// retainedCount supplies independent exact evidence at a stalled second.
// Absence, approximate counts, and rejection do not prove exhaustion.
func (s *Session) retainedCount(ctx context.Context, f nostr.Filter) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	id, ch, remove, err := s.register("count", "", 2)
	if err != nil {
		return 0, err
	}
	defer remove()
	if err = s.write(ctx, "COUNT", id, f); err != nil {
		return 0, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		response, err := s.next(ctx, ch)
		if err != nil {
			if s.Err() != nil {
				return 0, s.Err()
			}
			if errors.Is(err, context.Canceled) {
				return 0, err
			}
			return 0, ErrHistoryIncomplete
		}
		if response.Type == "COUNT" {
			return response.count, nil
		}
		if response.Type == "CLOSED" {
			refused := &Refusal{Reason: response.Reason}
			if RateLimited(refused) {
				return 0, refused
			}
			if attempt == 0 && strings.HasPrefix(response.Reason, "auth-required:") {
				if err = s.awaitAuth(ctx); err != nil {
					return 0, err
				}
				if err = s.write(ctx, "COUNT", id, f); err != nil {
					return 0, err
				}
				continue
			}
		}
		return 0, ErrHistoryIncomplete
	}
	return 0, ErrHistoryIncomplete
}
