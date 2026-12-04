package relay

import (
	"context"
	"errors"
	"slices"
	"time"

	"fiatjaf.com/nostr"
)

// Frontier stores the upper timestamp of durable retained coverage. While
// history is incomplete, Until is the inclusive lower edge of that coverage,
// whose entire second must be replayed. Since alone does not prove completion.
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

const Overlap = 30 * time.Second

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
	r, err := s.Subscribe(ctx, f)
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

// CatchUp reconciles only the retained side of the connection boundary. The
// caller must open and drain a live REQ before beginning this operation.
func (s *Session) CatchUp(ctx context.Context, base nostr.Filter, cutoff nostr.Timestamp, caps Capabilities, prev Frontier, snapshot Snapshot, process ProcessEvent, save func(context.Context, Frontier) error) error {
	if cutoff <= 0 || !Scoped(base) {
		return errors.New("invalid catch-up scope")
	}
	f := base.Clone()
	f.Until = cutoff
	if base.Until != 0 {
		f.Until = min(base.Until, cutoff)
	}
	anchor := max(prev.Since, cutoff)
	complete := func() error { return save(ctx, Frontier{Since: anchor, HistoryComplete: true}) }
	f.Limit = 0
	f.LimitZero = false
	maxPage := 500
	if caps.Limitation.MaxLimit > 0 {
		maxPage = min(maxPage, caps.Limitation.MaxLimit)
	}
	recent := f
	if prev.Since > 0 {
		recent.Since = max(f.Since, prev.Since-nostr.Timestamp(Overlap/time.Second))
	}
	if slices.Contains(caps.NIPs, 77) && snapshot != nil {
		negScope := recent
		if prev.Until != nil {
			negScope = f
		} // reconcile the unfinished older range too
		err := s.reconcile(ctx, negScope, maxPage, snapshot, process)
		if err == nil {
			return complete()
		}
		if !errors.Is(err, errNegIncompatible) || s.Err() != nil || ctx.Err() != nil {
			return err
		}
	}
	if prev.Until == nil || prev.Since == 0 {
		if err := s.pageHistory(ctx, recent, maxPage, anchor, process, save); err != nil {
			return err
		}
		return complete()
	}
	// Bridge the reconnect gap before resuming an older page. Do not publish
	// a newer cursor while the gap is incomplete: that would strand the
	// disconnected interval during another restart.
	if err := s.pageHistory(ctx, recent, maxPage, anchor, process, func(context.Context, Frontier) error { return nil }); err != nil {
		return err
	}
	f.Until = min(f.Until, *prev.Until)
	if f.Until <= 0 {
		return ErrHistoryIncomplete
	}
	if err := s.pageHistory(ctx, f, maxPage, anchor, process, save); err != nil {
		return err
	}
	return complete()
}

func (s *Session) pageHistory(ctx context.Context, f nostr.Filter, maxPage int, anchor nostr.Timestamp, process ProcessEvent, save func(context.Context, Frontier) error) error {
	if f.Since != 0 && f.Since > f.Until {
		return nil
	}
	limit := min(64, maxPage)
	for {
		f.Limit = limit
		events, err := s.readPage(ctx, f, process)
		if err != nil {
			return err
		}
		if len(events) < limit || len(events) >= f.GetTheoreticalLimit() && f.IDs != nil {
			return nil
		}
		oldest := events[0].ts
		for _, ev := range events[1:] {
			oldest = min(oldest, ev.ts)
		}
		ids := make([]nostr.ID, 0, len(events))
		for _, ev := range events {
			if ev.ts == oldest {
				ids = append(ids, ev.id)
			}
		}
		if err = save(ctx, Frontier{Since: anchor, Until: &oldest, BoundaryIDs: ids}); err != nil {
			return err
		}
		if oldest <= 0 {
			return ErrHistoryIncomplete
		} // wire zero means no `until`
		if oldest == f.Until {
			if limit == maxPage {
				return ErrHistoryIncomplete
			}
			limit = min(limit*2, maxPage)
		} else {
			f.Until = oldest // always inclusive; never skip the possibly saturated second
			limit = min(64, maxPage)
		}
	}
}
