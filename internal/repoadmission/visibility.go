package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"iter"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"
)

func expired(ev nostr.Event, now time.Time) bool {
	at := nip40.GetExpiration(ev.Tags)
	return at != -1 && int64(at) <= now.Unix()
}

// Visible is evaluated at each content read or broadcast, and at NEG-OPEN
// for the ID-only negentropy snapshot. W7/W8 may need to disconnect clients
// for immediate ID suppression; pinned khatru.GetConnection exposes no public
// per-connection Close (the socket and cancellation are private).
func (s *Service) Visible(ctx context.Context, ev nostr.Event) (string, bool, error) {
	if expired(ev, s.now()) {
		return "", false, nil
	}
	if lifecycleKind(ev.Kind) {
		if s.lifecycle == nil {
			return "", false, nil
		}
		w, err := s.ledger.LifecycleWindows(ctx, ev.ID.Hex(), ev.PubKey.Hex())
		if errors.Is(err, sql.ErrNoRows) {
			return "", false, nil
		}
		if err != nil || (w.ServedUntil <= s.now().UnixMilli() && (s.lifecycle.Enforcing() || !w.Used)) {
			return "", false, err
		}
	}
	return s.ledger.AdmissionVisibility(ctx, ev.ID.Hex())
}

func (s *Service) walk(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error {
	if f.Search != "" || f.LimitZero {
		return nil
	}
	emitted := 0
	var failure error
	emit := func(ev nostr.Event) bool {
		if !f.Matches(ev) {
			return true
		}
		_, ok, err := s.Visible(ctx, ev)
		if err != nil {
			failure = err
			return false
		}
		if !ok {
			return true
		}
		emitted++
		return visit(ev) && (limit == 0 || emitted < limit)
	}
	if f.IDs != nil {
		seen := make(map[nostr.ID]bool, len(f.IDs))
		for ev := range s.backend.QueryEvents(f, len(f.IDs)) {
			if seen[ev.ID] {
				continue
			}
			seen[ev.ID] = true
			if !emit(ev) {
				break
			}
		}
		return failure
	}
	// Typical REQs use the LMDB query indexes. If hidden candidates fill
	// the raw window, continue with an ordered scan of the visibility index.
	seen := map[nostr.ID]bool{}
	if limit > 0 {
		raw := f
		raw.Limit = 0
		hits := 0
		for ev := range s.backend.QueryEvents(raw, limit) {
			hits++
			seen[ev.ID] = true
			if !emit(ev) {
				return failure
			}
		}
		if hits < limit || len(seen) >= raw.GetTheoreticalLimit() {
			return nil
		}
	}
	err := s.ledger.WalkAdmissionIndex(ctx, func(raw []byte) bool {
		var ev nostr.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			failure = err
			return false
		}
		if seen[ev.ID] || !f.Matches(ev) || expired(ev, s.now()) {
			return true
		}
		for stored := range s.backend.QueryEvents(nostr.Filter{IDs: []nostr.ID{ev.ID}}, 1) {
			if stored.ID == ev.ID {
				return emit(stored)
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	return failure
}

// WalkVisible is the fallible, uncapped local index view for reconciliation.
// Callers may bound their snapshot by returning false from visit.
func (s *Service) WalkVisible(ctx context.Context, f nostr.Filter, visit func(nostr.Event) bool) error {
	return s.walk(ctx, f, 0, visit)
}

// Snapshot is the fallible, bounded view a NIP-77 session reconciles over:
// the same visibility predicate as REQ (lifecycle, blacklist, archive, held
// and NIP-40 expiry), at most limit events, and the read error rather than a
// silently shortened set. The filter's own limit is not applied.
func (s *Service) Snapshot(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error {
	if limit <= 0 {
		return errors.New("snapshot requires a positive bound")
	}
	f.Limit = 0
	if err := s.walk(ctx, f, limit, visit); err != nil {
		return err
	}
	return ctx.Err()
}

func (s *Service) Query(ctx context.Context, f nostr.Filter, maxLimit int) iter.Seq[nostr.Event] {
	if f.Limit > 0 {
		maxLimit = min(f.Limit, maxLimit)
	}
	return func(yield func(nostr.Event) bool) { _ = s.walk(ctx, f, maxLimit, yield) }
}

func (s *Service) Count(ctx context.Context, f nostr.Filter) (uint32, error) {
	count := func(limit int) (uint32, error) {
		var n uint32
		err := s.walk(ctx, f, limit, func(nostr.Event) bool { n++; return true })
		return n, err
	}
	if f.IDs != nil || f.LimitZero || f.Search != "" {
		return count(0)
	}
	// Use the relay's filter indexes for bounded candidate sets, without
	// treating either the raw count or a client's REQ limit as authoritative.
	// Larger scans use the streaming visibility index to bound memory.
	f.Limit = 0
	candidates, err := s.backend.CountEvents(f)
	if err != nil {
		return 0, err
	}
	const maxIndexedCandidates = 10_000
	if candidates < maxIndexedCandidates {
		n, err := count(int(candidates) + 1)
		if err != nil || n <= candidates {
			return n, err
		}
		// Concurrent admission can grow the candidate set between the scans.
	}
	return count(0)
}
