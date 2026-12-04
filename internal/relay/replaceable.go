package relay

import (
	"context"
	"errors"
	"slices"

	"fiatjaf.com/nostr"
)

// LatestReplaceable reads one NIP-01 replaceable slot per kind and author.
// Unlike unbounded history, these REQs have a known maximum result count.
// The caller owns a concurrent live subscription for the same scope.
func (s *Session) LatestReplaceable(ctx context.Context, f nostr.Filter, caps Capabilities, process ProcessEvent) error {
	if len(f.Kinds) == 0 || len(f.Authors) == 0 || len(f.Tags) != 0 {
		return errors.New("invalid replaceable lookup scope")
	}
	limit := 32
	if caps.Limitation.MaxLimit > 0 {
		limit = min(limit, caps.Limitation.MaxLimit)
	}
	for _, kind := range f.Kinds {
		if !kind.IsReplaceable() {
			return errors.New("lookup requires replaceable kinds")
		}
		for authors := range slices.Chunk(f.Authors, limit) {
			slots := make(map[nostr.ID]nostr.PubKey, len(authors))
			page, err := s.readPage(ctx, nostr.Filter{Kinds: []nostr.Kind{kind}, Authors: authors, Limit: len(authors)}, func(ctx context.Context, ev nostr.Event) error {
				slots[ev.ID] = ev.PubKey
				return process(ctx, ev)
			})
			if err != nil {
				return err
			}
			// Batch EOSE doesn't establish anything about missing slots:
			// a peer can silently clamp the requested limit. One exact
			// lookup per missing slot gives it an independent EOSE. A
			// singleton batch is already that lookup.
			if len(authors) > 1 {
				seen := make(map[nostr.PubKey]bool, len(authors))
				for _, retained := range page { // only the final AUTH generation
					seen[slots[retained.id]] = true
				}
				for _, author := range authors {
					if !seen[author] {
						if _, err := s.readPage(ctx, nostr.Filter{Kinds: []nostr.Kind{kind}, Authors: []nostr.PubKey{author}, Limit: 1}, process); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}
