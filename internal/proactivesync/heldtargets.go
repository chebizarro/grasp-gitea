package proactivesync

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

// heldTarget is not an acceptedTarget. Only admission may supply one, after
// checking current policy; it cannot contribute relationships or identity.
type heldTarget struct {
	announcement nostr.Event
	finalExpiry  time.Time
}

// Extend already capped accepted scopes without preempting any of them. An
// individual held announcement can only consume existing per-peer/global
// filter and connection capacity. Its own tags do not grant scope to other
// held or accepted announcements.
func addHeldScopes(active map[string]filtersByKey, deferred *scopeDeferral, held []heldTarget, excluded map[string]bool, now time.Time) time.Time {
	var expiry time.Time
	held = slices.Clone(held)
	slices.SortFunc(held, func(a, b heldTarget) int { return cmp.Compare(a.announcement.ID.Hex(), b.announcement.ID.Hex()) })
	for _, target := range held {
		if !target.finalExpiry.After(now) {
			continue
		}
		ev := target.announcement
		if ev.Kind != relay.KindRepositoryAnnouncement || ev.Tags.GetD() == "" {
			continue
		}
		authors := []nostr.PubKey{ev.PubKey}
		peers := map[string]bool{}
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "maintainers":
				for _, raw := range tag[1:] {
					if pk, err := nostr.PubKeyFromHex(raw); err == nil {
						authors = append(authors, pk)
					}
				}
			case "relays":
				for _, raw := range tag[1:] {
					if endpoint, err := relay.NormalizeEndpoint(raw); err == nil && !excluded[endpoint] {
						peers[endpoint] = true
					}
				}
			}
		}
		slices.SortFunc(authors, func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
		authors = slices.Compact(authors)
		for _, endpoint := range slices.Sorted(maps.Keys(peers)) {
			for chunk := range slices.Chunk(authors, filterChunk) {
				f := nostr.Filter{Kinds: []nostr.Kind{relay.KindRepositoryState}, Authors: chunk, Tags: nostr.TagMap{"d": {ev.Tags.GetD()}}}
				hash := fingerprint(f)
				filters := active[endpoint]
				if _, ok := filters[hash]; ok {
					continue
				}
				if len(filters) >= maxActiveFiltersPerPeer || (filters == nil && len(active) >= maxActiveRelayPeers) {
					deferred.add([]string{hash})
					continue
				}
				if filters == nil {
					filters = make(filtersByKey)
					active[endpoint] = filters
				}
				filters[hash] = f
				if expiry.IsZero() || target.finalExpiry.Before(expiry) {
					expiry = target.finalExpiry
				}
			}
		}
	}
	return expiry
}
