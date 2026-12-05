package repoadmission

import (
	"context"
	"fmt"
	"iter"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

const (
	KindMailboxProfile nostr.Kind = nostr.KindProfileMetadata
	KindMailboxRelays  nostr.Kind = nostr.KindRelayListMetadata
)

func IsMailboxIdentity(kind nostr.Kind) bool {
	return kind == KindMailboxProfile || kind == KindMailboxRelays
}

func IsMailboxRoot(kind nostr.Kind) bool {
	return kind == relay.KindIssue || kind == relay.KindPatch || kind == relay.KindPROpen
}

func MailboxRepositoryAuthors(announcement nostr.Event) []nostr.PubKey {
	authors := []nostr.PubKey{announcement.PubKey}
	for _, tag := range announcement.Tags {
		if len(tag) > 1 && tag[0] == "maintainers" {
			for _, raw := range tag[1:] {
				if pk, err := nostr.PubKeyFromHex(raw); err == nil {
					authors = append(authors, pk)
				}
			}
		}
	}
	return authors
}

// MailboxReferences splits exact event and address references. q can hold
// either form; don't interpret an address in an e tag or an ID in an a tag.
func MailboxReferences(ev nostr.Event) iter.Seq2[string, bool] {
	return func(visit func(ref string, address bool) bool) {
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "e", "E", "q":
				if id, err := nostr.IDFromHex(tag[1]); err == nil && id.Hex() == tag[1] {
					if !visit(tag[1], false) {
						return
					}
					continue
				}
			}
			switch tag[0] {
			case "a", "A", "q":
				if k, pk, d, ok := parseAddress(tag[1]); ok && tag[1] == fmt.Sprintf("%d:%s:%s", k, pk.Hex(), d) {
					if !visit(tag[1], true) {
						return
					}
				}
			}
		}
	}
}

// WithMailboxRepositoryPolicy binds planning to the same current repository
// policy used by admission. It grants no authority for non-visible events.
func WithMailboxRepositoryPolicy(eligible func(context.Context, nostrauthz.RepositoryCoordinate) bool) Option {
	return func(s *Service) { s.mailboxEligible = eligible }
}

func (s *Service) MailboxRepositoryEligible(ctx context.Context, c nostrauthz.RepositoryCoordinate) bool {
	return s.mailboxEligible != nil && s.mailboxEligible(ctx, c)
}

func (p Rules) MailboxRepositoryEligible(ctx context.Context, c nostrauthz.RepositoryCoordinate) bool {
	if key(c) == "" || p.restrict(c) != nil {
		return false
	}
	if p.Ledger == nil {
		return !p.Config.GRASP05Enabled && !p.Config.GRASP03Enabled
	}
	_, visible, err := p.Ledger.RepositoryVisibility(ctx, c.String())
	return err == nil && visible
}

func (p Rules) admitMailboxIdentity(ctx context.Context, in Input) error {
	if p.WalkVisible == nil {
		return rejected("blocked: proactive identity index unavailable")
	}
	eligible := false
	err := p.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{relay.KindRepositoryAnnouncement}}, func(ev nostr.Event) bool {
		c := coordinate(ev.PubKey, ev.Tags.GetD())
		eligible = p.MailboxRepositoryEligible(ctx, c) && slices.Contains(MailboxRepositoryAuthors(ev), in.Event.PubKey)
		return !eligible
	})
	if err != nil || eligible {
		return err
	}
	// Search only this author's accepted events, and follow exact references
	// toward a visible root. Remember exhausted ancestry across candidates.
	seen := make(map[nostr.ID]bool)
	err = p.WalkVisible(ctx, nostr.Filter{Authors: []nostr.PubKey{in.Event.PubKey}}, func(ev nostr.Event) bool {
		eligible = p.inMailboxThread(ctx, ev, seen)
		return !eligible
	})
	if err != nil || eligible {
		return err
	}
	return rejected("blocked: author is not eligible for proactive identity")
}

func IsMailboxThreadCandidate(kind nostr.Kind) bool {
	return !IsMailboxIdentity(kind) && kind != relay.KindRepositoryAnnouncement && kind != relay.KindRepositoryState && kind != relay.KindUserGraspList
}

func (p Rules) mailboxAddressParent(ctx context.Context, ref string) (nostr.Event, bool) {
	if k, pk, d, ok := parseAddress(ref); ok && IsMailboxThreadCandidate(k) && p.Query != nil {
		for parent := range p.Query(ctx, nostr.Filter{Kinds: []nostr.Kind{k}, Authors: []nostr.PubKey{pk}, Tags: nostr.TagMap{"d": {d}}}, 1) {
			if parent.Kind == k && parent.PubKey == pk && parent.Tags.GetD() == d && ref == fmt.Sprintf("%d:%s:%s", k, pk.Hex(), d) {
				return parent, true
			}
		}
	}
	return nostr.Event{}, false
}

func (p Rules) inMailboxThread(ctx context.Context, event nostr.Event, seen map[nostr.ID]bool) bool {
	if p.Query == nil {
		return false
	}
	pending := []nostr.Event{event}
	for len(pending) > 0 && ctx.Err() == nil {
		ev := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[ev.ID] || !IsMailboxThreadCandidate(ev.Kind) {
			continue
		}
		seen[ev.ID] = true
		root := false
		for ref, address := range MailboxReferences(ev) {
			if address {
				if c, err := nostrauthz.ParseRepositoryCoordinate(ref); err == nil {
					root = root || IsMailboxRoot(ev.Kind) && p.MailboxRepositoryEligible(ctx, c) && p.visibleAnnouncement(ctx, c)
					continue
				}
				if parent, ok := p.mailboxAddressParent(ctx, ref); ok && !seen[parent.ID] {
					pending = append(pending, parent)
				}
				continue
			}
			id, _ := nostr.IDFromHex(ref)
			if !seen[id] {
				for parent := range p.Query(ctx, nostr.Filter{IDs: []nostr.ID{id}}, 1) {
					if parent.ID == id {
						pending = append(pending, parent)
					}
				}
			}
		}
		if root {
			return true
		}
	}
	return false
}
