package proactivesync

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

const (
	identityScope   = "identity:"
	historyScope    = "mailbox-history:"
	maxAuthorRelays = 4
)

// MailboxOptions enables a separate GRASP-03 target source on the GRASP-02
// planner. UserIndex and Bootstrap are identity discovery endpoints only.
// DiscoveryOnly leaves private repository-bearing routes to the private
// peer policy rather than trusting arbitrary NIP-65 destinations.
type MailboxOptions struct {
	UserIndex, Bootstrap []string
	DiscoveryOnly        bool
	Ready                func(live, retained bool)
}

func mailboxIndexKind(kind nostr.Kind) bool {
	return kind == repoadmission.KindMailboxRelays || kind == relay.KindRepositoryAnnouncement || repoadmission.IsMailboxThreadCandidate(kind)
}

func mailboxIndexed(ev nostr.Event) bool {
	if !mailboxIndexKind(ev.Kind) {
		return false
	}
	if ev.Kind == repoadmission.KindMailboxRelays || ev.Kind == relay.KindRepositoryAnnouncement {
		return true
	}
	related := false
	repoadmission.MailboxReferences(ev, func(string, bool) { related = true })
	return related
}

type mailboxAuthor struct {
	owned, roots, participates map[string]bool
}

type mailboxThread struct {
	members map[string]bool
}

type mailboxTopology struct {
	authors map[nostr.PubKey]*mailboxAuthor
	threads map[string]mailboxThread
	byRepo  map[string][]string
	lists   map[nostr.PubKey]nostr.Event
}

func (m *mailboxTopology) author(pk nostr.PubKey) *mailboxAuthor {
	if m.authors[pk] == nil {
		m.authors[pk] = &mailboxAuthor{make(map[string]bool), make(map[string]bool), make(map[string]bool)}
	}
	return m.authors[pk]
}

func deriveMailboxTopology(index map[string]acceptedTarget, now time.Time) (mailboxTopology, time.Time) {
	m := mailboxTopology{map[nostr.PubKey]*mailboxAuthor{}, map[string]mailboxThread{}, map[string][]string{}, map[nostr.PubKey]nostr.Event{}}
	repos := make(map[string]bool)
	children := make(map[string][]string)
	roots := make(map[string][]string)
	var expiry time.Time
	for id, item := range index {
		ev := item.event
		if exp := nip40.GetExpiration(ev.Tags); exp != -1 {
			at := time.Unix(int64(exp), 0)
			if !at.After(now) {
				continue
			}
			if expiry.IsZero() || at.Before(expiry) {
				expiry = at
			}
		}
		switch ev.Kind {
		case relay.KindRepositoryAnnouncement:
			coord := (nostrauthz.RepositoryCoordinate{OwnerPubkey: ev.PubKey.Hex(), RepoID: ev.Tags.GetD()}).String()
			if ev.Tags.GetD() == "" {
				continue
			}
			repos[coord] = true
			for _, author := range repoadmission.MailboxRepositoryAuthors(ev) {
				m.author(author).owned[coord] = true
			}
		case repoadmission.KindMailboxRelays:
			if previous, ok := m.lists[ev.PubKey]; !ok || ev.CreatedAt > previous.CreatedAt || ev.CreatedAt == previous.CreatedAt && id < previous.ID.Hex() {
				m.lists[ev.PubKey] = ev
			}
		default:
			repoadmission.MailboxReferences(ev, func(ref string, address bool) {
				if address {
					if _, err := nostrauthz.ParseRepositoryCoordinate(ref); err == nil {
						if repoadmission.IsMailboxRoot(ev.Kind) {
							roots[id] = append(roots[id], ref)
						}
						return
					}
				}
				children[ref] = append(children[ref], id)
			})
		}
	}
	for id, candidates := range roots {
		var active bool
		for _, coord := range candidates {
			if repos[coord] {
				m.byRepo[coord] = append(m.byRepo[coord], id)
				active = true
			}
		}
		if !active {
			continue
		}
		m.author(index[id].event.PubKey).roots[id] = true
		thread := mailboxThread{members: map[string]bool{id: true}}
		pending := []string{id}
		for len(pending) > 0 {
			i := len(pending) - 1
			ev := index[pending[i]].event
			pending = pending[:i]
			if ev.ID.Hex() != id {
				m.author(ev.PubKey).participates[id] = true
			}
			addChildren := func(ref string) {
				for _, child := range children[ref] {
					if !thread.members[child] {
						thread.members[child] = true
						pending = append(pending, child)
					}
				}
			}
			addChildren(ev.ID.Hex())
			if address := mailboxAddress(ev); address != "" {
				addChildren(address)
			}
		}
		m.threads[id] = thread
	}
	return m, expiry
}

func mailboxAddress(ev nostr.Event) string {
	if ev.Kind.IsAddressable() {
		return fmt.Sprintf("%d:%s:%s", ev.Kind, ev.PubKey.Hex(), ev.Tags.GetD())
	}
	return ""
}

type mailboxRelayRoles struct{ read, write, history []string }

func mailboxRelays(list nostr.Event, excluded map[string]bool) mailboxRelayRoles {
	var roles mailboxRelayRoles
	add := func(target *[]string, endpoint string) {
		if len(*target) < maxAuthorRelays && !slices.Contains(*target, endpoint) {
			*target = append(*target, endpoint)
		}
	}
	for _, tag := range list.Tags {
		if len(tag) < 2 || len(tag) > 3 || tag[0] != "r" || len(tag[1]) > 2048 {
			continue
		}
		endpoint, err := relay.NormalizeEndpoint(tag[1])
		if err != nil || excluded[endpoint] {
			continue
		}
		u, _ := url.Parse(endpoint)
		if safefetch.ValidatePublicHost(u.Hostname()) != nil {
			continue
		}
		if len(tag) == 2 || tag[2] == "read" {
			add(&roles.read, endpoint)
		}
		if len(tag) == 2 || tag[2] == "write" {
			add(&roles.write, endpoint)
		}
	}
	roles.history = slices.Clone(roles.write)
	for _, endpoint := range roles.read {
		add(&roles.history, endpoint)
	}
	return roles
}

type mailboxRefs struct{ ids, addresses map[string]bool }

func planMailboxScopes(index map[string]acceptedTarget, options *MailboxOptions, excluded map[string]bool, now time.Time) (map[string]filtersByKey, time.Time, bool) {
	topology, expiry := deriveMailboxTopology(index, now)
	indexPeers := make(map[string]bool)
	for _, raw := range slices.Concat(options.UserIndex, options.Bootstrap) {
		if endpoint, err := relay.NormalizeEndpoint(raw); err == nil && !excluded[endpoint] {
			indexPeers[endpoint] = true
		}
	}
	identity := make(map[string]map[nostr.PubKey]bool)
	live, history := map[string]*mailboxRefs{}, map[string]*mailboxRefs{}
	addMailbox := func(target map[string]*mailboxRefs, endpoint string, roots map[string]bool, repos map[string]bool) {
		if len(roots)+len(repos) == 0 {
			return
		}
		refs := target[endpoint]
		if refs == nil {
			refs = &mailboxRefs{map[string]bool{}, map[string]bool{}}
			target[endpoint] = refs
		}
		addThread := func(root string) {
			if refs.ids[root] {
				return
			}
			for id := range topology.threads[root].members {
				refs.ids[id] = true
				if address := mailboxAddress(index[id].event); address != "" {
					refs.addresses[address] = true
				}
			}
		}
		for root := range roots {
			addThread(root)
		}
		for repo := range repos {
			refs.addresses[repo] = true
			for _, root := range topology.byRepo[repo] {
				addThread(root)
			}
		}
	}
	for author, scopes := range topology.authors {
		roles := mailboxRelays(topology.lists[author], excluded)
		addIdentity := func(endpoint string) {
			if identity[endpoint] == nil {
				identity[endpoint] = make(map[nostr.PubKey]bool)
			}
			identity[endpoint][author] = true
		}
		for endpoint := range indexPeers {
			addIdentity(endpoint)
		}
		for _, endpoint := range roles.write {
			addIdentity(endpoint)
		}
		if options.DiscoveryOnly {
			continue
		}
		for _, endpoint := range roles.read {
			addMailbox(live, endpoint, scopes.roots, nil)
			addMailbox(history, endpoint, nil, scopes.owned)
		}
		for _, endpoint := range roles.history {
			addMailbox(history, endpoint, scopes.participates, nil)
		}
	}
	out := map[string]filtersByKey{}
	add := func(peer, role string, f nostr.Filter) {
		if out[peer] == nil {
			out[peer] = make(filtersByKey)
		}
		out[peer][role+fingerprint(f)] = f
	}
	for peer, authors := range identity {
		keys := slices.SortedFunc(maps.Keys(authors), func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
		for chunk := range slices.Chunk(keys, filterChunk) {
			add(peer, identityScope, nostr.Filter{Kinds: []nostr.Kind{repoadmission.KindMailboxProfile, repoadmission.KindMailboxRelays}, Authors: chunk})
		}
	}
	addRefs := func(peer, role string, refs *mailboxRefs) {
		for _, tag := range []string{"a", "A", "e", "E", "q"} {
			var values []string
			if tag != "e" && tag != "E" {
				values = append(values, slices.Sorted(maps.Keys(refs.addresses))...)
			}
			if tag != "a" && tag != "A" {
				values = append(values, slices.Sorted(maps.Keys(refs.ids))...)
			}
			for len(values) > 0 {
				// Batch ordinary references by bytes as well as count. Keep a
				// long address exact and isolate it from the rest of its batch.
				n, bytes := 0, 0
				for n < min(len(values), filterChunk) {
					encoded, _ := json.Marshal(values[n])
					if n > 0 && bytes+len(encoded)+1 > 8<<10 {
						break
					}
					bytes += len(encoded) + 1
					n++
				}
				add(peer, role, nostr.Filter{Tags: nostr.TagMap{tag: values[:n]}})
				values = values[n:]
			}
		}
	}
	for peer, refs := range live {
		addRefs(peer, "", refs)
	}
	for peer, refs := range history {
		addRefs(peer, historyScope, refs)
	}
	return out, expiry, len(indexPeers) > 0 && !options.DiscoveryOnly
}

// GRASP-03 must not evict existing repository or held-state scopes. Carry
// the exact admitted coverage separately so GRASP-02 readiness is unchanged.
func addMailboxScopes(active, targets map[string]filtersByKey) (map[string]filtersByKey, scopeDeferral) {
	coverage := make(map[string]filtersByKey)
	var deferred scopeDeferral
	for _, peer := range slices.Sorted(maps.Keys(targets)) {
		for _, key := range slices.Sorted(maps.Keys(targets[peer])) {
			f := targets[peer][key]
			filters := active[peer]
			if liveKey := strings.TrimPrefix(key, historyScope); liveKey != key {
				if _, ok := targets[peer][liveKey]; ok {
					continue // the live scope already covers the same history
				}
				if _, ok := filters[liveKey]; ok {
					key = liveKey
				}
			}
			if _, present := filters[key]; !present {
				if len(filters) >= maxActiveFiltersPerPeer || filters == nil && len(active) >= maxActiveRelayPeers {
					deferred.add([]string{key})
					continue
				}
				if filters == nil {
					filters = make(filtersByKey)
					active[peer] = filters
				}
				filters[key] = f
			}
			if coverage[peer] == nil {
				coverage[peer] = make(filtersByKey)
			}
			coverage[peer][key] = f
		}
	}
	return coverage, deferred
}
