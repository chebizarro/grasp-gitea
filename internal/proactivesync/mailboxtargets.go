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
	identityScope    = "identity:"
	discoveryScope   = "configured-identity:"
	liveMailboxScope = "mailbox-live:"
	historyScope     = "mailbox-history:"
	maxAuthorRelays  = 4

	maxDiscoveryWorkers       = 2
	maxLearnedWorkers         = 7 // one list can occupy at most maxAuthorPeers (6)
	maxDiscoveryPeers         = 4
	maxDiscoveryRoutesPerPeer = 5
	maxLearnedPeers           = 8
	maxLearnedRoutes          = 40
	maxLearnedRoutesPerPeer   = 5
	maxAuthorPeers            = 6
	maxAuthorRoutes           = 20 // also bounds workers attributable to one author's list
	maxMailboxGraphEdges      = 16384
	maxMailboxGraphVisits     = 8192
	maxMailboxThreadVisits    = 512
	maxMailboxAuthorVisits    = 1024
	maxMailboxPlanVisits      = 16384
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
	for range repoadmission.MailboxReferences(ev) {
		return true
	}
	return false
}

type mailboxAuthor struct {
	owned, roots, participates map[string]bool
}

type mailboxThread struct {
	members map[string]bool
}

type mailboxTopology struct {
	authors  map[nostr.PubKey]*mailboxAuthor
	threads  map[string]mailboxThread
	byRepo   map[string][]string
	lists    map[nostr.PubKey]nostr.Event
	deferred bool
}

func (m *mailboxTopology) author(pk nostr.PubKey) *mailboxAuthor {
	if m.authors[pk] == nil {
		m.authors[pk] = &mailboxAuthor{make(map[string]bool), make(map[string]bool), make(map[string]bool)}
	}
	return m.authors[pk]
}

func deriveMailboxTopology(index map[string]acceptedTarget, now time.Time, eligible func(nostrauthz.RepositoryCoordinate) bool) (mailboxTopology, time.Time) {
	m := mailboxTopology{authors: map[nostr.PubKey]*mailboxAuthor{}, threads: map[string]mailboxThread{}, byRepo: map[string][]string{}, lists: map[nostr.PubKey]nostr.Event{}}
	edges := 0
	repos := make(map[string]bool)
	children := make(map[string][]string)
	roots := make(map[string][]string)
	var expiry time.Time
	for _, id := range slices.Sorted(maps.Keys(index)) {
		ev := index[id].event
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
			repo := nostrauthz.RepositoryCoordinate{OwnerPubkey: ev.PubKey.Hex(), RepoID: ev.Tags.GetD()}
			if !eligible(repo) {
				continue
			}
			coord := repo.String()
			repos[coord] = true
			for _, author := range repoadmission.MailboxRepositoryAuthors(ev) {
				m.author(author).owned[coord] = true
			}
		case repoadmission.KindMailboxRelays:
			if previous, ok := m.lists[ev.PubKey]; !ok || ev.CreatedAt > previous.CreatedAt || ev.CreatedAt == previous.CreatedAt && id < previous.ID.Hex() {
				m.lists[ev.PubKey] = ev
			}
		default:
			if edges == maxMailboxGraphEdges {
				m.deferred = true
				continue
			}
			for ref, address := range repoadmission.MailboxReferences(ev) {
				if edges == maxMailboxGraphEdges {
					m.deferred = true
					break
				}
				edges++
				if address {
					if _, err := nostrauthz.ParseRepositoryCoordinate(ref); err == nil {
						if repoadmission.IsMailboxRoot(ev.Kind) {
							roots[id] = append(roots[id], ref)
						}
						continue
					}
				}
				children[ref] = append(children[ref], id)
			}
		}
	}
	visits := 0
	for _, id := range slices.Sorted(maps.Keys(roots)) {
		if visits >= maxMailboxGraphVisits {
			m.deferred = true
			break
		}
		candidates := roots[id]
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
		visits++
		threadVisits := 1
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
					if visits >= maxMailboxGraphVisits || threadVisits >= maxMailboxThreadVisits {
						m.deferred = true
						break
					}
					visits++
					threadVisits++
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

// Build bounded reference sets once per author/role, not once per relay.
func authorMailboxRefs(index map[string]acceptedTarget, topology *mailboxTopology, roots, repos map[string]bool, totalVisits *int) mailboxRefs {
	refs := mailboxRefs{map[string]bool{}, map[string]bool{}}
	visits := 0
	budget := func() bool {
		if visits >= maxMailboxAuthorVisits || *totalVisits >= maxMailboxPlanVisits {
			topology.deferred = true
			return false
		}
		visits++
		*totalVisits = *totalVisits + 1
		return true
	}
	seen := make(map[string]bool)
	addThread := func(root string) bool {
		if !budget() {
			return false
		}
		if seen[root] {
			return true
		}
		seen[root] = true
		for _, id := range slices.Sorted(maps.Keys(topology.threads[root].members)) {
			if !budget() {
				return false
			}
			refs.ids[id] = true
			if address := mailboxAddress(index[id].event); address != "" {
				refs.addresses[address] = true
			}
		}
		return true
	}
	for _, root := range slices.Sorted(maps.Keys(roots)) {
		if !addThread(root) {
			return refs
		}
	}
	for _, repo := range slices.Sorted(maps.Keys(repos)) {
		if !budget() {
			break
		}
		refs.addresses[repo] = true
		for _, root := range topology.byRepo[repo] {
			if !addThread(root) {
				return refs
			}
		}
	}
	return refs
}

func (refs mailboxRefs) filters(yield func(nostr.Filter) bool) {
	for _, tag := range []string{"a", "A", "e", "E", "q"} {
		var values []string
		if tag != "e" && tag != "E" {
			values = append(values, slices.Sorted(maps.Keys(refs.addresses))...)
		}
		if tag != "a" && tag != "A" {
			values = append(values, slices.Sorted(maps.Keys(refs.ids))...)
		}
		for len(values) > 0 {
			n, bytes := 0, 0
			for n < min(len(values), filterChunk) {
				encoded, _ := json.Marshal(values[n])
				if n > 0 && bytes+len(encoded)+1 > 8<<10 {
					break
				}
				bytes += len(encoded) + 1
				n++
			}
			if !yield(nostr.Filter{Tags: nostr.TagMap{tag: values[:n]}}) {
				return
			}
			values = values[n:]
		}
	}
}

func combineMailboxFilters(a, b nostr.Filter) (nostr.Filter, bool) {
	if len(a.Authors) > 0 && len(b.Authors) > 0 {
		a.Authors = slices.Concat(a.Authors, b.Authors)
		slices.SortFunc(a.Authors, func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
		a.Authors = slices.Compact(a.Authors)
		return a, len(a.Authors) <= filterChunk
	}
	for tag, values := range b.Tags {
		if old := a.Tags[tag]; len(old) > 0 {
			merged := slices.Concat(old, values)
			slices.Sort(merged)
			merged = slices.Compact(merged)
			encoded, _ := json.Marshal(merged)
			if len(merged) <= filterChunk && len(encoded) <= 8<<10 {
				a.Tags = nostr.TagMap{tag: merged}
				return a, true
			}
		}
	}
	return nostr.Filter{}, false
}

func planMailboxScopes(index map[string]acceptedTarget, options *MailboxOptions, excluded map[string]bool, now time.Time, eligible func(nostrauthz.RepositoryCoordinate) bool) (map[string]filtersByKey, time.Time, bool) {
	topology, expiry := deriveMailboxTopology(index, now, eligible)
	configured := make(map[string]bool)
	for _, raw := range slices.Concat(options.UserIndex, options.Bootstrap) {
		if endpoint, err := relay.NormalizeEndpoint(raw); err == nil && !excluded[endpoint] && !configured[endpoint] {
			if len(configured) == maxDiscoveryPeers {
				topology.deferred = true
				continue
			}
			configured[endpoint] = true
		}
	}
	out := make(map[string]filtersByKey)
	add := func(peer, key string, f nostr.Filter) {
		if out[peer] == nil {
			out[peer] = make(filtersByKey)
		}
		out[peer][key] = f
	}
	identity := func(authors []nostr.PubKey) nostr.Filter {
		return nostr.Filter{Kinds: []nostr.Kind{repoadmission.KindMailboxProfile, repoadmission.KindMailboxRelays}, Authors: authors}
	}
	authors := slices.SortedFunc(maps.Keys(topology.authors), func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
	limit := maxDiscoveryRoutesPerPeer * filterChunk
	if len(authors) > limit {
		topology.deferred = true
	}
	for endpoint := range configured {
		for chunk := range slices.Chunk(authors[:min(len(authors), limit)], filterChunk) {
			f := identity(chunk)
			add(endpoint, discoveryScope+fingerprint(f), f)
		}
	}
	learned := make(map[string]int)
	totalRoutes, totalVisits := 0, 0
	for _, author := range authors {
		scopes := topology.authors[author]
		roles := mailboxRelays(topology.lists[author], excluded)
		if len(roles.read)+len(roles.write) == 0 {
			continue
		}
		// A single signed list cannot fill the learned pool. Charge even
		// shared routes against the author's worker budget before merging.
		peers := make(map[string]bool)
		routes := 0
		admit := func(endpoint, role string, f nostr.Filter) bool {
			hash := fingerprint(f)
			key := role + hash
			if _, exists := out[endpoint][key]; exists {
				return true
			}
			if role == historyScope {
				if _, live := out[endpoint][liveMailboxScope+hash]; live {
					return true
				}
			}
			if routes >= maxAuthorRoutes || !peers[endpoint] && len(peers) >= maxAuthorPeers {
				topology.deferred = true
				return false
			}
			{
				// Bound each author's contribution before coalescing scopes
				// on a shared relay. Merge only the same role and tag.
				for _, oldKey := range slices.Sorted(maps.Keys(out[endpoint])) {
					if !strings.HasPrefix(oldKey, role) {
						continue
					}
					if merged, ok := combineMailboxFilters(out[endpoint][oldKey], f); ok {
						mergedKey := role + fingerprint(merged)
						delete(out[endpoint], oldKey)
						if _, duplicate := out[endpoint][mergedKey]; duplicate {
							learned[endpoint]--
							totalRoutes--
						}
						add(endpoint, mergedKey, merged)
						peers[endpoint] = true
						routes++
						return true
					}
				}
			}
			if totalRoutes >= maxLearnedRoutes || learned[endpoint] >= maxLearnedRoutesPerPeer || learned[endpoint] == 0 && len(learned) >= maxLearnedPeers {
				topology.deferred = true
				return false
			}
			peers[endpoint] = true
			routes++
			learned[endpoint]++
			totalRoutes++
			add(endpoint, key, f)
			return true
		}
		// Give both discovery and inbox roles a chance before adding history.
		for _, endpoint := range roles.write {
			if !configured[endpoint] {
				admit(endpoint, identityScope, identity([]nostr.PubKey{author}))
			}
		}
		if options.DiscoveryOnly {
			continue
		}
		if totalVisits >= maxMailboxPlanVisits {
			topology.deferred = true
			continue
		}
		var live, owned mailboxRefs
		if len(roles.read) > 0 {
			live = authorMailboxRefs(index, &topology, scopes.roots, nil, &totalVisits)
			owned = authorMailboxRefs(index, &topology, nil, scopes.owned, &totalVisits)
		}
		participates := authorMailboxRefs(index, &topology, scopes.participates, nil, &totalVisits)
		for _, endpoint := range roles.read {
			live.filters(func(f nostr.Filter) bool { return admit(endpoint, liveMailboxScope, f) })
		}
		for _, endpoint := range roles.read {
			owned.filters(func(f nostr.Filter) bool { return admit(endpoint, historyScope, f) })
		}
		for _, endpoint := range roles.history {
			participates.filters(func(f nostr.Filter) bool { return admit(endpoint, historyScope, f) })
		}
	}
	return out, expiry, !topology.deferred && len(configured) > 0 && !options.DiscoveryOnly
}
