package proactivesync

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

const maxActiveRelayPeers = 16
const maxActiveFiltersPerPeer = 16

const plannerConsumer = "relay-subscriptions-v1"
const filterChunk = 32

var anchorKinds = []nostr.Kind{
	relay.KindPatch, relay.KindPROpen, relay.KindPRUpdate, relay.KindIssue, relay.KindStatusOpen,
	relay.KindStatusApplied, relay.KindStatusClosed, relay.KindStatusDraft, relay.KindNIP22Comment, relay.KindNIP32Label,
}

func isPlannerKind(k nostr.Kind) bool {
	return k == relay.KindRepositoryAnnouncement || slices.Contains(anchorKinds, k)
}

type acceptedTarget struct {
	event      nostr.Event
	coordinate string
}
type filtersByKey map[string]nostr.Filter

func fingerprint(filter nostr.Filter) string {
	f := filter.Clone()
	slices.Sort(f.Kinds)
	slices.SortFunc(f.Authors, func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
	// nostr's generated serializer iterates the tag map. Planner filters use
	// exactly one tag key (or none), making this wire representation stable.
	for _, v := range f.Tags {
		slices.Sort(v)
	}
	sum := sha256.Sum256([]byte(f.String()))
	return hex.EncodeToString(sum[:])
}

func planSubscriptions(index map[string]acceptedTarget, excluded map[string]bool, blocked ...func(string) bool) map[string]filtersByKey {
	out := make(map[string]filtersByKey)
	announcements := make(map[string][]nostr.Event)
	threads := make(map[string][]string)
	for id, item := range index {
		if item.coordinate == "" || (len(blocked) != 0 && blocked[0](item.coordinate)) {
			continue
		}
		if item.event.Kind == relay.KindRepositoryAnnouncement {
			announcements[item.coordinate] = append(announcements[item.coordinate], item.event)
		} else {
			threads[item.coordinate] = append(threads[item.coordinate], id)
		}
	}
	type relationships struct {
		addresses, threads []string
		authors            []nostr.PubKey
	}
	relations := make(map[string]*relationships)
	for key, events := range announcements {
		coord, err := nostrauthz.ParseRepositoryCoordinate(key)
		if err != nil {
			continue
		}
		authors, err := nostrstate.Maintainers(events, coord.OwnerPubkey, coord.RepoID)
		if err != nil {
			authors = nil
		}
		keys := []nostr.PubKey{}
		for _, author := range append(authors, coord.OwnerPubkey) {
			if pk, err := nostr.PubKeyFromHex(author); err == nil {
				keys = append(keys, pk)
			}
		}
		slices.SortFunc(keys, func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
		keys = slices.Compact(keys)
		peers := make(map[string]bool)
		for _, ev := range events {
			for _, tag := range ev.Tags {
				if len(tag) > 1 && tag[0] == "relays" {
					for _, raw := range tag[1:] {
						if endpoint, err := relay.NormalizeEndpoint(raw); err == nil && !excluded[endpoint] {
							peers[endpoint] = true
						}
					}
				}
			}
		}
		for endpoint := range peers {
			filters := out[endpoint]
			if filters == nil {
				filters = make(filtersByKey)
				out[endpoint] = filters
			}
			for chunk := range slices.Chunk(keys, filterChunk) {
				f := nostr.Filter{Kinds: []nostr.Kind{relay.KindRepositoryAnnouncement, relay.KindRepositoryState}, Authors: chunk, Tags: nostr.TagMap{"d": {coord.RepoID}}}
				filters[fingerprint(f)] = f
			}
			r := relations[endpoint]
			if r == nil {
				r = &relationships{}
				relations[endpoint] = r
			}
			r.authors = append(r.authors, keys...)
			r.addresses = append(r.addresses, key)
			for _, ev := range events {
				r.addresses = append(r.addresses, (nostrauthz.RepositoryCoordinate{OwnerPubkey: ev.PubKey.Hex(), RepoID: ev.Tags.GetD()}).String())
			}
			r.threads = append(r.threads, threads[key]...)
		}
	}
	for peer, rel := range relations {
		filters := out[peer]
		slices.SortFunc(rel.authors, func(a, b nostr.PubKey) int { return cmp.Compare(a.Hex(), b.Hex()) })
		for authors := range slices.Chunk(slices.Compact(rel.authors), filterChunk) {
			f := nostr.Filter{Kinds: []nostr.Kind{relay.KindUserGraspList}, Authors: authors}
			filters[fingerprint(f)] = f
		}
		add := func(tag string, values []string) {
			values = slices.Clone(values)
			slices.Sort(values)
			for chunk := range slices.Chunk(slices.Compact(values), filterChunk) {
				f := nostr.Filter{Kinds: anchorKinds, Tags: nostr.TagMap{tag: chunk}}
				filters[fingerprint(f)] = f
			}
		}
		for _, tag := range []string{"a", "A"} {
			add(tag, rel.addresses)
		}
		for _, tag := range []string{"e", "E"} {
			add(tag, rel.threads)
		}
		add("q", slices.Concat(rel.addresses, rel.threads))
	}
	return out
}

type plannerClock struct {
	now  func() time.Time
	wait func(context.Context, time.Duration) error
}

func realWait(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type PeerTransport interface {
	Probe(context.Context, string) (relay.Capabilities, error)
	Connect(context.Context, string) (*relay.Session, error)
}

type subscriptionPlanner struct {
	client                    PeerTransport
	admission                 *repoadmission.Service
	store                     relay.FrontierStore
	logger                    *slog.Logger
	clock                     plannerClock
	dialing, history, spacing chan struct{}
	lastStart                 time.Time // protected by spacing
	cacheMu                   sync.Mutex
	accepted                  map[nostr.ID]bool
	ring                      [8192]nostr.ID
	ringNext                  int
	policyChanges             func() <-chan struct{}
	coverage                  plannerCoverage
	mailbox                   *MailboxOptions
	mailboxCoverage           plannerCoverage
	expiryTimer               gitTimer
	overlayLanes              [3]overlayLane
}

// RunSubscriptions owns the parity transport. It is independent of the
// legacy Git scheduler, and must be joined before closing the admission store.
func (s *Service) RunSubscriptions(ctx context.Context, client *relay.Client, admission *repoadmission.Service, store relay.FrontierStore, self ...string) error {
	return s.RunSubscriptionsWithPolicy(ctx, client, admission, store, nil, nil, self...)
}

func (s *Service) RunSubscriptionsWithPolicy(ctx context.Context, client *relay.Client, admission *repoadmission.Service, store relay.FrontierStore, policyChanges func() <-chan struct{}, ready func(bool, bool), self ...string) error {
	return s.RunSubscriptionsWithMailbox(ctx, client, admission, store, policyChanges, ready, nil, self...)
}

func (s *Service) RunSubscriptionsWithMailbox(ctx context.Context, client PeerTransport, admission *repoadmission.Service, store relay.FrontierStore, policyChanges func() <-chan struct{}, ready func(bool, bool), mailbox *MailboxOptions, self ...string) error {
	p := &subscriptionPlanner{client: client, admission: admission, store: store, logger: s.logger, clock: plannerClock{time.Now, realWait}, dialing: make(chan struct{}, 8), history: make(chan struct{}, 8), spacing: make(chan struct{}, 1), accepted: make(map[nostr.ID]bool), mailbox: mailbox}
	p.policyChanges, p.coverage.report = policyChanges, ready
	if mailbox != nil {
		p.mailboxCoverage.report = mailbox.Ready
	}
	return p.run(ctx, self)
}

func (p *subscriptionPlanner) excludeDiscoveryOnly(ctx context.Context, snapshots ...map[string]acceptedTarget) error {
	seen := make(map[string]bool)
	for _, snapshot := range snapshots {
		for id, target := range snapshot {
			if target.coordinate == "" {
				continue
			}
			discovery, ok := seen[target.coordinate]
			if !ok {
				var err error
				discovery, err = p.admission.DiscoveryOnly(ctx, target.coordinate)
				if err != nil {
					return err
				}
				seen[target.coordinate] = discovery
			}
			if discovery {
				delete(snapshot, id)
			}
		}
	}
	return nil
}

func (p *subscriptionPlanner) run(ctx context.Context, self []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if p.mailbox != nil {
		p.overlayLanes[discoveryRoute] = newOverlayLane(maxDiscoveryWorkers)
		p.overlayLanes[learnedRoute] = newOverlayLane(maxLearnedWorkers)
	}
	excluded := make(map[string]bool)
	for _, raw := range self {
		if url, err := relay.NormalizeEndpoint(raw); err == nil {
			excluded[url] = true
		}
	}
	index := make(map[string]acceptedTarget)
	var archivePolicyChange <-chan struct{}
	if p.policyChanges != nil && p.admission.ArchiveAccessEnabled() {
		archivePolicyChange = p.policyChanges()
	}
	var mu sync.Mutex
	kinds := append(slices.Clone(anchorKinds), relay.KindRepositoryAnnouncement)
	mailboxIndex := make(map[string]acceptedTarget)
	if p.mailbox != nil {
		kinds = nil // descendants may be any accepted reference-bearing kind
	}
	track := func(ev nostr.Event, coord string) {
		if isPlannerKind(ev.Kind) {
			index[ev.ID.Hex()] = acceptedTarget{ev, coord}
		}
		if p.mailbox != nil && mailboxIndexed(ev) {
			ev.Content = "" // topology needs only signed identity, time and tags
			mailboxIndex[ev.ID.Hex()] = acceptedTarget{ev, coord}
		}
	}
	if err := p.admission.BootstrapConsumer(ctx, plannerConsumer, nostr.Filter{Kinds: kinds}, track); err != nil {
		return err
	}
	changes := make(chan struct{}, 1)
	feedDone := make(chan struct{})
	go func() {
		defer close(feedDone)
		p.admission.RunConsumer(ctx, plannerConsumer, p.logger, func(ctx context.Context, item repoadmission.FeedItem) error {
			ev := item.Event
			if item.Visible && ev.ID.Hex() != item.EventID {
				id, err := nostr.IDFromHex(item.EventID)
				if err != nil {
					return err
				}
				if err = p.admission.WalkVisible(ctx, nostr.Filter{IDs: []nostr.ID{id}}, func(e nostr.Event) bool { ev = e; return false }); err != nil {
					return err
				}
			}
			mu.Lock()
			if item.Visible && strings.HasPrefix(item.TransitionID, "relist:") {
				coord := item.Coordinate.String()
				if err := p.admission.WalkVisibleCoordinates(ctx, nostr.Filter{Kinds: kinds}, func(anchor nostr.Event, c string) {
					if c == coord {
						track(anchor, c)
					}
				}); err != nil {
					mu.Unlock()
					return err
				}
			}
			_, known := index[item.EventID]
			_, knownMailbox := mailboxIndex[item.EventID]
			delete(index, item.EventID)
			delete(mailboxIndex, item.EventID)
			if item.Visible && ev.ID.Hex() == item.EventID {
				track(ev, item.Coordinate.String())
			}
			_, current := index[item.EventID]
			_, currentMailbox := mailboxIndex[item.EventID]
			changed := known || current || knownMailbox || currentMailbox
			mu.Unlock()
			if changed {
				select {
				case changes <- struct{}{}:
				default:
				}
			}
			return nil
		})
	}()
	peers := make(map[string]*relayPeer)
	var lastDeferred scopeDeferral
	defer func() {
		p.coverage.stop()
		p.mailboxCoverage.stop()
		cancel()
		for _, peer := range peers {
			<-peer.done
		}
		<-feedDone
	}()
	for {
		heldChange := p.admission.SyncPrerequisiteChanges()
		var policyChange <-chan struct{}
		if p.policyChanges != nil {
			policyChange = p.policyChanges()
		}
		mu.Lock()
		select {
		case <-archivePolicyChange:
			archivePolicyChange = p.policyChanges()
			clear(index)
			clear(mailboxIndex)
			err := p.admission.WalkVisibleCoordinates(ctx, nostr.Filter{Kinds: kinds}, track)
			if err != nil {
				mu.Unlock()
				return err
			}
		default:
		}
		if archivePolicyChange != nil {
			policyChange = archivePolicyChange
		}
		baseSnapshot := maps.Clone(index)
		var mailboxSnapshot map[string]acceptedTarget
		if p.mailbox != nil {
			mailboxSnapshot = maps.Clone(mailboxIndex)
		}
		mu.Unlock()
		if err := p.excludeDiscoveryOnly(ctx, baseSnapshot, mailboxSnapshot); err != nil {
			return err
		}
		desired := planSubscriptions(baseSnapshot, excluded, p.admission.RepositoryBlacklisted)
		var mailboxTargets map[string]filtersByKey
		var mailboxExpiry time.Time
		var mailboxTopologyReady bool
		if p.mailbox != nil {
			mailboxTargets, mailboxExpiry, mailboxTopologyReady = planMailboxScopes(mailboxSnapshot, p.mailbox, excluded, p.clock.now(), func(c nostrauthz.RepositoryCoordinate) bool { return p.admission.MailboxRepositoryEligible(ctx, c) })
		}
		desired, deferred := admitScopes(desired)
		holds, err := p.admission.HeldStateScopes(ctx)
		if err != nil {
			return err
		}
		held := make([]heldTarget, 0, len(holds))
		for _, hold := range holds {
			held = append(held, heldTarget{hold.Announcement, hold.FinalExpiry})
		}
		expiry := addHeldScopes(desired, &deferred, held, excluded, p.clock.now())
		p.coverage.plan(desired, deferred.count > 0)
		if p.mailbox != nil {
			p.mailboxCoverage.plan(mailboxTargets, !mailboxTopologyReady)
			for endpoint, filters := range mailboxTargets {
				if desired[endpoint] == nil {
					desired[endpoint] = make(filtersByKey)
				}
				maps.Copy(desired[endpoint], filters)
			}
			if !mailboxTopologyReady && !p.mailbox.DiscoveryOnly {
				deferred.add([]string{"mailbox-topology"})
			}
			if !mailboxExpiry.IsZero() && (expiry.IsZero() || mailboxExpiry.Before(expiry)) {
				expiry = mailboxExpiry
			}
		}
		if deferred != lastDeferred {
			if deferred.count > 0 {
				p.logger.Warn("parity relay scopes uncovered until capacity is available", "deferred", deferred.count, "sample_filters", deferred.sample[:min(deferred.count, len(deferred.sample))])
			} else {
				p.logger.Info("parity relay scope capacity restored")
			}
			lastDeferred = deferred
		}
		for endpoint, peer := range peers {
			if filters, ok := desired[endpoint]; !ok || peer.class != peerClass(filters) {
				peer.stop()
				<-peer.done
				delete(peers, endpoint)
			}
		}
		for endpoint, filters := range desired {
			peer := peers[endpoint]
			if peer == nil {
				peerCtx, stop := context.WithCancel(ctx)
				peer = &relayPeer{endpoint: endpoint, class: peerClass(filters), stop: stop, done: make(chan struct{}), changed: make(chan struct{}, 1)}
				peers[endpoint] = peer
				peer.set(filters)
				go p.peerLoop(peerCtx, peer)
			} else {
				peer.set(filters)
			}
		}
		var expired <-chan time.Time
		stopTimer := func() {}
		if !expiry.IsZero() {
			start := p.expiryTimer
			if start == nil {
				start = newGitTimer
			}
			expired, stopTimer = start(max(0, expiry.Sub(p.clock.now())))
		}
		select {
		case <-ctx.Done():
		case <-changes:
		case <-heldChange:
		case <-policyChange:
		case <-expired:
		}
		stopTimer()
		if err := ctx.Err(); err != nil {
			return err
		}
	}
}

type scopeDeferral struct {
	count  int
	sample [8]string
}

func (d *scopeDeferral) add(keys []string) {
	if d.count < len(d.sample) {
		copy(d.sample[d.count:], keys)
	}
	d.count += len(keys)
}

// Bound owned sessions and workers. Uncovered scopes remain eligible when
// accepted topology frees capacity; we don't rotate healthy live REQs on a
// timer. Report a bounded sample of uncovered filter fingerprints.
func admitScopes(all map[string]filtersByKey) (map[string]filtersByKey, scopeDeferral) {
	endpoints := slices.Sorted(maps.Keys(all))
	selected := make(map[string]filtersByKey, min(len(endpoints), maxActiveRelayPeers))
	var deferred scopeDeferral
	for i, endpoint := range endpoints {
		filters := all[endpoint]
		if i >= maxActiveRelayPeers {
			deferred.add(slices.Sorted(maps.Keys(filters)))
			continue
		}
		keys := slices.SortedFunc(maps.Keys(filters), func(a, b string) int {
			// Retain owner/state/list filters ahead of hot collaboration fan-out.
			aa, bb := len(filters[a].Authors) > 0, len(filters[b].Authors) > 0
			if aa != bb {
				if aa {
					return -1
				}
				return 1
			}
			return cmp.Compare(a, b)
		})
		active := make(filtersByKey, min(len(keys), maxActiveFiltersPerPeer))
		for _, key := range keys[:min(len(keys), maxActiveFiltersPerPeer)] {
			active[key] = filters[key]
		}
		deferred.add(keys[len(active):])
		selected[endpoint] = active
	}
	return selected, deferred
}

type relayPeer struct {
	endpoint string
	class    routeLane
	stop     context.CancelFunc
	done     chan struct{}
	changed  chan struct{}
	mu       sync.Mutex
	filters  filtersByKey
}

func (r *relayPeer) current() filtersByKey { r.mu.Lock(); defer r.mu.Unlock(); return r.filters }
func (r *relayPeer) set(f filtersByKey) {
	r.mu.Lock()
	same := len(f) == len(r.filters)
	if same {
		for k := range f {
			if _, ok := r.filters[k]; !ok {
				same = false
				break
			}
		}
	}
	if !same {
		r.filters = f
		select {
		case r.changed <- struct{}{}:
		default:
		}
	}
	r.mu.Unlock()
}

func permit(ctx context.Context, gate chan struct{}) error {
	select {
	case gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *subscriptionPlanner) paceStart(ctx context.Context) error {
	return paceRelayStart(ctx, p.clock, p.spacing, &p.lastStart)
}

func paceRelayStart(ctx context.Context, clock plannerClock, spacing chan struct{}, lastStart *time.Time) error {
	if err := permit(ctx, spacing); err != nil {
		return err
	}
	defer func() { <-spacing }()
	if delay := lastStart.Add(250 * time.Millisecond).Sub(clock.now()); delay > 0 {
		if err := clock.wait(ctx, delay); err != nil {
			return err
		}
	}
	*lastStart = clock.now()
	return ctx.Err()
}

func (p *subscriptionPlanner) connect(ctx context.Context, endpoint string, class routeLane) (*relay.Session, relay.Capabilities, error) {
	var caps relay.Capabilities
	dialing, pace := p.dialing, p.paceStart
	if class != repoRoute {
		lane := &p.overlayLanes[class]
		dialing = lane.dialing
		pace = func(ctx context.Context) error { return lane.pace(ctx, p.clock) }
	}
	if err := permit(ctx, dialing); err != nil {
		return nil, caps, err
	}
	defer func() { <-dialing }()
	if err := pace(ctx); err != nil {
		return nil, caps, err
	}
	caps, err := p.client.Probe(ctx, endpoint)
	if relay.RateLimited(err) {
		return nil, caps, err
	}
	private, privateMode := p.client.(interface {
		ConnectPrivatePeer(context.Context, string, relay.Capabilities, error, bool) (*relay.Session, error)
	})
	if !privateMode && slices.Contains(caps.Profiles, "GRASP-08") {
		return nil, caps, &relay.Refusal{Reason: "restricted: peer is private"}
	}
	// NIP-11 can be absent; the transport still validates the dial and uses REQ.
	if err := pace(ctx); err != nil {
		return nil, caps, err
	}
	if privateMode {
		session, err := private.ConnectPrivatePeer(ctx, endpoint, caps, err, class == discoveryRoute)
		return session, caps, err
	}
	session, err := p.client.Connect(ctx, endpoint)
	return session, caps, err
}

func (p *subscriptionPlanner) peerLoop(ctx context.Context, peer *relayPeer) {
	defer close(peer.done)
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		before := peer.current()
		session, caps, err := p.connect(ctx, peer.endpoint, peer.class)
		if err == nil {
			started := p.clock.now()
			err = p.runSession(ctx, peer, session, caps)
			session.Close()
			if p.clock.now().Sub(started) >= 5*time.Minute {
				backoff = 5 * time.Second
			}
		}
		if ctx.Err() != nil {
			return
		}
		if relay.ParkPeer(err) {
			p.logger.Warn("parity relay parked after policy refusal")
			// Do not treat an outstanding startup notification as new work.
			for {
				select {
				case <-ctx.Done():
					return
				case <-peer.changed:
				}
				current := peer.current()
				if len(current) != len(before) {
					break
				}
				changed := false
				for key := range current {
					if _, ok := before[key]; !ok {
						changed = true
						break
					}
				}
				if changed {
					break
				}
			}
			continue
		}
		delay := backoff
		if relay.RateLimited(err) {
			delay = max(delay, 65*time.Second)
		}
		p.logger.Warn("parity relay disconnected", "rate_limited", relay.RateLimited(err), "retry_in", delay)
		if p.clock.wait(ctx, delay) != nil {
			return
		}
		backoff = min(backoff*2, time.Hour)
	}
}

func (p *subscriptionPlanner) runSession(ctx context.Context, peer *relayPeer, session *relay.Session, caps relay.Capabilities) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	type worker struct {
		stop   context.CancelFunc
		done   chan struct{}
		opened chan struct{}
	}
	active := make(map[string]worker)
	registered := make(chan struct{}, 1)
	fail := make(chan error, 1)
	peerHistory := [3]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1), make(chan struct{}, 1)}
	for {
		desired := sessionFilters(peer.current(), caps)
		for key, worker := range active {
			if _, ok := desired[key]; !ok {
				worker.stop()
				<-worker.done
				delete(active, key)
			}
		}
		repoOpened := true
		for key := range desired {
			if routeClass(key) == repoRoute {
				select {
				case <-active[key].opened:
				default:
					repoOpened = false
				}
			}
		}
		for key, filter := range desired {
			class := routeClass(key)
			if class != repoRoute && !repoOpened {
				continue // put repository live REQs on the wire first
			}
			if _, ok := active[key]; !ok {
				fc, stop := context.WithCancel(ctx)
				done, opened := make(chan struct{}), make(chan struct{})
				active[key] = worker{stop, done, opened}
				wg.Go(func() {
					defer close(done)
					if class != repoRoute {
						p.runMailboxFilter(fc, peer.endpoint, key, filter, session, caps, peerHistory[class])
						return
					}
					onOpen := func() {
						close(opened)
						select {
						case registered <- struct{}{}:
						default:
						}
					}
					if err := p.runFilter(fc, peer.endpoint, key, filter, session, caps, peerHistory[class], onOpen); err != nil && fc.Err() == nil {
						select {
						case fail <- err:
						default:
						}
					}
				})
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-session.Done():
			return session.Err()
		case err := <-fail:
			return err
		case <-peer.changed:
		case <-registered:
		}
	}
}

func (p *subscriptionPlanner) runFilter(ctx context.Context, endpoint, key string, filter nostr.Filter, session *relay.Session, caps relay.Capabilities, peerHistory chan struct{}, opened func()) error {
	save := func(ctx context.Context, f relay.Frontier) error {
		return p.store.SaveRelayFrontier(ctx, endpoint, key, f)
	}
	invalidate := func() error {
		prev, err := p.store.LoadRelayFrontier(ctx, endpoint, key)
		if err != nil {
			return err
		}
		prev.HistoryComplete = false
		prev.Since = 0
		return save(ctx, prev)
	}
	if err := invalidate(); err != nil {
		return err
	}
	process := func(ctx context.Context, ev nostr.Event) error { return p.process(ctx, endpoint, ev) }
	if strings.HasPrefix(key, historyScope) {
		return p.mailboxHistory(ctx, session, filter, caps, peerHistory, process, save, scopeIdentity{endpoint, key})
	}
	pending := liveDeferrals{changes: p.admission.SyncPrerequisiteChanges, process: process}
	live := filter.Clone()
	live.LimitZero = true
	openCtx, stopOpen := context.WithTimeout(ctx, 20*time.Second)
	defer stopOpen()
	subscribe := session.Subscribe
	if strings.HasPrefix(key, liveMailboxScope) {
		subscribe = session.SubscribeReferences
	}
	sub, err := subscribe(openCtx, live)
	if err != nil {
		return err
	}
	defer func() { sub.Close() }()
	if opened != nil {
		opened()
	}
	fallback := false
	for {
		frame, err := pending.next(openCtx, sub)
		if err != nil {
			return err
		}
		switch frame.Type {
		case "EVENT":
			if err = pending.handle(openCtx, frame); err != nil {
				return err
			}
		case "CLOSED":
			if !fallback && (strings.HasPrefix(frame.Reason, "invalid:") || strings.HasPrefix(frame.Reason, "unsupported:")) {
				fallback = true
				live.LimitZero = false
				live.Limit = 64 // never exclude backdated live deliveries with a since filter
				sub.Close()
				next, err := subscribe(openCtx, live)
				if err != nil {
					return err
				}
				sub = next
			} else if err = sub.RetryAuth(openCtx, frame.Reason); err != nil {
				return err
			}
		case "EOSE":
			stopOpen()
			reason, err := p.liveGeneration(ctx, sub, session, filter, caps, peerHistory, &pending, save, scopeIdentity{endpoint, key})
			if err != nil {
				return err
			}
			if err = invalidate(); err != nil {
				return err
			}
			openCtx, stopOpen = context.WithTimeout(ctx, 20*time.Second)
			defer stopOpen()
			if err = sub.RetryAuth(openCtx, reason); err != nil {
				return err
			}
		}
	}
}

// Each EOSE establishes a new live generation. A CLOSED ends that
// generation, joins its history worker, and requires a new retained pass
// after an authenticated REQ reestablishes live coverage.
func (p *subscriptionPlanner) liveGeneration(ctx context.Context, sub *relay.Subscription, session *relay.Session, filter nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, pending *liveDeferrals, save func(context.Context, relay.Frontier) error, id scopeIdentity) (string, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	p.scopeReady(id, coverageState{live: true})
	defer func() { cancel(context.Canceled); <-done; p.scopeReady(id, coverageState{}) }()
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			changed := p.admission.SyncPrerequisiteChanges()
			err := p.routeRetainedPass(ctx, session, filter, caps, peerHistory, pending.process, save, id.filter)
			switch {
			case errors.Is(err, relay.ErrEventDeferred):
				p.logger.Warn("parity relay history waiting on admission prerequisites", "filter", id.filter)
				select {
				case <-ctx.Done():
					return
				case <-changed:
					continue
				}
			case errors.Is(err, relay.ErrHistoryIncomplete):
				p.logger.Warn("parity relay history incomplete", "filter", id.filter)
			case err != nil:
				cancel(err)
			default:
				p.scopeReady(id, coverageState{live: true, retained: true})
			}
			return
		}
	}()
	for {
		frame, err := pending.next(ctx, sub)
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return "", cause
			}
			return "", err
		}
		switch frame.Type {
		case "EVENT":
			if err = pending.handle(ctx, frame); err != nil {
				return "", err
			}
		case "CLOSED":
			return frame.Reason, nil
		}
	}
}

// Live deferrals remain owned by the subscription across AUTH generations.
// Bound memory; an overflow is a delivery fault and forces a scope replay.
type liveDeferrals struct {
	changes func() <-chan struct{}
	process relay.ProcessEvent
	pending map[nostr.ID]relay.Frame
	wake    <-chan struct{}
	bytes   int
}

func (d *liveDeferrals) handle(ctx context.Context, frame relay.Frame) error {
	wake := d.changes()
	err := d.process(ctx, frame.Event)
	if !errors.Is(err, relay.ErrEventDeferred) {
		return err
	}
	if _, ok := d.pending[frame.Event.ID]; ok {
		return nil
	}
	if len(d.pending) >= 32 || d.bytes+frame.WireSize() > 512<<10 {
		return errors.New("relay live prerequisite buffer exhausted")
	}
	if len(d.pending) == 0 {
		d.pending = make(map[nostr.ID]relay.Frame)
		d.wake = wake
	}
	d.pending[frame.Event.ID] = frame
	d.bytes += frame.WireSize()
	return nil
}

func (d *liveDeferrals) next(ctx context.Context, sub *relay.Subscription) (relay.Frame, error) {
	for {
		frame, woke, err := sub.NextOrWake(ctx, d.wake)
		if err != nil || !woke {
			return frame, err
		}
		d.wake = d.changes()
		for id, frame := range d.pending {
			err = d.process(ctx, frame.Event)
			if errors.Is(err, relay.ErrEventDeferred) {
				continue
			}
			if err != nil {
				return relay.Frame{}, err
			}
			delete(d.pending, id)
			d.bytes -= frame.WireSize()
		}
		if len(d.pending) == 0 {
			d.wake = nil
		}
	}
}

func (p *subscriptionPlanner) retainedPass(ctx context.Context, session *relay.Session, filter nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, process relay.ProcessEvent, save func(context.Context, relay.Frontier) error) error {
	if err := permit(ctx, peerHistory); err != nil {
		return err
	}
	defer func() { <-peerHistory }()
	gate := p.historyGate(repoRoute)
	if err := permit(ctx, gate); err != nil {
		return err
	}
	defer func() { <-gate }()
	return session.CatchUp(ctx, filter, caps, p.admission.WalkVisible, process, save)
}

func (p *subscriptionPlanner) process(ctx context.Context, endpoint string, event nostr.Event) error {
	p.cacheMu.Lock()
	cached := p.accepted[event.ID]
	p.cacheMu.Unlock()
	if cached {
		return nil
	}
	if err := p.admission.IngestSync(ctx, event, endpoint); err != nil {
		if errors.Is(err, repoadmission.ErrPrerequisite) {
			return relay.ErrEventDeferred
		}
		if errors.Is(err, repoadmission.ErrRejected) {
			return nil
		}
		return err
	}
	_, visible, err := p.admission.Visible(ctx, event)
	if err != nil || !visible {
		return err
	} // holds remain eligible for retry
	p.cacheMu.Lock()
	defer p.cacheMu.Unlock()
	if !p.accepted[event.ID] {
		delete(p.accepted, p.ring[p.ringNext])
		p.ring[p.ringNext] = event.ID
		p.ringNext = (p.ringNext + 1) % len(p.ring)
		p.accepted[event.ID] = true
	}
	return nil
}
