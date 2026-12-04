package proactivesync

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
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

func planSubscriptions(index map[string]acceptedTarget, excluded map[string]bool) map[string]filtersByKey {
	out := make(map[string]filtersByKey)
	announcements := make(map[string][]nostr.Event)
	threads := make(map[string][]string)
	for id, item := range index {
		if item.coordinate == "" {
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

type peerTransport interface {
	Probe(context.Context, string) (relay.Capabilities, error)
	Connect(context.Context, string) (*relay.Session, error)
}

type subscriptionPlanner struct {
	client                    peerTransport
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
}

// RunSubscriptions owns the parity transport. It is independent of the
// legacy Git scheduler, and must be joined before closing the admission store.
func (s *Service) RunSubscriptions(ctx context.Context, client *relay.Client, admission *repoadmission.Service, store relay.FrontierStore, self ...string) error {
	p := &subscriptionPlanner{client: client, admission: admission, store: store, logger: s.logger, clock: plannerClock{time.Now, realWait}, dialing: make(chan struct{}, 8), history: make(chan struct{}, 8), spacing: make(chan struct{}, 1), accepted: make(map[nostr.ID]bool)}
	return p.run(ctx, self)
}

func (p *subscriptionPlanner) run(ctx context.Context, self []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	excluded := make(map[string]bool)
	for _, raw := range self {
		if url, err := relay.NormalizeEndpoint(raw); err == nil {
			excluded[url] = true
		}
	}
	index := make(map[string]acceptedTarget)
	var mu sync.Mutex
	kinds := append(slices.Clone(anchorKinds), relay.KindRepositoryAnnouncement)
	if err := p.admission.BootstrapConsumer(ctx, plannerConsumer, nostr.Filter{Kinds: kinds}, func(ev nostr.Event, coord string) { index[ev.ID.Hex()] = acceptedTarget{ev, coord} }); err != nil {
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
			_, known := index[item.EventID]
			changed := known || item.Visible && isPlannerKind(ev.Kind)
			if changed {
				if item.Visible && isPlannerKind(ev.Kind) {
					index[item.EventID] = acceptedTarget{ev, item.Coordinate.String()}
				} else {
					delete(index, item.EventID)
				}
			}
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
	defer func() {
		cancel()
		for _, peer := range peers {
			<-peer.done
		}
		<-feedDone
	}()
	for {
		mu.Lock()
		desired := planSubscriptions(index, excluded)
		mu.Unlock()
		for endpoint, peer := range peers {
			if _, ok := desired[endpoint]; !ok {
				peer.stop()
				<-peer.done
				delete(peers, endpoint)
			}
		}
		for endpoint, filters := range desired {
			peer := peers[endpoint]
			if peer == nil {
				peerCtx, stop := context.WithCancel(ctx)
				peer = &relayPeer{endpoint: endpoint, stop: stop, done: make(chan struct{}), changed: make(chan struct{}, 1)}
				peers[endpoint] = peer
				peer.set(filters)
				go p.peerLoop(peerCtx, peer)
			} else {
				peer.set(filters)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changes:
		}
	}
}

type relayPeer struct {
	endpoint string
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
	if err := permit(ctx, p.spacing); err != nil {
		return err
	}
	defer func() { <-p.spacing }()
	if delay := p.lastStart.Add(250 * time.Millisecond).Sub(p.clock.now()); delay > 0 {
		if err := p.clock.wait(ctx, delay); err != nil {
			return err
		}
	}
	p.lastStart = p.clock.now()
	return ctx.Err()
}

func (p *subscriptionPlanner) connect(ctx context.Context, endpoint string) (*relay.Session, relay.Capabilities, error) {
	var caps relay.Capabilities
	if err := permit(ctx, p.dialing); err != nil {
		return nil, caps, err
	}
	defer func() { <-p.dialing }()
	if err := p.paceStart(ctx); err != nil {
		return nil, caps, err
	}
	caps, err := p.client.Probe(ctx, endpoint)
	if relay.RateLimited(err) {
		return nil, caps, err
	}
	if slices.Contains(caps.Profiles, "GRASP-08") {
		return nil, caps, &relay.Refusal{Reason: "restricted: peer is private"}
	}
	// NIP-11 can be absent; the transport still validates the dial and uses REQ.
	if err := p.paceStart(ctx); err != nil {
		return nil, caps, err
	}
	session, err := p.client.Connect(ctx, endpoint)
	return session, caps, err
}

func (p *subscriptionPlanner) peerLoop(ctx context.Context, peer *relayPeer) {
	defer close(peer.done)
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		before := peer.current()
		session, caps, err := p.connect(ctx, peer.endpoint)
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
		stop context.CancelFunc
		done chan struct{}
	}
	active := make(map[string]worker)
	fail := make(chan error, 1)
	peerHistory := make(chan struct{}, 1)
	for {
		desired := peer.current()
		for key, worker := range active {
			if _, ok := desired[key]; !ok {
				worker.stop()
				<-worker.done
				delete(active, key)
			}
		}
		for key, filter := range desired {
			if _, ok := active[key]; !ok {
				fc, stop := context.WithCancel(ctx)
				done := make(chan struct{})
				active[key] = worker{stop, done}
				wg.Go(func() {
					defer close(done)
					if err := p.runFilter(fc, peer.endpoint, key, filter, session, caps, peerHistory); err != nil && fc.Err() == nil {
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
		}
	}
}

func (p *subscriptionPlanner) runFilter(ctx context.Context, endpoint, key string, filter nostr.Filter, session *relay.Session, caps relay.Capabilities, peerHistory chan struct{}) error {
	frontier, err := p.store.LoadRelayFrontier(ctx, endpoint, key)
	if err != nil {
		return err
	}
	cutoff := nostr.Timestamp(p.clock.now().Unix())
	process := func(ctx context.Context, ev nostr.Event) error { return p.process(ctx, endpoint, ev) }
	live := filter.Clone()
	live.LimitZero = true
	openCtx, stopOpen := context.WithTimeout(ctx, 20*time.Second)
	sub, err := session.Subscribe(openCtx, live)
	if err != nil {
		stopOpen()
		return err
	}
	defer func() { sub.Close() }()
	usedOverlap := false
	for {
		frame, err := sub.Next(openCtx)
		if err != nil {
			stopOpen()
			return err
		}
		if frame.Type == "EOSE" {
			break
		}
		if frame.Type == "CLOSED" {
			if !usedOverlap && (strings.HasPrefix(frame.Reason, "invalid:") || strings.HasPrefix(frame.Reason, "unsupported:")) {
				usedOverlap = true
				live.LimitZero = false
				live.Since = max(1, cutoff-nostr.Timestamp(relay.Overlap/time.Second))
				live.Limit = 64
				sub.Close()
				replacement, err := session.Subscribe(openCtx, live)
				if err != nil {
					stopOpen()
					return err
				}
				sub = replacement
			} else if err = sub.RetryAuth(openCtx, frame.Reason); err != nil {
				stopOpen()
				return err
			}
		}
		if frame.Type == "EVENT" {
			if err = process(openCtx, frame.Event); err != nil {
				stopOpen()
				return err
			}
		}
	}
	stopOpen()
	// Take the retained cutoff after the live registration is evidenced by
	// EOSE. Using the pre-REQ clock leaves a gap during registration.
	cutoff = max(cutoff, nostr.Timestamp(p.clock.now().Unix()))
	ctx, cancel := context.WithCancelCause(ctx)
	done := make(chan struct{})
	defer func() { cancel(context.Canceled); <-done }()
	go func() {
		defer close(done)
		if permit(ctx, peerHistory) != nil {
			return
		}
		defer func() { <-peerHistory }()
		if permit(ctx, p.history) != nil {
			return
		}
		defer func() { <-p.history }()
		err := session.CatchUp(ctx, filter, cutoff, caps, frontier, p.admission.WalkVisible, process, func(ctx context.Context, f relay.Frontier) error {
			return p.store.SaveRelayFrontier(ctx, endpoint, key, f)
		})
		if errors.Is(err, relay.ErrHistoryIncomplete) {
			p.logger.Warn("parity relay history incomplete at tied timestamp", "filter", key)
			return
		}
		if err != nil {
			cancel(err)
		}
	}()
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return err
		}
		switch frame.Type {
		case "EVENT":
			if err = process(ctx, frame.Event); err != nil {
				return err
			}
		case "CLOSED":
			if err = sub.RetryAuth(ctx, frame.Reason); err != nil {
				return err
			}
		}
	}
}

func (p *subscriptionPlanner) process(ctx context.Context, endpoint string, event nostr.Event) error {
	p.cacheMu.Lock()
	cached := p.accepted[event.ID]
	p.cacheMu.Unlock()
	if cached {
		return nil
	}
	if err := p.admission.IngestSync(ctx, event, endpoint); err != nil {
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
