package graspci

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

type secretGeneration struct {
	key        nostr.SecretKey
	born       time.Time
	references int
}
type secretAdvertisement struct {
	event      nostr.Event
	generation *secretGeneration
	timer      *time.Timer
}

// SecretInbox owns ephemeral recipient keys. Advertisement bindings are
// indexed by exact ID and never cause the incoming event to be stored.
type enrollment struct {
	scope, ad string
	started   time.Time
	expired   bool
	done      chan struct{}
	count     int
	err       error
}

type SecretInbox struct {
	Frontier    SecretFrontier
	Authorize   func(context.Context, string, nostr.PubKey) (bool, error)
	Reserved    func(string) bool
	Relays      []string
	mu          sync.Mutex
	current     *secretGeneration
	ads         map[string]secretAdvertisement
	closed      bool
	ready       map[string]bool
	changed     chan struct{}
	enrollments map[nostr.ID]*enrollment
}

func (s *SecretInbox) changes() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed == nil {
		s.changed = make(chan struct{}, 1)
	}
	return s.changed
}
func (s *SecretInbox) setReady(endpoint string, ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ready[endpoint] == ready {
		return
	}
	if s.ready == nil {
		s.ready = make(map[string]bool)
	}
	if s.changed == nil {
		s.changed = make(chan struct{}, 1)
	}
	s.ready[endpoint] = ready
	select {
	case s.changed <- struct{}{}:
	default:
	}
}

func (s *SecretInbox) announce(ctx context.Context, p Publisher, now time.Time, policy string, destinations []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return context.Canceled
	}
	var ready []string
	for _, endpoint := range s.Relays {
		if s.ready[endpoint] {
			ready = append(ready, endpoint)
		}
	}
	if len(ready) == 0 {
		_, err := p.AdvertiseCoordinator(ctx, now, policy, nil, destinations)
		return err
	}
	if s.current == nil || !now.Before(s.current.born.Add(24*time.Hour)) {
		if s.current != nil && s.current.references == 0 {
			clear(s.current.key[:])
		}
		s.current = &secretGeneration{key: nostr.Generate(), born: now}
	}
	gen := s.current
	tag := nostr.Tag{"secrets-key", "nip44-v2", gen.key.Public().Hex()}
	tag = append(tag, ready...)
	ad, err := p.AdvertiseCoordinator(ctx, now, policy, nostr.Tags{tag}, destinations)
	if err != nil {
		return err
	}
	if s.ads == nil {
		s.ads = make(map[string]secretAdvertisement)
	}
	id := ad.ID.Hex()
	if _, known := s.ads[id]; known {
		return nil
	}
	gen.references++
	expires := time.Unix(now.Unix(), 0).Add(30*time.Minute + 60*time.Second)
	expiry := time.AfterFunc(time.Until(expires), func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if _, present := s.ads[id]; !present {
			return
		}
		delete(s.ads, id)
		for _, a := range s.enrollments {
			if a.ad == id {
				a.expired = true
			}
		}
		s.pruneEnrollments(time.Now())
		gen.references--
		if gen != s.current && gen.references == 0 {
			clear(gen.key[:])
		}
	})
	s.ads[id] = secretAdvertisement{event: ad, generation: gen, timer: expiry}
	return nil
}
func (s *SecretInbox) Receive(ctx context.Context, ev nostr.Event, source string) error {
	var adID string
	for _, tag := range ev.Tags {
		if len(tag) >= 4 && tag[0] == "e" && tag[3] == "secrets-key" {
			adID = tag[1]
			break
		}
	}
	normalized, err := relay.NormalizeEndpoint(source)
	if err != nil {
		return ErrInvalidSecretUpdate
	}
	s.mu.Lock()
	ad, ok := s.ads[adID]
	var key nostr.SecretKey
	if ok {
		key = ad.generation.key
	}
	s.mu.Unlock()
	if !ok {
		return ErrInvalidSecretUpdate
	}
	defer clear(key[:])
	_, err = s.Frontier.acceptUpdate(ctx, &ev, &ad.event, key, normalized, nostr.Now(), s.Authorize, s.Reserved,
		func(scope string, apply func() (int, error)) (int, error) {
			return s.enroll(ctx, ev.ID, adID, scope, time.Now(), apply)
		})
	return err
}

// enroll limits only authenticated binding mutations. Retain outcomes (including
// failures) until their exact advertisement expires; never evict valid replays
// just to make room for more pairing attempts.
func (s *SecretInbox) enroll(ctx context.Context, event nostr.ID, ad, scope string, now time.Time, apply func() (int, error)) (int, error) {
	s.mu.Lock()
	s.pruneEnrollments(now)
	if prior := s.enrollments[event]; prior != nil {
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-prior.done:
			return prior.count, prior.err
		}
	}
	_, known := s.ads[ad]
	if !known || s.closed || len(s.enrollments) >= 4096 {
		s.mu.Unlock()
		return 0, ErrInvalidSecretUpdate
	}
	var pending, recentScope, recentGlobal int
	for _, entry := range s.enrollments {
		select {
		case <-entry.done:
		default:
			pending++
			if entry.scope == scope {
				s.mu.Unlock()
				return 0, ErrInvalidSecretUpdate
			}
		}
		if now.Sub(entry.started) < time.Minute {
			recentGlobal++
			if entry.scope == scope {
				recentScope++
			}
		}
	}
	if pending >= 4 || recentScope >= 2 || recentGlobal >= 16 {
		s.mu.Unlock()
		return 0, ErrInvalidSecretUpdate
	}
	entry := &enrollment{scope: scope, ad: ad, started: now, done: make(chan struct{})}
	if s.enrollments == nil {
		s.enrollments = make(map[nostr.ID]*enrollment)
	}
	s.enrollments[event] = entry
	s.mu.Unlock()
	entry.count, entry.err = apply()
	close(entry.done)
	return entry.count, entry.err
}

// Retain expired entries while in flight and for their full rate window.
func (s *SecretInbox) pruneEnrollments(now time.Time) {
	for id, a := range s.enrollments {
		if a.expired && now.Sub(a.started) >= time.Minute {
			select {
			case <-a.done:
				delete(s.enrollments, id)
			default:
			}
		}
	}
}

func (s *SecretInbox) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	for id, ad := range s.ads {
		ad.timer.Stop()
		clear(ad.generation.key[:])
		delete(s.ads, id)
	}
	if s.current != nil {
		clear(s.current.key[:])
		s.current = nil
	}
}

// Listen watches one configured secret inbox; a relay acknowledgement does not
// imply the coordinator accepted its ciphertext. Individual invalid updates
// do not terminate the subscription.
func (s *SecretInbox) Listen(ctx context.Context, client *relay.Client, endpoint string, coordinator nostr.PubKey) error {
	if !slices.Contains(s.Relays, endpoint) {
		return errors.New("unconfigured CI secret inbox")
	}
	delay := time.Second
	for ctx.Err() == nil {
		err := s.listen(ctx, client, endpoint, coordinator)
		if relay.ParkPeer(err) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		wait := delay
		if relay.RateLimited(err) {
			wait = max(wait, 65*time.Second)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-t.C:
		}
		t.Stop()
		delay = min(delay*2, time.Minute)
	}
	return ctx.Err()
}
func (s *SecretInbox) listen(ctx context.Context, client *relay.Client, endpoint string, coordinator nostr.PubKey) error {
	session, err := client.Connect(ctx, endpoint)
	if err != nil {
		return err
	}
	defer session.Close()
	sub, err := session.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{wire.SecretUpdate}, Tags: nostr.TagMap{"p": []string{coordinator.Hex()}}, LimitZero: true})
	if err != nil {
		return err
	}
	defer sub.Close()
	defer s.setReady(endpoint, false)
	awaitEOSE := func(reason *string) error {
		handshake, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if reason != nil {
			if err := sub.RetryAuth(handshake, *reason); err != nil {
				return err
			}
		}
		for {
			frame, err := sub.Next(handshake)
			if err != nil {
				return err
			}
			switch frame.Type {
			case "EOSE":
				return nil
			case "CLOSED":
				if err := sub.RetryAuth(handshake, frame.Reason); err != nil {
					return err
				}
			case "EVENT":
				if err := s.receiveWithRetry(handshake, frame.Event, endpoint); err != nil {
					return err
				}
			}
		}
	}
	if err := awaitEOSE(nil); err != nil {
		return err
	}
	s.setReady(endpoint, true)
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			return err
		}
		switch frame.Type {
		case "EVENT":
			if err := s.receiveWithRetry(ctx, frame.Event, endpoint); err != nil {
				return err
			}
		case "CLOSED":
			s.setReady(endpoint, false)
			if err := awaitEOSE(&frame.Reason); err != nil {
				return err
			}
			s.setReady(endpoint, true)
		}
	}
}

func (s *SecretInbox) receiveWithRetry(ctx context.Context, ev nostr.Event, endpoint string) error {
	transient := func(err error) bool {
		return err != nil && !errors.Is(err, ErrInvalidSecretUpdate) && !errors.Is(err, ErrSecretStartupFailure)
	}
	if !transient(s.Receive(ctx, ev, endpoint)) {
		return nil
	}
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	if transient(s.Receive(ctx, ev, endpoint)) {
		return errors.New("CI secret frontier write unavailable")
	}
	return nil
}
