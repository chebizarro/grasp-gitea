package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Publisher signs with the configured coordinator only. Callers supply
// capability tags describing observed backend readiness, not boot flags.
type Publisher struct {
	PublicKey         nostr.PubKey
	Sign              relay.AuthSigner
	Capabilities      func() nostr.Tags
	CapabilityChanges <-chan struct{}
	Queue             interface {
		QueueRelayPublications(context.Context, []store.ParityCIPublish) error
	}
}

func (p Publisher) advertisement(ctx context.Context, kind nostr.Kind, now time.Time, tags nostr.Tags, destinations []string) (nostr.Event, error) {
	if p.Sign == nil || p.Queue == nil || len(destinations) == 0 {
		return nostr.Event{}, errors.New("incomplete CI publisher configuration")
	}
	ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(now.Unix()), Tags: tags}
	if err := p.Sign(&ev); err != nil {
		return nostr.Event{}, err
	}
	if ev.PubKey != p.PublicKey {
		return nostr.Event{}, errors.New("CI publisher used an unexpected signer")
	}
	if kind != nostr.KindDeletion {
		if _, err := wire.ParseAdvertisement(&ev, ev.CreatedAt); err != nil {
			return nostr.Event{}, err
		}
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return nostr.Event{}, err
	}
	var deliveries []store.ParityCIPublish
	seen := make(map[string]bool)
	for _, destination := range destinations {
		if seen[destination] {
			continue
		}
		seen[destination] = true
		deliveries = append(deliveries, store.ParityCIPublish{EventID: ev.ID.Hex(), Destination: destination, Payload: raw})
	}
	if err := p.Queue.QueueRelayPublications(ctx, deliveries); err != nil {
		return nostr.Event{}, err
	}
	return ev, nil
}

func expires(now time.Time, ttl time.Duration) nostr.Tag {
	return nostr.Tag{"expiration", strconv.FormatInt(now.Add(ttl).Unix(), 10)}
}

func (p Publisher) AdvertiseCoordinator(ctx context.Context, now time.Time, policy string, capabilities nostr.Tags, destinations []string) (nostr.Event, error) {
	tags := nostr.Tags{{"M", "operator-selected"}, {"X", policy}, expires(now, 30*time.Minute)}
	if p.Capabilities != nil {
		tags = append(tags, p.Capabilities()...)
	}
	return p.advertisement(ctx, wire.CoordinatorAdvertisement, now, append(tags, capabilities...), destinations)
}

func (p Publisher) publishRepositoryStatus(ctx context.Context, now time.Time, repository, relayURL string, closure []string, capabilities nostr.Tags, destinations []string) (nostr.Event, error) {
	refs := append([]string(nil), closure...)
	slices.Sort(refs)
	tags := nostr.Tags{{"d", repository}, {"a", repository, relayURL}, {"s", "acting"}, expires(now, 24*time.Hour)}
	for _, ref := range slices.Compact(refs) {
		if ref != repository {
			tags = append(tags, nostr.Tag{"a", ref})
		}
	}
	return p.advertisement(ctx, wire.RepositoryStatus, now, append(tags, capabilities...), destinations)
}

// WithdrawRepository queues the NIP-09 request. In non-enforcing local mode
// that relay is not a required delivery destination; NIP-40 hides the status.
func (p Publisher) WithdrawRepository(ctx context.Context, now time.Time, repository, oldID, localRelay string, lifecycleEnabled bool, destinations []string) (nostr.Event, error) {
	if !lifecycleEnabled {
		destinations = slices.DeleteFunc(append([]string(nil), destinations...), func(endpoint string) bool { return endpoint == localRelay })
		if len(destinations) == 0 {
			return nostr.Event{}, nil
		}
	}
	tags := nostr.Tags{{"a", strconv.Itoa(int(wire.RepositoryStatus)) + ":" + p.PublicKey.Hex() + ":" + repository}, {"k", strconv.Itoa(int(wire.RepositoryStatus))}}
	if oldID != "" {
		tags = append(tags, nostr.Tag{"e", oldID})
	}
	return p.advertisement(ctx, nostr.KindDeletion, now, tags, destinations)
}

// RunCoordinatorAdvertisement refreshes discovery while no execution backend
// has registered capabilities. It never claims acting or advertises selectors.
func (p Publisher) RunCoordinatorAdvertisement(ctx context.Context, policy string, destinations []string, inbox *SecretInbox) error {
	if len(destinations) == 0 {
		return nil
	}
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()
	var changes <-chan struct{}
	if inbox != nil {
		changes = inbox.changes()
	}
	var last int64 = -1
	for {
		now := time.Now()
		if now.Unix() <= last {
			waiter := time.NewTimer(time.Until(time.Unix(last+1, 0)))
			select {
			case <-ctx.Done():
				waiter.Stop()
				return ctx.Err()
			case <-waiter.C:
			}
			now = time.Now()
		}
		last = now.Unix()
		var err error
		if inbox != nil {
			err = inbox.announce(ctx, p, now, policy, destinations)
		} else {
			_, err = p.AdvertiseCoordinator(ctx, now, policy, nil, destinations)
		}
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		case <-changes:
		case <-p.CapabilityChanges:
		}
	}
}

// RepositoryStatusController is the acting boundary for a registered backend.
// A configured selector alone does not start acting. Disconnect or explicit
// backend stop withdraws the exact last status.
type RepositoryStatusController struct {
	Publisher        Publisher
	Coordinator      *Coordinator
	LocalRelay       string
	LifecycleEnabled bool
	mu               sync.Mutex
	active           map[string]repositoryStatusReceipt
}
type repositoryStatusReceipt struct {
	event        nostr.Event
	destinations []string
}

func (s *RepositoryStatusController) StartActing(ctx context.Context, now time.Time, coordinate string, closure []string, capabilities nostr.Tags, destinations []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint := s.Coordinator.readyRelay(coordinate)
	if endpoint == "" {
		return errors.New("no repository relay completed control replay")
	}
	if s.active == nil {
		s.active = map[string]repositoryStatusReceipt{}
	}
	if prior, ok := s.active[coordinate]; ok && prior.event.CreatedAt >= nostr.Timestamp(now.Unix()) {
		return errors.New("repository status timestamp has not advanced")
	}
	ev, err := s.Publisher.publishRepositoryStatus(ctx, now, coordinate, endpoint, closure, capabilities, destinations)
	if err != nil {
		return err
	}
	s.active[coordinate] = repositoryStatusReceipt{ev, append([]string(nil), destinations...)}
	return nil
}

// WithdrawAll invalidates acting status when the execution lane loses readiness.
func (s *RepositoryStatusController) WithdrawAll(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for coordinate := range s.active {
		if err := s.stopActingLocked(ctx, now, coordinate); err != nil {
			return err
		}
	}
	return nil
}

func (s *RepositoryStatusController) StopActing(ctx context.Context, now time.Time, coordinate string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopActingLocked(ctx, now, coordinate)
}

// StopActingIfUnready ignores an obsolete loss notification after another
// relay has already restored readiness.
func (s *RepositoryStatusController) StopActingIfUnready(ctx context.Context, now time.Time, coordinate string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Coordinator.RepositoryReady(coordinate) {
		return nil
	}
	return s.stopActingLocked(ctx, now, coordinate)
}
func (s *RepositoryStatusController) stopActingLocked(ctx context.Context, now time.Time, coordinate string) error {
	prior, ok := s.active[coordinate]
	if !ok {
		return nil
	}
	if _, err := s.Publisher.WithdrawRepository(ctx, now, coordinate, prior.event.ID.Hex(), s.LocalRelay, s.LifecycleEnabled, prior.destinations); err != nil {
		return err
	}
	delete(s.active, coordinate)
	return nil
}
