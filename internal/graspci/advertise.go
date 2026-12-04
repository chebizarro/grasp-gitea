package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Publisher signs with the configured coordinator only. Callers supply
// capability tags describing observed backend readiness, not boot flags.
type Publisher struct {
	PublicKey nostr.PubKey
	Sign      relay.AuthSigner
	Queue     interface {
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
	if kind != 5 {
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
	return p.advertisement(ctx, wire.CoordinatorAdvertisement, now, append(tags, capabilities...), destinations)
}

// AdvertiseRepository completes the W2 retained replay before signing a new
// acting status. The supplied session must be an announced repository relay,
// and live intake must already be active with overlap.
func (p Publisher) AdvertiseRepository(ctx context.Context, c *Coordinator, session *relay.Session, now time.Time, repository, relayURL string, closure []string, capabilities nostr.Tags, destinations []string) (nostr.Event, error) {
	if err := c.ReplayRepositoryControls(ctx, session, repository, relayURL); err != nil {
		return nostr.Event{}, err
	}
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
	tags := nostr.Tags{{"a", "39844:" + p.PublicKey.Hex() + ":" + repository}, {"k", "39844"}}
	if oldID != "" {
		tags = append(tags, nostr.Tag{"e", oldID})
	}
	return p.advertisement(ctx, 5, now, tags, destinations)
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
		}
	}
}
