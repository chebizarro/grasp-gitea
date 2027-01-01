package relay

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relaydial"
)

// Handler processes a nostr event received from a relay subscription.
type Handler func(ctx context.Context, ev *nostr.Event, relayURL string) error

// Subscriber manages persistent WebSocket subscriptions to nostr relays
// and dispatches received events to a Handler.
type Subscriber struct {
	relays         []string
	handler        Handler
	logger         *slog.Logger
	kinds          []nostr.Kind
	filterOverride *nostr.Filter
	wg             sync.WaitGroup
}

func subscriptionFilter() nostr.Filter {
	return nostr.Filter{Kinds: []nostr.Kind{
		nostr.KindRepositoryAnnouncement,
		nostr.KindRepositoryState,
		nostr.KindUserGraspList,
		nostr.KindComment,
		nostr.KindPatch,
		nostr.KindGitPullRequest,
		nostr.KindGitPullRequestUpdate,
		nostr.KindIssue,
		nostr.KindStatusOpen,
		nostr.KindStatusApplied,
		nostr.KindStatusClosed,
		nostr.KindStatusDraft,
		nostr.KindLabel,
	}}
}

// New creates a Subscriber that will connect to the given relay URLs.
func New(relays []string, handler Handler, logger *slog.Logger) *Subscriber {
	return &Subscriber{relays: relays, handler: handler, logger: logger}
}

// Run starts a goroutine per relay and returns immediately.
// Call Wait() after context cancellation to ensure clean shutdown.
func (s *Subscriber) Run(ctx context.Context) {
	for _, relayURL := range s.relays {
		s.wg.Add(1)
		go func(url string) {
			defer s.wg.Done()
			s.watchRelay(ctx, url)
		}(relayURL)
	}
}

// Wait blocks until all subscriber goroutines have exited.
func (s *Subscriber) Wait() {
	s.wg.Wait()
}

// NewWithKinds creates a dedicated subscriber with an explicit kind filter.
func NewWithKinds(relays []string, kinds []nostr.Kind, handler Handler, logger *slog.Logger) *Subscriber {
	return &Subscriber{relays: relays, kinds: append([]nostr.Kind(nil), kinds...), handler: handler, logger: logger}
}

// NewWithFilter creates a dedicated subscriber with an exact relay-side filter.
func NewWithFilter(relays []string, filter nostr.Filter, handler Handler, logger *slog.Logger) *Subscriber {
	copy := filter
	return &Subscriber{relays: relays, filterOverride: &copy, handler: handler, logger: logger}
}

func (s *Subscriber) filter() nostr.Filter {
	if s.filterOverride != nil {
		return *s.filterOverride
	}
	if len(s.kinds) != 0 {
		return nostr.Filter{Kinds: append([]nostr.Kind(nil), s.kinds...)}
	}
	return subscriptionFilter()
}

func (s *Subscriber) watchRelay(ctx context.Context, relayURL string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		relay, err := relaydial.Connect(ctx, relayURL, nostr.RelayOptions{})
		if err != nil {
			s.logger.Error("failed to connect relay", "relay", relayURL, "error", err)
			sleepOrDone(ctx, 3*time.Second)
			continue
		}

		sub, err := relay.Subscribe(ctx, s.filter(), nostr.SubscriptionOptions{})
		if err != nil {
			s.logger.Error("failed to subscribe relay", "relay", relayURL, "error", err)
			relay.Close()
			sleepOrDone(ctx, 3*time.Second)
			continue
		}

		s.logger.Info("subscribed to relay", "relay", relayURL)
		func() {
			defer relay.Close()
			for {
				select {
				case <-ctx.Done():
					return
				case ev, ok := <-sub.Events:
					if !ok {
						s.logger.Warn("relay event stream closed", "relay", relayURL, "reason", context.Cause(sub.Context))
						sleepOrDone(ctx, 2*time.Second)
						return
					}
					if err := s.handler(ctx, &ev, relayURL); err != nil {
						s.logger.Warn("relay event handling failed", "relay", relayURL, "event", ev.ID, "kind", ev.Kind, "error", err)
					}
				}
			}
		}()
	}
}

func sleepOrDone(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
		return
	}
}
