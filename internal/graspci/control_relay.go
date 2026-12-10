package graspci

import (
	"context"
	"errors"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

// WatchRepositoryControls opens live before replay, on the same relay session.
// Mark readiness only after retained controls crossed the caller's durable
// admission boundary. Readiness is revoked on disconnect.
func WatchRepositoryControls(ctx context.Context, client RelayDialer, endpoint, coordinate string, key nostr.PubKey, accept func(context.Context, nostr.Event, string) error, ready func(bool)) error {
	backoff := time.Second
	for ctx.Err() == nil {
		err := watchControls(ctx, client, endpoint, coordinate, key, accept, ready)
		if relay.ParkPeer(err) {
			return err
		}
		if ctx.Err() != nil {
			break
		}
		wait := backoff
		if relay.RateLimited(err) {
			wait = max(wait, 65*time.Second)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
		backoff = min(2*backoff, time.Minute)
	}
	return ctx.Err()
}

func watchControls(ctx context.Context, client RelayDialer, endpoint, coordinate string, key nostr.PubKey, accept func(context.Context, nostr.Event, string) error, ready func(bool)) error {
	var caps relay.Capabilities
	if probe, ok := client.(interface {
		Probe(context.Context, string) (relay.Capabilities, error)
	}); ok {
		var err error
		caps, err = probe.Probe(ctx, endpoint)
		if relay.ParkPeer(err) || relay.RateLimited(err) {
			return err
		}
	}
	session, err := client.Connect(ctx, endpoint)
	if err != nil {
		return err
	}
	defer session.Close()
	filter := nostr.Filter{Kinds: []nostr.Kind{wire.ServiceRequest, wire.ServiceStop, wire.ManualTrigger, wire.WorkflowCancel, wire.WorkflowForce}, Tags: nostr.TagMap{"a": []string{coordinate}, "p": []string{key.Hex()}}}
	liveFilter := filter
	liveFilter.LimitZero = true
	live, err := session.Subscribe(ctx, liveFilter)
	if err != nil {
		return err
	}
	defer live.Close()
	defer ready(false)
	for {
		if err := waitControlLiveEOSE(ctx, live, endpoint, accept); err != nil {
			return err
		}
		restart, err := replayWithLive(ctx, session, live, filter, caps, endpoint, accept, ready)
		if err != nil {
			return err
		}
		if restart != nil {
			// Retry on the same authenticated connection. The next loop requires a
			// fresh live EOSE and retained boundary before restoring readiness.
			if err := live.RetryAuth(ctx, restart.Reason); err != nil {
				return err
			}
		}
	}
}

func waitControlLiveEOSE(ctx context.Context, live *relay.Subscription, endpoint string, accept func(context.Context, nostr.Event, string) error) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		frame, err := live.Next(ctx)
		if err != nil {
			return err
		}
		switch frame.Type {
		case "EOSE":
			return nil
		case "CLOSED":
			if err := live.RetryAuth(ctx, frame.Reason); err != nil {
				return err
			}
		case "EVENT":
			if err := accept(ctx, frame.Event, endpoint); err != nil {
				return err
			}
		}
	}
}

func replayWithLive(ctx context.Context, session *relay.Session, live *relay.Subscription, filter nostr.Filter, caps relay.Capabilities, endpoint string, accept func(context.Context, nostr.Event, string) error, ready func(bool)) (*relay.Frame, error) {
	catchup, cancel := context.WithTimeout(ctx, 30*time.Second)
	complete := make(chan struct{})
	var replayErr error
	go func() {
		defer close(complete)
		replayErr = session.CatchUp(catchup, filter, caps, nil, func(ctx context.Context, ev nostr.Event) error { return accept(ctx, ev, endpoint) }, func(context.Context, relay.Frontier) error { return nil })
	}()
	defer func() { cancel(); <-complete }()
	var wake <-chan struct{} = complete
	handle := func(frame relay.Frame) (*relay.Frame, error) {
		switch frame.Type {
		case "EVENT":
			return nil, accept(ctx, frame.Event, endpoint)
		case "CLOSED":
			ready(false)
			return &frame, nil
		}
		return nil, nil
	}
	for {
		frame, woke, err := live.NextOrWake(ctx, wake)
		if err != nil {
			return nil, err
		}
		if !woke {
			if restart, err := handle(frame); restart != nil || err != nil {
				return restart, err
			}
			continue
		}
		wake = nil
		if errors.Is(replayErr, relay.ErrHistoryIncomplete) || errors.Is(replayErr, relay.ErrEventDeferred) {
			// Keep live intake functioning, but never claim an unproven history.
			continue
		}
		if replayErr != nil {
			return nil, replayErr
		}
		// This is the sole live-reader. Apply all frames already queued by the relay session
		// before announcing the retained-to-live handoff boundary.
		for {
			frame, ok, err := live.NextAvailable(ctx)
			if err != nil {
				return nil, err
			}
			if !ok {
				break
			}
			if restart, err := handle(frame); restart != nil || err != nil {
				return restart, err
			}
		}
		ready(true)
	}
}
