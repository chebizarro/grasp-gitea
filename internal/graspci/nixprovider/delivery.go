package nixprovider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

const resendInterval = 5 * time.Second

// Delivery operates only on previously committed signed bytes. Callbacks own
// durable acceptance; Run neither releases ownership nor decides safe retries.
type Delivery struct {
	Dialer  Dialer
	Observe func(context.Context, nostr.Event, string) (accepted, terminal bool, err error)
	Receipt func(context.Context, string, relay.Frame, error) error
	// MayPublish is evaluated again immediately before any retransmission.
	MayPublish        func(context.Context) (bool, error)
	AuthorizationWake func() <-chan struct{}
	// PublishFence protects the wire write after connection and policy checks.
	PublishFence  func(context.Context, func() error) error
	ObserverError func(error)
}

type subscriptionNotice struct {
	endpoint string
	event    *nostr.Event
	stream   int
	ready    bool
}
type receipt struct {
	endpoint string
	frame    relay.Frame
	err      error
}

// Run observes one persisted allocation. Start expiry suppresses retransmission
// but does not close either subscription or make the job eligible for retry.
// On recovery, alreadyReceived is derived from persisted relay receipts, not
// from whether an old socket write appeared to succeed.
func (d Delivery) Run(ctx context.Context, a SignedAllocation, alreadyReceived bool) error {
	return d.run(ctx, a, alreadyReceived, resendInterval)
}

func (d Delivery) run(ctx context.Context, a SignedAllocation, alreadyReceived bool, interval time.Duration) error {
	if d.Dialer == nil || d.Observe == nil || d.Receipt == nil || d.MayPublish == nil || interval <= 0 {
		return fmt.Errorf("incomplete allocation delivery")
	}
	var allocation, ad nostr.Event
	if json.Unmarshal(a.Raw, &allocation) != nil || json.Unmarshal(a.Advertisement, &ad) != nil || allocation.ID != a.ID {
		return fmt.Errorf("invalid persisted allocation")
	}
	b, err := wire.ParseAllocationBinding(&allocation, &ad, allocation.CreatedAt)
	if err != nil {
		return err
	}
	inboxes, err := normalizedRelays(b.InboxRelays)
	if err != nil || len(inboxes) == 0 {
		return fmt.Errorf("invalid persisted provider inboxes")
	}
	endpoints, err := normalizedRelays(b.ResultRelays)
	if err != nil || len(endpoints) == 0 {
		return fmt.Errorf("invalid persisted result relays")
	}
	// Derive all wire topics and destinations from the signed allocation rather
	// than trusting a second potentially divergent copy of its binding.
	topics := []nostr.Filter{
		{Kinds: []nostr.Kind{wire.JobResult}, Authors: []nostr.PubKey{ad.PubKey}, Tags: nostr.TagMap{"q": {allocation.ID.Hex()}}, Since: allocation.CreatedAt},
		{Kinds: []nostr.Kind{wire.JobProgress}, Authors: []nostr.PubKey{ad.PubKey}, Tags: nostr.TagMap{"d": {allocation.ID.Hex()}}, Since: allocation.CreatedAt},
	}
	life, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	notices := make(chan subscriptionNotice, 64)
	for _, endpoint := range endpoints {
		for i, topic := range topics {
			wg.Go(func() { d.subscribe(life, endpoint, i, topic, notices) })
		}
	}
	ready := map[string]uint8{}
	receipts := make(chan receipt, len(inboxes))
	busy := 0
	parked := map[string]bool{}
	cooldown := map[string]time.Time{}
	var nextSend <-chan time.Time
	var retry *time.Timer
	defer func() {
		if retry != nil {
			retry.Stop()
		}
	}()
	schedule := func() {
		if alreadyReceived || !time.Now().Add(interval).Before(b.Expires.Time()) {
			nextSend = nil
			return
		}
		if retry == nil {
			retry = time.NewTimer(interval)
		} else {
			retry.Reset(interval)
		}
		nextSend = retry.C
	}
	publish := func() error {
		if alreadyReceived || busy > 0 || !time.Now().Before(b.Expires.Time()) {
			return nil
		}
		for _, endpoint := range endpoints {
			if ready[endpoint] != 3 {
				return nil
			}
		}
		allowed, err := d.MayPublish(life)
		if err != nil || !allowed {
			if err == nil {
				schedule()
			}
			return err
		}
		nextSend = nil
		for _, endpoint := range inboxes {
			if parked[endpoint] || time.Now().Before(cooldown[endpoint]) {
				continue
			}
			busy++
			wg.Go(func() {
				deadline := time.Now().Add(interval)
				if b.Expires.Time().Before(deadline) {
					deadline = b.Expires.Time()
				}
				frame, err := d.publish(life, endpoint, a.Raw, deadline)
				select {
				case receipts <- receipt{endpoint, frame, err}:
				case <-life.Done():
				}
			})
		}
		schedule()
		return nil
	}
	pendingFirst := !alreadyReceived
	for {
		var permission <-chan struct{}
		if d.AuthorizationWake != nil && nextSend == nil && !alreadyReceived {
			permission = d.AuthorizationWake()
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-permission:
			if err := publish(); err != nil {
				return err
			}
		case n := <-notices:
			if n.event != nil {
				accepted, terminal, err := d.Observe(life, *n.event, n.endpoint)
				if err != nil {
					return err
				}
				if accepted {
					alreadyReceived = true
					nextSend = nil
				}
				if terminal {
					return nil
				}
				continue
			}
			if n.ready {
				ready[n.endpoint] |= 1 << n.stream
			} else {
				ready[n.endpoint] &^= 1 << n.stream
			}
			if ready[n.endpoint] == 3 && pendingFirst {
				if err := publish(); err != nil {
					return err
				}
				if busy > 0 {
					pendingFirst = false
				}
			}
		case r := <-receipts:
			busy--
			if err := d.Receipt(life, r.endpoint, r.frame, r.err); err != nil {
				return err
			}
			if r.err == nil && r.frame.OK {
				// Pinned provider client stops sends when any inbox ACKs. This
				// is delivery, not provider admission or execution evidence.
				alreadyReceived = true
				nextSend = nil
			} else if relay.ParkPeer(r.err) {
				parked[r.endpoint] = true
			} else if relay.RateLimited(r.err) {
				cooldown[r.endpoint] = time.Now().Add(65 * time.Second)
			}
		case <-nextSend:
			nextSend = nil
			if err := publish(); err != nil {
				return err
			}
			if nextSend == nil {
				schedule()
			}
		}
	}
}

func (d Delivery) publish(ctx context.Context, endpoint string, raw []byte, deadline time.Time) (relay.Frame, error) {
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if _, err := d.Dialer.Probe(ctx, endpoint); relay.ParkPeer(err) || relay.RateLimited(err) {
		return relay.Frame{}, err
	}
	s, err := d.Dialer.Connect(ctx, endpoint)
	if err != nil {
		return relay.Frame{}, err
	}
	defer s.Close()
	allowed, err := d.MayPublish(ctx)
	if err != nil {
		return relay.Frame{}, err
	}
	if !allowed {
		return relay.Frame{}, errors.New("allocation handoff no longer authorized")
	}
	if err := ctx.Err(); err != nil {
		return relay.Frame{}, err
	}
	return s.PublishSignedJSONFenced(ctx, raw, d.PublishFence)
}

// WatchLateResults keeps one scoped retained/live result stream for a chunk
// of concluded allocations. No allocation is ever sent by this observer.
func (d Delivery) WatchLateResults(ctx context.Context, endpoint string, provider nostr.PubKey, ids []string, accept func(context.Context, nostr.Event) error) error {
	if len(ids) == 0 || len(ids) > 64 || d.Dialer == nil || accept == nil {
		return fmt.Errorf("invalid late result stream")
	}
	life, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	notices := make(chan subscriptionNotice, 64)
	defer func() { cancel(); <-done }()
	filter := nostr.Filter{Kinds: []nostr.Kind{wire.JobResult}, Authors: []nostr.PubKey{provider}, Tags: nostr.TagMap{"q": ids}}
	go func() { defer close(done); d.subscribe(life, endpoint, 0, filter, notices) }()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-done:
			return nil
		case notice := <-notices:
			if notice.event != nil {
				if err := accept(life, *notice.event); err != nil {
					return err
				}
			}
		}
	}
}

func (d Delivery) subscribe(ctx context.Context, endpoint string, stream int, filter nostr.Filter, out chan<- subscriptionNotice) {
	send := func(n subscriptionNotice) bool {
		select {
		case out <- n:
			return true
		case <-ctx.Done():
			return false
		}
	}
	delay := time.Second
	for ctx.Err() == nil {
		synced := false
		err := d.receive(ctx, endpoint, filter, func(frame relay.Frame) bool {
			switch frame.Type {
			case "EOSE":
				synced = true
				return send(subscriptionNotice{endpoint: endpoint, stream: stream, ready: true})
			case "CLOSED":
				return send(subscriptionNotice{endpoint: endpoint, stream: stream})
			case "EVENT":
				return send(subscriptionNotice{endpoint: endpoint, event: &frame.Event, stream: stream})
			}
			return true
		})
		if ctx.Err() != nil {
			return
		}
		if synced && !send(subscriptionNotice{endpoint: endpoint, stream: stream}) {
			return
		}
		if err != nil && d.ObserverError != nil {
			d.ObserverError(err)
		}
		var refusal *relay.Refusal
		if relay.ParkPeer(err) || errors.As(err, &refusal) && !relay.RateLimited(err) {
			return
		}
		wait := delay
		if relay.RateLimited(err) {
			wait = max(wait, 65*time.Second)
		}
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
		if synced {
			delay = time.Second
		} else {
			delay = min(delay*2, time.Minute)
		}
	}
}

func (d Delivery) receive(ctx context.Context, endpoint string, filter nostr.Filter, handle func(relay.Frame) bool) error {
	if _, err := d.Dialer.Probe(ctx, endpoint); relay.ParkPeer(err) || relay.RateLimited(err) {
		return err
	}
	s, err := d.Dialer.Connect(ctx, endpoint)
	if err != nil {
		return err
	}
	defer s.Close()
	sub, err := s.Subscribe(ctx, filter)
	if err != nil {
		return err
	}
	defer sub.Close()
	read, stopCatchup := context.WithTimeout(ctx, 30*time.Second)
	defer func() { stopCatchup() }()
	for {
		f, err := sub.Next(read)
		if err != nil {
			stopCatchup()
			return err
		}
		if !handle(f) {
			stopCatchup()
			return context.Cause(ctx)
		}
		switch f.Type {
		case "EOSE":
			stopCatchup()
			read = ctx
		case "CLOSED":
			retry, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = sub.RetryAuth(retry, f.Reason)
			cancel()
			stopCatchup()
			if err != nil {
				return err
			}
			read, stopCatchup = context.WithTimeout(ctx, 30*time.Second)
		}
	}
}
