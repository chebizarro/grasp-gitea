package graspprivate

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

type PeerTransport struct {
	*relay.Client               // guarded, with the service signer
	Discovery     *relay.Client // guarded, intentionally unsigned
	Members       *Members
}

func (p PeerTransport) ConnectPrivatePeer(ctx context.Context, endpoint string, caps relay.Capabilities, probeErr error, discovery bool) (*relay.Session, error) {
	if probeErr == nil {
		p.Members.Observe(endpoint, caps)
	}
	if discovery {
		if slices.Contains(caps.Profiles, "GRASP-08") {
			return nil, &relay.Refusal{Reason: "restricted: private peer is not a public identity index"}
		}
		return p.Discovery.Connect(ctx, endpoint)
	}
	if probeErr != nil {
		return nil, probeErr
	}
	if !PrivatePeer(endpoint, caps) {
		return nil, &relay.Refusal{Reason: "restricted: peer has not advertised private service"}
	}
	return p.Members.ConnectApproved(ctx, p.Client, endpoint)
}

func (m *Members) ConnectApproved(ctx context.Context, client *relay.Client, endpoint string) (*relay.Session, error) {
	ctx, cancel := context.WithCancel(ctx)
	m.visibilityMu.RLock()
	m.mu.Lock()
	m.expireLocked(time.Now())
	observation := m.owners[endpoint]
	if observation == nil {
		m.mu.Unlock()
		m.visibilityMu.RUnlock()
		cancel()
		return nil, errors.New("private peer is not a current approved destination")
	}
	release := m.attach(&memberSession{key: observation.key, endpoint: endpoint, cancel: cancel})
	m.mu.Unlock()
	m.visibilityMu.RUnlock()
	session, err := client.Connect(ctx, endpoint)
	if err != nil {
		cancel()
		release()
		return nil, err
	}
	go func() { <-session.Done(); cancel(); release() }()
	return session, nil
}

// RefreshReferences is a local accepted-index read, not a network query. It
// recomputes reference counts so replacement, parking, and restoration use
// exactly the same visibility predicate as REQ.
func (m *Members) RefreshReferences(ctx context.Context, admission *repoadmission.Service, self string) (time.Time, error) {
	m.refreshMu.Lock()
	defer m.refreshMu.Unlock()
	// Bound the local scan while an announcement transition fences derived
	// membership. An incomplete snapshot must never preserve old authority.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	refs := make(map[string]int)
	refExpiry := make(map[string]time.Time)
	var expiry time.Time
	err := admission.WalkVisibleCoordinates(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}}, func(ev nostr.Event, _ string) {
		var at time.Time
		if ts := nip40.GetExpiration(ev.Tags); ts > 0 {
			at = time.Unix(int64(ts), 0)
			if expiry.IsZero() || at.Before(expiry) {
				expiry = at
			}
		}
		for _, tag := range ev.Tags {
			if len(tag) == 0 || tag[0] != "relays" {
				continue
			}
			for _, raw := range tag[1:] {
				endpoint, err := relay.NormalizeEndpoint(raw)
				if err == nil && endpoint != self && strings.HasPrefix(endpoint, "wss://") {
					last := refExpiry[endpoint]
					if refs[endpoint] == 0 || at.IsZero() || (!last.IsZero() && at.After(last)) {
						refExpiry[endpoint] = at
					}
					refs[endpoint]++
				}
			}
		}
	})
	if err != nil {
		m.SetReferences(nil)
		return expiry, err
	}
	m.setReferences(refs, refExpiry)
	return expiry, nil
}

func (m *Members) RunReferences(ctx context.Context, admission *repoadmission.Service, self string) error {
	defer m.SetReferences(nil)
	for ctx.Err() == nil {
		changed := admission.SyncPrerequisiteChanges()
		expiry, err := m.RefreshReferences(ctx, admission, self)
		if err != nil {
			return err
		}
		var deadline <-chan time.Time
		var timer *time.Timer
		if !expiry.IsZero() {
			timer = time.NewTimer(time.Until(expiry))
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
		case <-changed:
		case <-deadline:
		}
		if timer != nil {
			timer.Stop()
		}
	}
	return ctx.Err()
}

// Probe independently of the subscription capacity: even a referenced peer
// outside the live-route budget contributes its owner when confirmed. Retry
// failed discovery with bounded backoff, and renew successful capability
// observations before expiry. Neither mechanism queries event history.
func (m *Members) RunProbes(ctx context.Context, probe func(context.Context, string) (relay.Capabilities, error)) {
	type attempt struct {
		after time.Time
		delay time.Duration
	}
	tried := make(map[string]attempt)
	for ctx.Err() == nil {
		m.mu.RLock()
		wake := m.referencesChanged
		for peer := range tried {
			if m.refs[peer] == 0 {
				delete(tried, peer)
			}
		}
		var next string
		var after time.Time
		for peer := range m.refs {
			a := tried[peer]
			if next == "" || a.after.Before(after) {
				next, after = peer, a.after
			}
		}
		m.mu.RUnlock()
		if next != "" && !time.Now().Before(after) {
			caps, err := probe(ctx, next)
			if err == nil {
				m.Observe(next, caps)
				tried[next] = attempt{after: time.Now().Add(peerObservationTTL / 2)}
			} else {
				delay := min(time.Hour, max(5*time.Second, tried[next].delay*2))
				if relay.RateLimited(err) {
					delay = max(delay, 65*time.Second)
				}
				tried[next] = attempt{after: time.Now().Add(delay), delay: delay}
			}
			// Bound probe start rate independently of the sync planner.
			after = time.Now().Add(250 * time.Millisecond)
		}
		var deadline <-chan time.Time
		var timer *time.Timer
		if next != "" {
			timer = time.NewTimer(time.Until(after))
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
		case <-wake:
		case <-deadline:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}
