package proactivesync

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

type routeLane uint8

const (
	repoRoute routeLane = iota
	discoveryRoute
	learnedRoute
)

func routeClass(key string) routeLane {
	switch {
	case strings.HasPrefix(key, discoveryScope):
		return discoveryRoute
	case strings.HasPrefix(key, identityScope), strings.HasPrefix(key, liveMailboxScope), strings.HasPrefix(key, historyScope):
		return learnedRoute
	default:
		return repoRoute
	}
}

func peerClass(filters filtersByKey) routeLane {
	class := learnedRoute
	for key := range filters {
		class = min(class, routeClass(key))
	}
	return class
}

// Each lane has its own dial, pacing, and retained permits. Retained work
// is single-flight per lane/peer: maxAuthorPeers therefore also bounds
// simultaneous dials and history passes attributable to any one list.
type overlayLane struct {
	dialing, history, spacing chan struct{}
	lastStart                 time.Time
}

func newOverlayLane(workers int) overlayLane {
	return overlayLane{dialing: make(chan struct{}, workers), history: make(chan struct{}, workers), spacing: make(chan struct{}, 1)}
}

func (l *overlayLane) pace(ctx context.Context, clock plannerClock) error {
	return paceRelayStart(ctx, clock, l.spacing, &l.lastStart)
}

// Reserve live and retained REQ slots before mailbox routes are started.
// Each lane can own one retained pass (up to two transport routes). The
// repository plan remains authoritative even if a peer advertises a lower cap.
func sessionFilters(filters filtersByKey, caps relay.Capabilities) filtersByKey {
	limit := relay.MaxSessionRoutes
	if caps.Limitation.MaxSubscriptions > 0 {
		limit = min(limit, caps.Limitation.MaxSubscriptions)
	}
	selected := make(filtersByKey)
	used := 0
	reserved := [3]bool{}
	for key, filter := range filters {
		if routeClass(key) == repoRoute {
			selected[key] = filter
			used++
			reserved[repoRoute] = true
		}
	}
	if reserved[repoRoute] {
		used += 2
	}
	keys := slices.Sorted(maps.Keys(filters))
	for _, lane := range []routeLane{discoveryRoute, learnedRoute} {
		for _, key := range keys {
			if routeClass(key) != lane {
				continue
			}
			cost := 0
			if !strings.HasPrefix(key, historyScope) {
				cost++
			}
			if !reserved[lane] {
				cost += 2
			}
			if used+cost <= limit {
				used += cost
				reserved[lane] = true
				selected[key] = filters[key]
			}
		}
	}
	return selected
}

func mailboxRetryDelay(err error, backoff time.Duration) time.Duration {
	if relay.RateLimited(err) {
		return max(65*time.Second, backoff)
	}
	var refusal *relay.Refusal
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &refusal) && strings.HasPrefix(refusal.Reason, "error:") {
		return backoff
	}
	return 0
}

func (p *subscriptionPlanner) runMailboxFilter(ctx context.Context, endpoint, key string, f nostr.Filter, session *relay.Session, caps relay.Capabilities, history chan struct{}) {
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		err := p.runFilter(ctx, endpoint, key, f, session, caps, history, nil)
		if err == nil || ctx.Err() != nil || session.Err() != nil {
			return
		}
		// A REQ failure never owns the socket. Only a transient failure
		// retries, and only this route retries; healthy live REQs stay put.
		p.scopeReady(scopeIdentity{endpoint, key}, coverageState{})
		delay := mailboxRetryDelay(err, backoff)
		p.logger.Warn("GRASP-03 route unready", "filter", key, "retry", delay > 0)
		if delay == 0 || p.clock.wait(ctx, delay) != nil {
			return
		}
		backoff = min(backoff*2, time.Hour)
	}
}

func (p *subscriptionPlanner) historyGate(class routeLane) chan struct{} {
	if class == repoRoute {
		return p.history
	}
	return p.overlayLanes[class].history
}

func (p *subscriptionPlanner) scopeReady(id scopeIdentity, state coverageState) {
	p.coverage.ready(id, state)
	p.mailboxCoverage.ready(id, state)
}

func (p *subscriptionPlanner) routeRetainedPass(ctx context.Context, session *relay.Session, f nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, process relay.ProcessEvent, save func(context.Context, relay.Frontier) error, key string) error {
	class := routeClass(key)
	if err := permit(ctx, peerHistory); err != nil {
		return err
	}
	defer func() { <-peerHistory }()
	gate := p.historyGate(class)
	if err := permit(ctx, gate); err != nil {
		return err
	}
	defer func() { <-gate }()
	if class == repoRoute {
		return session.CatchUp(ctx, f, caps, p.admission.WalkVisible, process, save)
	}
	if strings.HasPrefix(key, historyScope) || strings.HasPrefix(key, liveMailboxScope) {
		return session.CatchUpReferences(ctx, f, caps, p.admission.WalkVisible, process, save)
	}
	if err := session.LatestReplaceable(ctx, f, caps, process); err != nil {
		return err
	}
	return save(ctx, relay.Frontier{HistoryComplete: true})
}

func (p *subscriptionPlanner) mailboxHistory(ctx context.Context, session *relay.Session, f nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, process relay.ProcessEvent, save func(context.Context, relay.Frontier) error, id scopeIdentity) error {
	defer p.scopeReady(id, coverageState{})
	for ctx.Err() == nil {
		changed := p.admission.SyncPrerequisiteChanges()
		err := p.routeRetainedPass(ctx, session, f, caps, peerHistory, process, save, id.filter)
		switch {
		case errors.Is(err, relay.ErrEventDeferred):
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-changed:
				continue
			}
		case errors.Is(err, relay.ErrHistoryIncomplete):
			p.logger.Warn("mailbox history incomplete", "filter", id.filter)
		case err != nil:
			return err
		default:
			// There is no live requirement for this source. The REQ was
			// closed by catch-up; keep its result until the route changes.
			p.scopeReady(id, coverageState{live: true, retained: true})
		}
		<-ctx.Done()
	}
	return ctx.Err()
}
