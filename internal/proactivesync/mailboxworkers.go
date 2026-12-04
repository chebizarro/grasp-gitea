package proactivesync

import (
	"context"
	"errors"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func (p *subscriptionPlanner) scopeReady(id scopeIdentity, state coverageState) {
	p.coverage.ready(id, state)
	p.mailboxCoverage.ready(id, state)
}

func (p *subscriptionPlanner) routeRetainedPass(ctx context.Context, session *relay.Session, f nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, process relay.ProcessEvent, save func(context.Context, relay.Frontier) error, key string) error {
	if !strings.HasPrefix(key, identityScope) {
		return p.retainedPass(ctx, session, f, caps, peerHistory, process, save)
	}
	if err := permit(ctx, peerHistory); err != nil {
		return err
	}
	defer func() { <-peerHistory }()
	if err := permit(ctx, p.history); err != nil {
		return err
	}
	defer func() { <-p.history }()
	if err := session.LatestReplaceable(ctx, f, caps, process); err != nil {
		return err
	}
	return save(ctx, relay.Frontier{HistoryComplete: true})
}

func (p *subscriptionPlanner) mailboxHistory(ctx context.Context, session *relay.Session, f nostr.Filter, caps relay.Capabilities, peerHistory chan struct{}, process relay.ProcessEvent, save func(context.Context, relay.Frontier) error, id scopeIdentity) error {
	defer p.scopeReady(id, coverageState{})
	for ctx.Err() == nil {
		changed := p.admission.SyncPrerequisiteChanges()
		err := p.retainedPass(ctx, session, f, caps, peerHistory, process, save)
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
