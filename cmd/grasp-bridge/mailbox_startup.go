package main

import (
	"context"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

type relayProfileReadiness interface {
	relayReady(live, retained bool)
	mailboxReady(live, retained bool)
}

func (p *profileRegistry) mailboxReady(live, retained bool) { p.mailbox.Store(live && retained) }

func runBridgeRelaySubscriptions(ctx context.Context, cfg config.Config, svc *proactivesync.Service, client proactivesync.PeerTransport, admission *repoadmission.Service, store relay.FrontierStore, changes func() <-chan struct{}, profiles relayProfileReadiness, self ...string) error {
	var mailbox *proactivesync.MailboxOptions
	if cfg.GRASP02Enabled && cfg.GRASP03Enabled {
		mailbox = &proactivesync.MailboxOptions{
			UserIndex: cfg.RelayURLs, Bootstrap: cfg.GRASP03BootstrapRelays, DiscoveryOnly: cfg.GRASP08Enabled,
			Ready: profiles.mailboxReady,
		}
	}
	return svc.RunSubscriptionsWithMailbox(ctx, client, admission, store, changes, profiles.relayReady, mailbox, self...)
}
