package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func bindArchiveAccess(cfg config.Config, policies *policy.Store, ledger *store.SQLiteStore) func() config.ArchiveLists {
	if !cfg.GRASP05Enabled {
		return nil
	}
	lists := func() config.ArchiveLists { return policies.ArchiveLists(cfg.ParityConfig) }
	ledger.ConfigureArchiveAccess(repoadmission.ArchiveBlacklist(lists), cfg.GRASPArchiveReadOnly)
	return lists
}

func hydrationProvisioner(enabled bool, provision *provisioner.Service, admission *repoadmission.Service) func(context.Context, *nostr.Event, string) error {
	if !enabled {
		return provision.HandleParityAnnouncement
	}
	return func(ctx context.Context, ev *nostr.Event, source string) error {
		d, err := admission.Evaluate(ctx, repoadmission.Input{Event: *ev, Origin: repoadmission.Sync, SourceRelay: source})
		if err != nil {
			return err
		}
		return provision.HandleAdmittedParityAnnouncement(ctx, ev, source, d.Disposition)
	}
}

func newParityHydrator(cfg config.Config, sync *proactivesync.Service, admission *repoadmission.Service, ledger *store.SQLiteStore, provision *provisioner.Service, profiles *profileRegistry) *proactivesync.Hydrator {
	h := proactivesync.NewHydrator(sync, admission, ledger, cfg.ProactiveSyncInterval)
	h.SetAnnouncementProvisioner(hydrationProvisioner(cfg.GRASP05Enabled, provision, admission))
	h.SetReady(profiles.git.Store)
	if cfg.GRASP05Enabled {
		h.SetArchiveAccounting(provision)
		profiles.archive.Store(true)
	}
	return h
}

var errArchiveHooksIncomplete = errors.New("some archive hooks are incomplete")

func refreshArchiveHooks(ctx context.Context, enabled bool, ledger *store.SQLiteStore, installer *hooks.Installer) error {
	mappings, err := ledger.ListMappings(ctx)
	if err != nil {
		return err
	}
	var problems []error
	for _, m := range mappings {
		if !m.HookInstalled || m.Migrating {
			if enabled {
				problems = append(problems, fmt.Errorf("repository %s/%s not ready for archive hook installation", m.Npub, m.RepoID))
			}
			continue
		}
		owner, repo := m.PhysicalRepositoryNames()
		if err := installer.RefreshArchiveAccess(owner, repo, m.Npub, m.RepoID); err != nil {
			return err
		}
	}
	if len(problems) > 0 {
		return errors.Join(append(problems, errArchiveHooksIncomplete)...)
	}
	return nil
}

func notifyArchivePolicyChanges(ctx context.Context, policies *policy.Store, admission *repoadmission.Service, ledger *store.SQLiteStore, logger *slog.Logger) {
	changed := policies.Changes()
	prior := policies.Current().Archive
	for {
		select {
		case <-ctx.Done():
			return
		case <-changed:
			changed = policies.Changes()
			next := policies.Current().Archive
			if !slices.Equal(prior.Blacklist, next.Blacklist) && len(prior.Blacklist) != 0 {
				wasBlocked := repoadmission.ArchiveBlacklist(func() config.ArchiveLists { return prior })
				if err := ledger.ResumeArchiveHydration(ctx, wasBlocked); err != nil && ctx.Err() == nil {
					logger.Warn("resume archive Git hydration after policy reload", "error", err)
				}
			}
			prior = next
			admission.NotifySyncPrerequisiteChange()
		}
	}
}
