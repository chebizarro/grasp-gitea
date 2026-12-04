package main

import (
	"context"
	"log/slog"
	"net/http"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/grasp06"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func initContributor(cfg config.Config, ledger *store.SQLiteStore, logger *slog.Logger, profiles *profileRegistry) error {
	if !cfg.GRASP06Enabled {
		return nil
	}
	var err error
	profiles.submissions, err = grasp06.New(cfg.GRASSPRSRoot, cfg.GraspPublicURL, cfg.GRASSPRSMaxPushBytes, cfg.GRASSPRSMaxDiskBytes, int(cfg.GRASSPRSMaxRefs), ledger, logger)
	return err
}

func (profiles *profileRegistry) contributorPolicy() *repoadmission.ContributorPolicy {
	if profiles == nil || profiles.submissions == nil {
		return nil
	}
	return profiles.submissions.Policy()
}

func (profiles *profileRegistry) serveContributor(w http.ResponseWriter, r *http.Request) {
	if !profiles.contributorReady() {
		http.NotFound(w, r)
		return
	}
	profiles.submissions.ServeHTTP(w, r)
}

func contributorMirror(s *grasp06.Service, cfg config.Config, provision *provisioner.Service, admission *repoadmission.Service) func(context.Context, repoadmission.FeedItem) error {
	return func(ctx context.Context, item repoadmission.FeedItem) error {
		return s.Mirror(ctx, item, cfg.GiteaRepositoriesDir, func(c nostrauthz.RepositoryCoordinate, fn func() error) error {
			owner, err := nostr.PubKeyFromHex(c.OwnerPubkey)
			if err != nil {
				return err
			}
			return provision.WithRepositoryPlacement(owner, c.RepoID, fn)
		}, admission)
	}
}
