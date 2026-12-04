package provisioner

import (
	"context"
	"errors"

	"github.com/sharegap/grasp-gitea/internal/gitea"
)

func (s *Service) createRepository(ctx context.Context, owner, name string) (gitea.Repository, error) {
	return s.gitea.CreateRepoWithVisibility(ctx, owner, name, s.cfg.GRASP08Enabled)
}

func (s *Service) sealPrivateRepository(ctx context.Context, owner, name string, repo gitea.Repository) error {
	if !s.cfg.GRASP08Enabled {
		return nil
	}
	if s.cfg.GitBackendUser == "" || s.cfg.GitBackendPassword == "" || repo.ID <= 0 {
		return errors.New("private Git backend identity or repository identity missing")
	}
	if !repo.Private {
		if err := s.gitea.SetRepoPrivate(ctx, owner, name); err != nil {
			return err
		}
		sealed, err := s.gitea.GetRepo(ctx, owner, name)
		if err != nil || sealed.ID != repo.ID || !sealed.Private {
			return errors.New("mapped Gitea repository is not confirmed private")
		}
	}
	permission := "write"
	// Archive state is enforced independently by the archive route and hook.
	// The backend identity needs read access even while an archive is sealed.
	return s.gitea.AddOrUpdateCollaborator(ctx, owner, name, s.cfg.GitBackendUser, permission)
}

func (s *Service) ReconcilePrivateRepositories(ctx context.Context) error {
	if !s.cfg.GRASP08Enabled {
		return nil
	}
	if err := s.gitea.SealPublicRepositories(ctx); err != nil {
		return err
	}
	mappings, err := s.store.ListMappings(ctx)
	if err != nil {
		return err
	}
	for _, m := range mappings {
		if m.GiteaRepoID <= 0 {
			continue
		}
		repo, err := s.gitea.GetRepo(ctx, m.Owner, m.RepoName)
		if err != nil {
			return err
		}
		if repo.ID != m.GiteaRepoID {
			return errors.New("mapped Gitea repository identity changed")
		}
		if err := s.sealPrivateRepository(ctx, m.Owner, m.RepoName, repo); err != nil {
			return err
		}
	}
	return nil
}
