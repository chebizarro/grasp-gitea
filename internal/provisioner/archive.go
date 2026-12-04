package provisioner

import (
	"context"
	"errors"
	"fmt"

	"github.com/sharegap/grasp-gitea/internal/archiveplacement"
	"github.com/sharegap/grasp-gitea/internal/gitea"
)

func (s *Service) createParityRepository(ctx context.Context, owner, name, coordinate string) (gitea.Repository, error) {
	// Do not suppress a native repository we cannot prove belongs to the
	// bridge. Under ambiguous failures it remains reserved, never adopted.
	if _, err := s.gitea.GetRepo(ctx, owner, name); err == nil {
		return gitea.Repository{}, fmt.Errorf("unlinked repository %s/%s already exists", owner, name)
	} else {
		var response *gitea.HTTPError
		if !errors.As(err, &response) || response.StatusCode != 404 {
			return gitea.Repository{}, err
		}
	}
	dir := archiveplacement.Directory(s.cfg.DBPath)
	if err := archiveplacement.Reserve(dir, owner, name, coordinate); err != nil {
		return gitea.Repository{}, err
	}
	repo, err := s.gitea.CreateRepo(ctx, owner, name)
	var response *gitea.HTTPError
	if errors.As(err, &response) && response.StatusCode == 409 {
		err = errors.Join(err, archiveplacement.Release(dir, owner, name, coordinate))
	}
	return repo, err
}

func (s *Service) releaseParityRepository(owner, name, coordinate string) error {
	return archiveplacement.Release(archiveplacement.Directory(s.cfg.DBPath), owner, name, coordinate)
}
