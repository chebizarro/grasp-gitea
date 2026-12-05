package provisioner

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/archiveplacement"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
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
	repo, err := s.createRepository(ctx, owner, name)
	var response *gitea.HTTPError
	if errors.As(err, &response) && response.StatusCode == 409 {
		err = errors.Join(err, archiveplacement.Release(dir, owner, name, coordinate))
	}
	return repo, err
}

// ApplyArchiveTransition runs after the relay journal intent and before its
// visibility transaction. The operation is safe to replay during recovery.
func (s *Service) ApplyArchiveTransition(ctx context.Context, a store.AdmissionRecord) error {
	if !s.cfg.GRASP05Enabled || a.Coordinate == "" || a.Disposition == "maintainer" {
		return nil
	}
	prior, err := s.store.ArchiveDisposition(ctx, a.Coordinate)
	if err != nil {
		return err
	}
	archived := func(disposition string) bool {
		return disposition == "delisted" || (s.cfg.GRASPArchiveReadOnly && disposition == "archive")
	}
	want := archived(a.Disposition)
	if !want && prior != "archive" && prior != "delisted" {
		return nil
	}
	c, err := nostrauthz.ParseRepositoryCoordinate(a.Coordinate)
	if err != nil {
		return err
	}
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return err
	}
	m, err := s.store.GetMapping(ctx, nip19.EncodeNpub(pk), c.RepoID)
	if err != nil {
		return err
	}
	if m.Migrating || m.GiteaRepoID <= 0 || !m.HookInstalled {
		return errors.New("Gitea repository placement is incomplete")
	}
	repo, err := s.gitea.GetRepo(ctx, m.Owner, m.RepoName)
	if err != nil {
		return err
	}
	if repo.ID != m.GiteaRepoID {
		return errors.New("Gitea repository identity changed")
	}
	if err := s.sealPrivateRepository(ctx, m.Owner, m.RepoName, repo); err != nil {
		return err
	}
	sealID := archiveSealID(a.Coordinate, m.GiteaRepoID)
	if want {
		if err := s.setManagedArchive(ctx, m.Owner, m.RepoName, sealID, repo.Archived, true); err != nil {
			return err
		}
	} else if !s.cfg.GRASPArchiveReadOnly && prior == "archive" {
		owned, err := archiveplacement.Owned(s.archiveSealDir(), m.Owner, m.RepoName, sealID)
		if err != nil {
			return err
		}
		if !owned {
			return nil
		}
	}
	if m.TenantHost != "" {
		link, err := s.authStore.GetIdentityLinkByPubkey(ctx, m.Pubkey)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if link.GiteaUser != "" {
			permission := "write"
			if want {
				permission = "read"
			}
			if err := s.gitea.AddOrUpdateCollaborator(ctx, m.Owner, m.RepoName, link.GiteaUser, permission); err != nil {
				return err
			}
		}
	}
	if !want {
		return s.setManagedArchive(ctx, m.Owner, m.RepoName, sealID, repo.Archived, false)
	}
	return nil
}

func archiveSealID(coord string, id int64) string { return coord + "\n" + strconv.FormatInt(id, 10) }

func (s *Service) archiveSealDir() string { return s.cfg.DBPath + ".archive-seals" }

// Record ownership before flipping the Gitea flag. Only clear bridge-owned
// flags; a repository archived by an operator is not ours to unarchive.
func (s *Service) setManagedArchive(ctx context.Context, owner, repo, coord string, current, want bool) error {
	dir := s.archiveSealDir()
	if want {
		if current {
			return nil
		}
		if err := archiveplacement.Reserve(dir, owner, repo, coord); err != nil {
			return err
		}
		return s.gitea.SetRepoArchived(ctx, owner, repo, true)
	}
	owned, err := archiveplacement.Owned(dir, owner, repo, coord)
	if err != nil || !owned {
		return err
	}
	if current {
		if err := s.gitea.SetRepoArchived(ctx, owner, repo, false); err != nil {
			return err
		}
	}
	return archiveplacement.Release(dir, owner, repo, coord)
}

func (s *Service) releaseParityRepository(owner, name, coordinate string) error {
	return archiveplacement.Release(archiveplacement.Directory(s.cfg.DBPath), owner, name, coordinate)
}
