package provisioner

import (
	"context"
	"fmt"
	"path/filepath"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/archiveplacement"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func (s *Service) ConfigureArchiveBudget(ctx context.Context) error {
	if !s.cfg.GRASP05Enabled {
		return nil
	}
	budget, err := archiveplacement.OpenBudget(s.cfg.DBPath+".archive-budget.json", s.cfg.GRASPArchiveMaxRepos, s.cfg.GRASPArchiveMaxBytes)
	if err != nil {
		return err
	}
	s.archiveBudget = budget
	// Seed existing archives on upgrade from the original archive implementation.
	mappings, err := s.store.ListMappings(ctx)
	if err != nil {
		return err
	}
	for _, m := range mappings {
		coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID}.String()
		d, err := s.store.ArchiveDisposition(ctx, coord)
		if err != nil {
			return err
		}
		switch d {
		case "archive":
			path := filepath.Join(s.cfg.GiteaRepositoriesDir, m.Owner, m.RepoName+".git")
			if !m.HookInstalled {
				path = ""
			}
			if err := s.ChargeArchive(ctx, coord, path, "", true); err != nil {
				return fmt.Errorf("account for existing archive %s: %w", coord, err)
			}
			if m.HookInstalled && !m.Migrating {
				if err := s.ApplyArchiveTransition(ctx, store.AdmissionRecord{Coordinate: coord, Disposition: d}); err != nil {
					return fmt.Errorf("lock existing archive %s: %w", coord, err)
				}
			}
		case "listed":
			if err := budget.Release(coord); err != nil {
				return err
			}
		}
	}
	return s.ReclaimArchiveReservations(ctx)
}

func (s *Service) ReclaimArchiveReservations(ctx context.Context) error {
	if s.archiveBudget == nil {
		return nil
	}
	for _, coord := range s.archiveBudget.Coordinates() {
		c, err := nostrauthz.ParseRepositoryCoordinate(coord)
		if err != nil {
			return err
		}
		pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		if err = s.WithRepositoryPlacement(pk, c.RepoID, func() error {
			used, err := s.store.ArchiveReservationInUse(ctx, coord)
			if err != nil || used {
				return err
			}
			pending, err := archiveplacement.CoordinatePending(archiveplacement.Directory(s.cfg.DBPath), coord)
			if err != nil || pending {
				return err
			}
			return s.archiveBudget.Release(coord)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ChargeArchive(ctx context.Context, coord, repository, incoming string, pendingArchive bool) error {
	if !s.cfg.GRASP05Enabled {
		return nil
	}
	if !pendingArchive {
		d, err := s.store.ArchiveDisposition(ctx, coord)
		if err != nil {
			return err
		}
		if d != "archive" {
			return nil
		}
	}
	if s.archiveBudget == nil {
		return fmt.Errorf("archive capacity ledger unavailable")
	}
	objects := ""
	if repository != "" {
		objects = filepath.Join(repository, "objects")
	}
	bytes, err := archiveplacement.RepositoryBytes(repository, incoming, objects)
	if err != nil {
		return err
	}
	return s.archiveBudget.Reserve(coord, bytes)
}

func (s *Service) ReleaseListedArchive(ctx context.Context, coord string) error {
	if s.archiveBudget == nil {
		return nil
	}
	c, err := nostrauthz.ParseRepositoryCoordinate(coord)
	if err != nil {
		return err
	}
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		return err
	}
	return s.WithRepositoryPlacement(pk, c.RepoID, func() error {
		d, err := s.store.ArchiveDisposition(ctx, coord)
		if err != nil {
			return err
		}
		if d == "listed" {
			return s.archiveBudget.Release(coord)
		}
		return nil
	})
}
