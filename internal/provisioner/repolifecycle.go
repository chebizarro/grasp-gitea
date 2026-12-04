package provisioner

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ArchiveLifecyclePlacement re-resolves the current physical repository and
// shares the migration/ref-writer fence. Recovery owns the admission writer,
// so never wait for a placement lock: a placement owner may itself be waiting
// for that writer. An unavailable placement leaves the existing intent parked.
func (s *Service) ArchiveLifecyclePlacement(ctx context.Context, r store.LifecycleHeldRecord) error {
	return s.withQuiescedLifecyclePlacement(ctx, r.Coordinate, false, func(path string, _ int64) error {
		if path == "" {
			return nil
		} // No physical placement was provisioned.
		return repolifecycle.WriteArchive(ctx, filepath.Dir(s.cfg.DBPath), r.ArchivePath, path)
	})
}

func (s *Service) RollbackLifecycleState(ctx context.Context, coordinate string, ev nostr.Event, finalize func() error) error {
	return s.withQuiescedLifecyclePlacement(ctx, coordinate, true, func(path string, id int64) error {
		if path == "" {
			return repolifecycle.ErrIncompleteState
		}
		heads, err := s.store.ReflectedHeads(ctx, id)
		if err != nil {
			return err
		}
		if err := repolifecycle.ReconcileParkedRefs(ctx, path, ev, heads); err != nil {
			return err
		}
		return finalize()
	})
}

func (s *Service) withQuiescedLifecyclePlacement(ctx context.Context, coordinate string, reopening bool, fn func(string, int64) error) error {
	coord, err := nostrauthz.ParseRepositoryCoordinate(coordinate)
	if err != nil {
		return err
	}
	pk, err := nostr.PubKeyFromHex(coord.OwnerPubkey)
	if err != nil {
		return err
	}
	npub := nip19.EncodeNpub(pk)
	stripe := sha256.Sum256([]byte(npub + "\x00" + coord.RepoID))
	lock := &s.placementLocks[stripe[0]]
	if !lock.TryLock() {
		return errors.New("lifecycle repository placement is busy")
	}
	defer lock.Unlock()
	m, err := s.store.GetMapping(ctx, npub, coord.RepoID)
	if errors.Is(err, sql.ErrNoRows) {
		return fn("", 0)
	}
	if err != nil {
		return err
	}
	if m.Migrating {
		return errors.New("lifecycle repository placement is migrating")
	}
	name := m.RepoName
	if name == "" {
		name = m.RepoID
	}
	repo := filepath.Join(s.cfg.GiteaRepositoriesDir, m.Owner, name+".git")
	if reopening {
		if err := writeLifecycleQuiesceReceipt(repo); err != nil {
			return err
		}
	}
	if err := s.installer.QuiesceAt(m.Owner, name, npub, coord.RepoID); err != nil {
		return err
	}
	if err := s.installer.CheckQuiescentAt(m.Owner, name); err != nil {
		return err
	}
	if err := s.installer.VerifyMigrationAt(m.Owner, name, npub, coord.RepoID); err != nil {
		return err
	}
	opErr := fn(repo, m.GiteaRepoID)
	if opErr != nil && !errors.Is(opErr, repolifecycle.ErrIncompleteState) {
		return opErr
	}
	if err := s.installer.UnquiesceAt(m.Owner, name); err != nil {
		return err
	}
	if reopening {
		if err := removeLifecycleQuiesceReceipt(repo); err != nil {
			return err
		}
	}
	return opErr
}

const lifecycleQuiesceReceipt = ".grasp-lifecycle-quiesce"

func writeLifecycleQuiesceReceipt(repo string) error {
	f, err := os.OpenFile(filepath.Join(repo, lifecycleQuiesceReceipt), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	return syncLifecycleRepoDir(repo)
}

func removeLifecycleQuiesceReceipt(repo string) error {
	err := os.Remove(filepath.Join(repo, lifecycleQuiesceReceipt))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncLifecycleRepoDir(repo)
}

func syncLifecycleRepoDir(repo string) error {
	d, err := os.Open(repo)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// RecoverLifecycleQuiesce clears only bridge-owned revival markers after
// SQLite has made the installed view active. Parked views remain fenced.
func (s *Service) RecoverLifecycleQuiesce(ctx context.Context) error {
	coordinates, err := s.store.LifecycleReopenedCoordinates(ctx)
	if err != nil {
		return err
	}
	var failures error
	for _, raw := range coordinates {
		c, err := nostrauthz.ParseRepositoryCoordinate(raw)
		if err != nil {
			return err
		}
		pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		err = s.WithRepositoryPlacement(pk, c.RepoID, func() error {
			_, visible, err := s.store.RepositoryVisibility(ctx, raw)
			if err != nil || !visible {
				return err
			}
			m, err := s.store.GetMapping(ctx, nip19.EncodeNpub(pk), c.RepoID)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if m.Migrating {
				return nil
			}
			name := m.RepoName
			if name == "" {
				name = m.RepoID
			}
			repo := filepath.Join(s.cfg.GiteaRepositoriesDir, m.Owner, name+".git")
			if _, err := os.Stat(filepath.Join(repo, lifecycleQuiesceReceipt)); errors.Is(err, os.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
			if err := s.installer.UnquiesceAt(m.Owner, name); err != nil {
				return err
			}
			return removeLifecycleQuiesceReceipt(repo)
		})
		failures = errors.Join(failures, err)
	}
	return failures
}
