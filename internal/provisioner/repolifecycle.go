package provisioner

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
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
	return s.withQuiescedLifecyclePlacement(ctx, r.Coordinate, func(path string, _ int64) error {
		if path == "" {
			return nil
		} // No physical placement was provisioned.
		return repolifecycle.WriteArchive(ctx, filepath.Dir(s.cfg.DBPath), r.ArchivePath, path)
	})
}

func (s *Service) RollbackLifecycleState(ctx context.Context, coordinate string, ev nostr.Event) error {
	return s.withQuiescedLifecyclePlacement(ctx, coordinate, func(path string, id int64) error {
		if path == "" {
			return repolifecycle.ErrIncompleteState
		}
		heads, err := s.store.ReflectedHeads(ctx, id)
		if err != nil {
			return err
		}
		return repolifecycle.ReconcileParkedRefs(ctx, path, ev, heads)
	})
}

func (s *Service) withQuiescedLifecyclePlacement(ctx context.Context, coordinate string, fn func(string, int64) error) error {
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
	if err := s.installer.QuiesceAt(m.Owner, name, npub, coord.RepoID); err != nil {
		return err
	}
	if err := s.installer.CheckQuiescentAt(m.Owner, name); err != nil {
		return err
	}
	repo := filepath.Join(s.cfg.GiteaRepositoriesDir, m.Owner, name+".git")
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
	return opErr
}
