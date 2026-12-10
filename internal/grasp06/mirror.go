package grasp06

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"

	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
)

// Mirror consumes only the finalized feed. Transfer is local and one-way;
// there is no dependency from PR admission back to this operation.
func (s *Service) Mirror(ctx context.Context, item repoadmission.FeedItem, repositories string, placement repoadmission.PlacementGate, admission *repoadmission.Service) error {
	if !item.Visible {
		return nil
	}
	if item.Event.Kind == repolifecycle.KindDeletion || item.Event.Kind == repolifecycle.KindVanish {
		// Wake scratch cleanup even for a gate against an unsigned nomination.
		s.Wake()
		return nil
	}
	target, claimed, err := s.Match(item.Event)
	if err != nil || !claimed || target != item.Coordinate {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, gitDeadline)
	defer cancel()
	return placement(target, func() error {
		parked, err := s.ledger.IsCoordinateParked(ctx, target.String())
		if err != nil || parked {
			return err
		}
		a, err := s.ledger.Admission(ctx, item.Event.ID.Hex())
		if err != nil {
			return err
		}
		if a.Phase != "active" {
			return nil
		}
		_, visible, err := admission.Visible(ctx, item.Event)
		if err != nil || !visible {
			return err
		}
		row, err := s.ledger.Submission(ctx, a.ID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil // legacy admission predating the contributor profile
		}
		if err != nil {
			return err
		}
		if row.Phase != "active" || row.Target != target.String() || row.Submitter != item.Event.PubKey.Hex() || row.Identifier != target.RepoID || row.Commit != commitOf(item.Event) {
			return ErrBinding
		}
		announced, err := admission.CurrentTargetAnnouncement(ctx, target)
		if err != nil || !announced {
			return err
		}
		mapping, err := s.ledger.GetProvisionedMappingByRepoAddr(ctx, target.OwnerPubkey, target.RepoID)
		if err != nil {
			return err
		} // a visible target may still be provisioning
		if mapping.Migrating {
			return errors.New("mirror placement is migrating")
		}
		if mapping.GiteaRepoID <= 0 || mapping.Owner == "" || mapping.RepoName == "" {
			return nil
		}
		// Leave read-only archives to archive reconciliation. Recheck both
		// visibility and write policy under the same placement fence.
		_, visible, writable, err := s.ledger.RepositoryAccess(ctx, target.String())
		if err != nil || !visible || !writable {
			return err
		}
		// Gitea stores the physical owner and repository in lower case even
		// when its API retains the display name. This is not an alias for
		// a contributor identifier, whose spelling remains exact.
		owner, repo := mapping.PhysicalRepositoryNames()
		path := filepath.Join(repositories, owner, repo+".git")
		if err = realDir(filepath.Dir(path), false); err != nil {
			return err
		}
		if err = realDir(path, false); err != nil {
			return err
		}
		s.viewMu.RLock()
		defer s.viewMu.RUnlock()
		if _, visible, err := admission.Visible(ctx, item.Event); err != nil || !visible {
			return err
		}
		source, err := s.repo(scope{row.Submitter, row.Identifier}, false)
		if err != nil {
			return err
		}
		ref := refPrefix + row.ID
		prior, err := s.git(ctx, path, "for-each-ref", "--format=%(objectname) %(symref)", ref)
		if err != nil {
			return err
		}
		if len(prior) != 0 && string(prior) != row.Commit+" \n" {
			s.logger.Warn("GRASP-06 mirror refused conflicting hosted ref", "event", row.ID)
			return nil
		}
		// Journal before importing objects, not just before writing the ref.
		// A racing tombstone can now fence object reads even if it wins while
		// the transfer is in progress and the destination ref is still absent.
		if err = admission.TrackPRRef(ctx, target, row.ID, row.Commit); err != nil {
			return err
		}
		if _, visible, err := admission.Visible(ctx, item.Event); err != nil || !visible {
			return err
		}
		if len(prior) == 0 {
			if err = s.transferWithLimit(ctx, source, path, ref, row.Commit, 0); err != nil {
				return err
			}
		}
		return s.setRef(ctx, path, ref, row.Commit)
	})
}
