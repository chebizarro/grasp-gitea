package grasp06

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// RetireLifecycleSubmission replays an exact, already-suppressed signed
// binding through the scratch reaper. It does not touch the hosted target.
func (s *Service) RetireLifecycleSubmission(ctx context.Context, target store.LifecycleHeldRecord) error {
	known, err := s.ledger.IsContributorAdmission(ctx, target.ID)
	if err != nil || !known || target.Phase != "holding" {
		return err
	}
	coordinate, err := nostrauthz.ParseRepositoryCoordinate(target.Coordinate)
	if err != nil {
		return err
	}
	var ev nostr.Event
	if err := json.Unmarshal(target.Raw, &ev); err != nil || ev.ID.Hex() != target.ID {
		return ErrBinding
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row, err := s.ledger.Submission(ctx, target.ID)
	if err == nil {
		if row.Submitter != ev.PubKey.Hex() || row.Commit != commitOf(ev) || row.Target != target.Coordinate || row.Identifier != coordinate.RepoID {
			return ErrBinding
		}
		if err = s.ledger.ExpireLifecycleSubmission(ctx, row); err != nil {
			return err
		}
		if err = s.removeExpiredBinding(ctx, row); err != nil {
			return err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	candidates, err := s.ledger.SubmissionCandidates(ctx, ev.PubKey.Hex(), coordinate.RepoID)
	if err != nil {
		return err
	}
	for _, c := range candidates {
		if c.ID == target.ID {
			if err := s.removeCandidate(ctx, c); err != nil {
				return err
			}
		}
	}
	return nil
}
