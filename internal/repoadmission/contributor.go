package repoadmission

import (
	"context"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

// ContributorPolicy is the GRASP-06 boundary. Match cannot grant repository
// authority; the normal coordinate restrictions run after classification.
type ContributorPolicy struct {
	Notify  func()
	Match   func(nostr.Event) (nostrauthz.RepositoryCoordinate, bool, error)
	Ready   func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate) (bool, error)
	Prepare func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate) (func(), error)
}

func (s *Service) PromoteContributor(ctx context.Context, ev nostr.Event, received time.Time) error {
	accepted, err := s.Submit(ctx, Input{Event: ev, Origin: Promotion, ReceivedAt: received})
	if accepted && s.broadcast != nil {
		s.broadcast(ev)
	}
	return err
}
