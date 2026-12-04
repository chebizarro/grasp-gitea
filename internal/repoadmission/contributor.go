package repoadmission

import (
	"context"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ContributorPolicy is the GRASP-06 boundary. Match cannot grant repository
// authority; the normal coordinate restrictions run after classification.
type ContributorPolicy struct {
	Notify  func()
	Match   func(nostr.Event) (nostrauthz.RepositoryCoordinate, bool, error)
	Ready   func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate) (bool, error)
	Prepare func(context.Context, nostr.Event, nostrauthz.RepositoryCoordinate) (func(), error)
}

// CurrentTargetAnnouncement requires accepted, visible signed bytes for the
// exact target. This is also the seam for lifecycle's parked check.
func (s *Service) CurrentTargetAnnouncement(ctx context.Context, c nostrauthz.RepositoryCoordinate) (bool, error) {
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil || c.RepoID == "" {
		return false, nil
	}
	var found bool
	err = s.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{pk}, Tags: nostr.TagMap{"d": []string{c.RepoID}}, Limit: 1}, func(ev nostr.Event) bool {
		found = ev.PubKey == pk && ev.Tags.GetD() == c.RepoID
		return !found
	})
	return found, err
}

// HostedContributorConsumer acknowledges never-hosted contributions without
// invoking a hosted-only sink. An accepted announcement still being
// provisioned is handed to the sink so its normal retry policy remains intact.
func (s *Service) HostedContributorConsumer(handle func(context.Context, FeedItem) error) func(context.Context, FeedItem) error {
	return func(ctx context.Context, item FeedItem) error {
		if item.Visible && item.Contributor {
			present, err := s.CurrentTargetAnnouncement(ctx, item.Coordinate)
			if err != nil || !present {
				return err
			}
		}
		return handle(ctx, item)
	}
}

// ContributorStageSuppressed applies the author/ID gates before copying scratch.
// The ID is only a nomination; no lifecycle deadline is extended until admission
// verifies a matching signed event.
func (s *Service) ContributorStageSuppressed(ctx context.Context, author, id string) (bool, error) {
	if s.lifecycle == nil || !s.lifecycle.Enforcing() {
		return false, nil
	}
	request, err := s.ledger.LifecycleGate(ctx, store.LifecycleCandidate{Author: author, ID: id, Kind: int(nostr.KindGitPullRequest)}, s.now().UnixMilli())
	return request != "", err
}

func (s *Service) PromoteContributor(ctx context.Context, ev nostr.Event, received time.Time) error {
	accepted, err := s.Submit(ctx, Input{Event: ev, Origin: Promotion, ReceivedAt: received})
	if accepted && s.broadcast != nil {
		s.broadcast(ev)
	}
	return err
}
