package provisioner

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/grasp"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// adoptSourceEvent marks a mapping created by AdoptExisting rather than by an
// announcement or a manual provision.
const adoptSourceEvent = "manual-adopt"

// adoptableName is what AdoptExisting accepts for a repository id and for a
// Gitea owner and repository name: one path segment with no escapes.
var adoptableName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,99}$`)

// AdoptExisting links a Gitea repository the bridge did not create to a Nostr
// repository coordinate, then completes provisioning (hook included) exactly
// as for a repository the bridge created.
//
// Provisioning never reuses a repository without a stored mapping: that row is
// the ownership link. This is the supported way to write it. The admin call is
// the operator's authorization, as it is for ManualProvision; the repository
// owner's own authorization still comes from their signed announcement and
// state events, which the relay and the hook check as usual.
//
// The call is idempotent: repeating it for the same coordinate and repository
// finishes an interrupted adoption.
func (s *Service) AdoptExisting(ctx context.Context, npub, repoID, owner, name string) (store.Mapping, error) {
	return s.adoptExisting(ctx, npub, repoID, owner, name, false)
}

// AdoptExistingMovingLink is AdoptExisting for a coordinate the bridge has
// already linked to a repository it created itself: an announcement that
// arrived before the adoption makes the bridge provision a new, separate
// repository, and the coordinate then cannot be adopted. The link moves to
// the named repository. The provisioned repository is left as it is, without
// a link; nothing is deleted. A link an operator adopted is never moved.
func (s *Service) AdoptExistingMovingLink(ctx context.Context, npub, repoID, owner, name string) (store.Mapping, error) {
	return s.adoptExisting(ctx, npub, repoID, owner, name, true)
}

func (s *Service) adoptExisting(ctx context.Context, npub, repoID, owner, name string, moveLink bool) (store.Mapping, error) {
	npub, repoID, owner, name = strings.TrimSpace(npub), strings.TrimSpace(repoID), strings.TrimSpace(owner), strings.TrimSpace(name)
	for field, value := range map[string]string{"repo_id": repoID, "owner": owner, "repo": name} {
		if !adoptableName.MatchString(value) || strings.Contains(value, "..") {
			return store.Mapping{}, fmt.Errorf("%s must be 1 to 100 letters, digits, dots, dashes or underscores", field)
		}
	}
	prefix, value, err := nip19.Decode(npub)
	if err != nil || prefix != "npub" {
		return store.Mapping{}, errors.New("npub is not a valid npub")
	}
	key, ok := value.(nostr.PubKey)
	if !ok {
		return store.Mapping{}, errors.New("npub is not a valid npub")
	}
	pubkey := key.Hex()
	npub = nip19.EncodeNpub(key) // store the canonical spelling
	if err := s.validatePolicy(ctx, npub, pubkey); err != nil {
		return store.Mapping{}, err
	}

	// One adoption at a time: the repository is looked up, checked and linked
	// without another adoption in between. Provisioning cannot race for the
	// same repository, because without a link it only ever creates new ones.
	s.adoptMu.Lock()
	defer s.adoptMu.Unlock()

	repo, err := s.gitea.GetRepo(ctx, owner, name)
	if err != nil {
		return store.Mapping{}, fmt.Errorf("look up Gitea repository %s/%s: %w", owner, name, err)
	}
	if repo.ID <= 0 {
		return store.Mapping{}, fmt.Errorf("Gitea repository %s/%s has no id", owner, name)
	}
	// A public-mode bridge serves repository state to anyone. Adopting a
	// private repository there would publish its branch names and commits.
	if (repo.Private || repo.Internal) && !s.cfg.GRASP08Enabled {
		return store.Mapping{}, fmt.Errorf("Gitea repository %s/%s is not public; this bridge does not run in private mode", owner, name)
	}
	if repo.Archived || repo.Mirror {
		return store.Mapping{}, fmt.Errorf("Gitea repository %s/%s is archived or a mirror and cannot accept pushes", owner, name)
	}
	if s.cfg.GRASP05Enabled {
		owner, name = strings.ToLower(owner), strings.ToLower(name)
	}

	cloneURL := grasp.CanonicalCloneURL(s.cfg.GraspPublicURL, npub, repoID)
	if cloneURL == "" {
		cloneURL = fmt.Sprintf("%s/%s/%s.git", s.cfg.ClonePrefix, npub, repoID)
	}
	link := store.Mapping{
		Npub: npub, RepoID: repoID, Pubkey: pubkey, Owner: owner, RepoName: name, GiteaRepoID: repo.ID,
		CloneURL:          fmt.Sprintf("%s/%s/%s.git", s.cfg.ClonePrefix, owner, name),
		AnnouncedCloneURL: cloneURL, SourceEvent: adoptSourceEvent,
	}

	// Write the link under the lock provisioning takes for this owner, so a
	// concurrent announcement sees either no mapping or this one.
	var done, moved *store.Mapping
	if err := func() error {
		mu := s.lockRepo(npub, repoID)
		defer mu.Unlock()
		if bound, err := s.store.GetMappingByGiteaRepoID(ctx, repo.ID); err == nil {
			if bound.Npub != npub || bound.RepoID != repoID {
				return fmt.Errorf("Gitea repository %s/%s is already linked to %s/%s", owner, name, bound.Npub, bound.RepoID)
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("look up repository link: %w", err)
		}
		existing, err := s.store.GetMapping(ctx, npub, repoID)
		switch {
		case err == nil:
			if existing.Migrating {
				return errors.New("repository migration in progress")
			}
			if existing.Pubkey != pubkey || existing.GiteaRepoID != repo.ID ||
				!strings.EqualFold(existing.Owner, owner) || !strings.EqualFold(existing.RepoName, name) {
				switch {
				case !moveLink:
					return fmt.Errorf("%s/%s is already linked to Gitea repository %s/%s", npub, repoID, existing.Owner, existing.RepoName)
				case existing.Pubkey != pubkey:
					return fmt.Errorf("%s/%s is linked for another key; its link is not moved", npub, repoID)
				case existing.SourceEvent == adoptSourceEvent:
					return fmt.Errorf("%s/%s was adopted by an operator as Gitea repository %s/%s; an adopted link is not moved", npub, repoID, existing.Owner, existing.RepoName)
				}
				moved = &existing
				break // the link the bridge provisioned is replaced below
			}
			if existing.HookInstalled {
				done = &existing // already complete: change nothing
			}
			return nil // otherwise an earlier adoption stopped short; finish it below
		case !errors.Is(err, sql.ErrNoRows):
			return fmt.Errorf("look up coordinate link: %w", err)
		}
		if s.ownershipPreflight != nil {
			if err := s.ownershipPreflight(link); err != nil {
				return fmt.Errorf("pre-adoption repository ownership: %w", err)
			}
		}
		return s.withPlacementKey(npub, repoID, func() error { return s.store.UpsertMapping(ctx, link) })
	}(); err != nil {
		return store.Mapping{}, err
	}
	if done != nil {
		return *done, nil
	}
	if moved != nil {
		s.logger.Warn("moved a provisioned link to an existing repository; the provisioned repository is left unlinked",
			"npub", npub, "repo_id", repoID, "from_owner", moved.Owner, "from_repo", moved.RepoName, "from_gitea_repo_id", moved.GiteaRepoID,
			"owner", owner, "repo", name, "gitea_repo_id", repo.ID)
	}

	// With the link stored, the ordinary path reuses the repository, checks its
	// immutable id again, installs the hook and marks the mapping complete. If
	// it fails, the link stays with hook_installed=false: the coordinate is
	// reserved, nothing is served or built for it, and repeating the call or
	// restarting the bridge (ReconcileHooks, which checks the id too) finishes it.
	if err := s.provisionFromAnnouncement(ctx, npub, pubkey, repoID, cloneURL, adoptSourceEvent, "manual", "", false, false); err != nil {
		return store.Mapping{}, fmt.Errorf("adoption of %s/%s is linked but not complete; repeat the call to finish it: %w", owner, name, err)
	}
	s.logger.Info("adopted existing repository", "npub", npub, "repo_id", repoID, "owner", owner, "repo", name, "gitea_repo_id", repo.ID)
	return s.store.GetMapping(ctx, npub, repoID)
}
