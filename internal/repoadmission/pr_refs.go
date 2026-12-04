package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/refsnostr"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Caller holds the current placement gate, and records the intent before the
// ref is created. A recoverable leftover intent is safer than an orphan ref.
func (s *Service) TrackPRRef(ctx context.Context, c nostrauthz.RepositoryCoordinate, id, tip string) error {
	m, err := s.ledger.GetProvisionedMappingByRepoAddr(ctx, c.OwnerPubkey, c.RepoID)
	if err != nil {
		return err
	}
	return s.ledger.TrackParityRef(ctx, store.PendingNostrRef{EventID: id, TipSHA: tip, GiteaRepoID: m.GiteaRepoID, Owner: m.Owner, RepoName: m.RepoName, FirstSeenAt: s.now()})
}

func (s *Service) RunParityRefReaper(ctx context.Context, root string, logger *slog.Logger) {
	ticker := time.NewTicker(refsnostr.DefaultSweepInterval)
	defer ticker.Stop()
	for {
		if err := s.ReapParityRefs(ctx, root); err != nil && ctx.Err() == nil {
			logger.Warn("parity PR ref sweep incomplete", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// ReapParityRefs discovers native pushes even when webhooks are unavailable.
// Only local Git and the admission index are read. Keep matching rows through
// NIP-40 expiry and compare the expected tip at deletion.
func (s *Service) ReapParityRefs(ctx context.Context, root string) error {
	mappings, err := s.ledger.ListMappings(ctx)
	if err != nil {
		return err
	}
	rows, err := s.ledger.ListPendingNostrRefsOlderThan(ctx, s.now())
	if err != nil {
		return err
	}
	tracked := map[int64]map[string]store.PendingNostrRef{}
	for _, r := range rows {
		if tracked[r.GiteaRepoID] == nil {
			tracked[r.GiteaRepoID] = map[string]store.PendingNostrRef{}
		}
		tracked[r.GiteaRepoID][r.EventID] = r
	}
	var failures error
	for _, mapping := range mappings {
		if err := ctx.Err(); err != nil {
			return err
		}
		if mapping.Migrating || !mapping.HookInstalled || mapping.Owner == "" || mapping.RepoName == "" {
			continue
		}
		coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}
		check := func() error {
			m, err := s.ledger.GetProvisionedMappingByRepoAddr(ctx, coordinate.OwnerPubkey, coordinate.RepoID)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			if m.Migrating || m.GiteaRepoID != mapping.GiteaRepoID {
				return nil
			}
			owner, repo := m.PhysicalRepositoryNames()
			path := filepath.Join(root, owner, repo+".git")
			git := func(args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, "git", append([]string{"--git-dir", path}, args...)...).Output()
			}
			out, err := git("for-each-ref", "--format=%(refname) %(objectname) %(symref)", refsnostr.RefPrefix)
			if err != nil {
				return err
			}
			old := tracked[m.GiteaRepoID]
			if old == nil {
				old = make(map[string]store.PendingNostrRef)
			}
			for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
				parts := strings.SplitN(line, " ", 3)
				if len(parts) != 3 || parts[2] != "" || !validHydrationOID(parts[1]) {
					continue
				}
				id, ok := strings.CutPrefix(parts[0], refsnostr.RefPrefix)
				if !ok {
					continue
				}
				if _, err := nostr.IDFromHex(id); err != nil {
					continue
				}
				r, exists := old[id]
				admitted, err := s.ledger.Admission(ctx, id)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					return err
				}
				var ev nostr.Event
				matches := false
				if err == nil && admitted.Coordinate == coordinate.String() && (admitted.Kind == int(nostr.KindGitPullRequest) || admitted.Kind == int(nostr.KindGitPullRequestUpdate)) {
					if err := json.Unmarshal(admitted.Raw, &ev); err != nil {
						return err
					}
					matches = refsnostr.EventIsAcceptedPRWithTip(&ev, id, parts[1])
				}
				if !exists || r.TipSHA != parts[1] {
					contributor, err := s.ledger.IsContributorAdmission(ctx, id)
					if err != nil {
						return err
					}
					if contributor && !matches {
						// Discovery cannot mint or overwrite a contributor receipt
						// for a different coordinate or unsigned tip.
						if _, err := git("update-ref", "--no-deref", "-d", parts[0], parts[1]); err != nil {
							return err
						}
						continue
					}
					r = store.PendingNostrRef{EventID: id, TipSHA: parts[1], GiteaRepoID: m.GiteaRepoID, Owner: m.Owner, RepoName: m.RepoName, FirstSeenAt: s.now()}
					if err := s.ledger.TrackParityRef(ctx, r); err != nil {
						return err
					}
				}
				delete(old, id)
				terminal := false
				if matches {
					_, visible, err := s.Visible(ctx, ev)
					if err != nil {
						return err
					}
					if visible {
						continue
					}
					terminal = expired(ev, s.now()) || admitted.Phase == "suppressed" || admitted.Phase == "holding" || admitted.Phase == "expired"
				}
				if !terminal && r.FirstSeenAt.Add(refsnostr.DefaultAcceptanceTTL).After(s.now()) {
					continue
				}
				if _, err := git("update-ref", "--no-deref", "-d", parts[0], r.TipSHA); err != nil {
					return err
				}
				old[id] = r
			}
			for _, r := range old {
				keep, err := s.ledger.KeepContributorMirrorReceipt(ctx, r.EventID)
				if err != nil {
					return err
				}
				if !keep {
					if err := s.ledger.ForgetParityRef(ctx, r); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if s.placement != nil {
			err = s.placement(coordinate, check)
		} else {
			err = check()
		}
		failures = errors.Join(failures, err)
	}
	return failures
}
