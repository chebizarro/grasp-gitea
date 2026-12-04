package grasp06

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Recover runs before the public route opens, after relay admission has
// finished its durable intents. No client owns an incoming directory yet.
func (s *Service) Recover(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	incoming, err := os.ReadDir(s.incoming())
	if err != nil {
		return err
	}
	for _, entry := range incoming {
		if err = os.RemoveAll(filepath.Join(s.incoming(), entry.Name())); err != nil {
			return err
		}
	}
	_, err = s.cleanup(ctx, true)
	return err
}

func (s *Service) cleanup(ctx context.Context, startup bool) ([]store.Submission, error) {
	rows, err := s.ledger.Submissions(ctx, "", "")
	if err != nil {
		return nil, err
	}
	stages := map[string]bool{}
	live := map[scope]map[string]store.Submission{}
	now := s.now()
	for i, r := range rows {
		if !fullHex(r.ID, 64) || !fullHex(r.Submitter, 64) || !fullHex(r.Commit, 40) || !validIdentifier(r.Identifier) {
			return nil, errors.New("invalid submission journal entry")
		}
		if (r.Phase == "staged" && !r.Expires.After(now)) || r.Phase == "promoting" {
			expired, e := s.ledger.ExpireSubmission(ctx, r.ID, now)
			if e != nil {
				return nil, e
			}
			if expired {
				r.Phase = "expired"
				rows[i] = r
			}
		}
		sc := scope{r.Submitter, r.Identifier}
		switch r.Phase {
		case "expired":
			if err = s.removeRef(ctx, sc, r.ID, r.Commit); err != nil {
				return nil, err
			}
			if err = os.RemoveAll(s.stage(r.ID)); err != nil {
				return nil, err
			}
			if err = s.ledger.DeleteExpiredSubmission(ctx, r.ID); err != nil {
				return nil, err
			}
		case "active", "staged", "promoting":
			if live[sc] == nil {
				live[sc] = map[string]store.Submission{}
			}
			live[sc][r.ID] = r
			if r.Phase == "active" {
				if err = os.RemoveAll(s.stage(r.ID)); err != nil {
					return nil, err
				}
			} else {
				stages[r.ID+".git"] = true
			}
		}
	}
	if startup {
		entries, e := os.ReadDir(s.staging())
		if e != nil {
			return nil, e
		}
		for _, ent := range entries {
			if !stages[ent.Name()] {
				if e = os.RemoveAll(filepath.Join(s.staging(), ent.Name())); e != nil {
					return nil, e
				}
			}
		}
		owners, e := os.ReadDir(s.root)
		if e != nil {
			return nil, e
		}
		for _, owner := range owners {
			if !fullHex(owner.Name(), 64) {
				continue
			}
			parent := filepath.Join(s.root, owner.Name())
			if e = realDir(parent, false); e != nil {
				return nil, e
			}
			repos, e := os.ReadDir(parent)
			if e != nil {
				return nil, e
			}
			for _, repo := range repos {
				identifier, ok := strings.CutSuffix(repo.Name(), ".git")
				if !ok || !validIdentifier(identifier) {
					continue
				}
				sc := scope{owner.Name(), identifier}
				path, e := s.repo(sc, false)
				if e != nil {
					return nil, e
				}
				if len(live[sc]) == 0 {
					if e = os.RemoveAll(path); e != nil {
						return nil, e
					}
					continue
				}
				refs, e := s.refs(ctx, path)
				if e != nil {
					return nil, e
				}
				for id, oid := range refs {
					row, ok := live[sc][id]
					if !ok || row.Commit != oid {
						if e = s.removeRef(ctx, sc, id, oid); e != nil {
							return nil, e
						}
					}
				}
			}
			_ = os.Remove(parent) // only succeeds if empty
		}
	}
	return rows, nil
}

func (s *Service) refs(ctx context.Context, path string) (map[string]string, error) {
	raw, err := proactivesync.RunLocalGit(ctx, s.logger, path, nil, nil, gitRefOutput, "for-each-ref", "--format=%(objectname) %(refname) %(symref)")
	if err != nil {
		return nil, err
	}
	refs := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			continue
		}
		oid, ref, ok := strings.Cut(strings.TrimSuffix(line, " "), " ")
		id, ok2 := strings.CutPrefix(ref, refPrefix)
		if !ok || !ok2 || !fullHex(id, 64) || !fullHex(oid, 40) {
			return nil, errors.New("unexpected submission ref")
		}
		refs[id] = oid
	}
	return refs, nil
}

func (s *Service) removeRef(ctx context.Context, sc scope, id, oid string) error {
	path, err := s.repo(sc, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err = os.Stat(filepath.Join(path, "HEAD")); errors.Is(err, os.ErrNotExist) {
		return os.RemoveAll(path)
	} else if err != nil {
		return err
	}
	refs, err := s.refs(ctx, path)
	if err != nil {
		return err
	}
	if refs[id] == oid {
		if _, err = s.git(ctx, path, "update-ref", "--no-deref", "-d", refPrefix+id, oid); err != nil {
			return err
		}
		delete(refs, id)
	}
	if len(refs) == 0 {
		if err = os.RemoveAll(path); err != nil {
			return err
		}
		_ = os.Remove(filepath.Dir(path))
	}
	return nil
}
