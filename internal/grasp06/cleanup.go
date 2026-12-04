package grasp06

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip40"

	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// Recover runs before the public route opens, after relay admission has
// finished its durable intents. No client owns an incoming directory yet.
func (s *Service) Recover(ctx context.Context) error {
	if err := s.classifyLegacyHolds(ctx); err != nil {
		return err
	}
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

// Upgrade event-first holds that predate the contributor provenance table.
// Only classify immutable, verified signed metadata; promotion still rechecks
// live policy and the staged commit through admission.
func (s *Service) classifyLegacyHolds(ctx context.Context) error {
	held, err := s.ledger.ListPurgatoryEvents(ctx)
	if err != nil {
		return err
	}
	for _, h := range held {
		if h.Kind != int(nostr.KindGitPullRequest) && h.Kind != int(nostr.KindGitPullRequestUpdate) {
			continue
		}
		known, err := s.ledger.IsContributorAdmission(ctx, h.EventID)
		if err != nil {
			return err
		}
		if known {
			continue
		}
		var ev nostr.Event
		if json.Unmarshal([]byte(h.EventJSON), &ev) != nil || ev.ID.Hex() != h.EventID || nostrverify.ValidateEventIDAndSignature(&ev) != nil {
			continue
		}
		_, claimed, err := s.Match(ev)
		if !claimed || err != nil {
			continue
		}
		if err = s.ledger.RecordLegacyContributorHold(ctx, h.EventID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) cleanup(ctx context.Context, startup bool) ([]store.SubmissionCandidate, error) {
	candidates, err := s.ledger.SubmissionCandidates(ctx, "", "")
	if err != nil {
		return nil, err
	}
	rows, err := s.ledger.Submissions(ctx, "", "")
	if err != nil {
		return nil, err
	}
	stages := map[string]bool{}
	live := map[scope]map[string]store.Submission{}
	type bindingKey struct {
		scope
		id string
	}
	bound := map[bindingKey]string{}
	now := s.now()
	logRow := func(id string, err error) {
		if err != nil {
			s.logger.Warn("submission cleanup incomplete", "event", id, "error", err)
		}
	}
	for _, r := range rows {
		if !fullHex(r.ID, 64) || !fullHex(r.Submitter, 64) || !fullHex(r.Commit, 40) || !validIdentifier(r.Identifier) {
			logRow(r.ID, errors.New("invalid submission journal entry"))
			continue
		}
		sc := scope{r.Submitter, r.Identifier}
		if live[sc] == nil {
			live[sc] = map[string]store.Submission{}
		}
		live[sc][r.ID] = r
		if r.Phase == "active" || r.Phase == "expired" {
			bound[bindingKey{sc, r.ID}] = r.Phase
		}
		terminal := false
		if r.Phase == "active" {
			terminal, err = s.terminalSubmission(ctx, r.ID, now)
			if err != nil {
				logRow(r.ID, err)
				continue
			}
		}
		if r.Phase == "promoting" || (r.Phase == "staged" && !r.Expires.After(now)) || terminal {
			expired, e := s.ledger.ExpireSubmission(ctx, r.ID, now, terminal)
			if e != nil {
				logRow(r.ID, e)
				continue
			}
			if expired {
				r.Phase = "expired"
				bound[bindingKey{sc, r.ID}] = r.Phase
			}
		}
		if r.Phase == "expired" {
			if e := s.removeExpiredBinding(ctx, r); e != nil {
				logRow(r.ID, e)
				continue
			}
			delete(live[sc], r.ID)
		}
	}
	kept := candidates[:0]
	for _, c := range candidates {
		if !fullHex(c.Key, 64) {
			logRow(c.ID, errors.New("invalid scratch key"))
			continue
		}
		stages[c.Key+".git"] = true
		denied := false
		if s.stageSuppressed != nil {
			var e error
			denied, e = s.stageSuppressed(ctx, c.Submitter, c.ID)
			if e != nil {
				logRow(c.ID, e)
				continue
			}
		}
		phase := bound[bindingKey{scope{c.Submitter, c.Identifier}, c.ID}]
		if denied || !c.Expires.After(now) || phase == "active" || phase == "expired" {
			if e := s.removeCandidate(ctx, c); e != nil {
				logRow(c.ID, e)
				continue
			}
			delete(stages, c.Key+".git")
			continue
		}
		kept = append(kept, c)
	}
	if !startup {
		return kept, nil
	}
	if err = s.cleanOrphans(ctx, stages, live); err != nil {
		return nil, err
	}
	return kept, nil
}

func (s *Service) removeExpiredBinding(ctx context.Context, r store.Submission) error {
	// Only signed bindings have ever been allowed to own a served ref.
	if r.Target != "" {
		if err := s.removeRef(ctx, scope{r.Submitter, r.Identifier}, r.ID, r.Commit); err != nil {
			return err
		}
	}
	return s.ledger.DeleteExpiredSubmission(ctx, r.ID)
}

func (s *Service) removeCandidate(ctx context.Context, c store.SubmissionCandidate) error {
	// An unmatched candidate never resolves a served repository path.
	if !fullHex(c.Key, 64) {
		return ErrBinding
	}
	if err := os.RemoveAll(s.stage(c.Key)); err != nil {
		return err
	}
	return s.ledger.DeleteSubmissionCandidate(ctx, c.Key)
}

func (s *Service) terminalSubmission(ctx context.Context, id string, now time.Time) (bool, error) {
	a, err := s.ledger.Admission(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if a.Phase == "expired" || a.Phase == "rejected" || a.Phase == "holding" {
		return true, nil
	}
	var ev nostr.Event
	if err = json.Unmarshal(a.Raw, &ev); err != nil {
		return false, err
	}
	at := nip40.GetExpiration(ev.Tags)
	return at != -1 && int64(at) <= now.Unix(), nil
}

func (s *Service) cleanOrphans(ctx context.Context, stages map[string]bool, live map[scope]map[string]store.Submission) error {
	entries, err := os.ReadDir(s.staging())
	if err != nil {
		return err
	}
	report := func(err error) { s.logger.Warn("submission orphan cleanup incomplete", "error", err) }
	for _, entry := range entries {
		if !stages[entry.Name()] {
			if err = os.RemoveAll(filepath.Join(s.staging(), entry.Name())); err != nil {
				report(err)
			}
		}
	}
	owners, err := os.ReadDir(s.root)
	if err != nil {
		return err
	}
	for _, owner := range owners {
		if !fullHex(owner.Name(), 64) {
			continue
		}
		parent := filepath.Join(s.root, owner.Name())
		if err = realDir(parent, false); err != nil {
			report(err)
			continue
		}
		repos, e := os.ReadDir(parent)
		if e != nil {
			report(e)
			continue
		}
		for _, repo := range repos {
			id, ok := strings.CutSuffix(repo.Name(), ".git")
			if !ok || !validIdentifier(id) {
				continue
			}
			sc := scope{owner.Name(), id}
			path, e := s.repo(sc, false)
			if e != nil {
				report(e)
				continue
			}
			if len(live[sc]) == 0 {
				if e = os.RemoveAll(path); e != nil {
					report(e)
				}
				continue
			}
			refs, e := s.refs(ctx, path)
			if e != nil {
				report(e)
				continue
			}
			for id, oid := range refs {
				if row, ok := live[sc][id]; !ok || row.Commit != oid {
					if e = s.removeRef(ctx, sc, id, oid); e != nil {
						report(e)
					}
				}
			}
		}
		_ = os.Remove(parent)
	}
	return nil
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
	if !s.viewMu.TryLock() {
		// Reads have their own deadlines; defer compaction rather than
		// holding the global writer gate behind a slow HTTP response.
		return errors.New("submission object database is serving a reader")
	}
	defer s.viewMu.Unlock()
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
	if current, exists := refs[id]; exists && current != oid {
		return errors.New("submission cleanup ref tip changed")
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
		return nil
	}
	// Only reachable objects are rewritten; no loose copies of unreachable
	// packs. A failed compaction leaves the expired binding for retry.
	limit, err := s.transferLimitLocked(true)
	if err != nil {
		return err
	}
	args := append(append([]string(nil), packedOnly...), "repack", "-ad", "--no-write-bitmap-index")
	if _, err = proactivesync.RunLimitedLocalGit(ctx, s.logger, path, nil, gitOutput, limit, args...); err != nil {
		return err
	}
	_, err = s.git(ctx, path, "prune", "--expire=now")
	return err
}
