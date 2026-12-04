package provisioner

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/refsnostr"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// ArchiveLifecyclePlacement re-resolves the current physical repository and
// shares the migration/ref-writer fence. Recovery owns the admission writer,
// so never wait for a placement lock: a placement owner may itself be waiting
// for that writer. An unavailable placement leaves the existing intent parked.
func (s *Service) ArchiveLifecyclePlacement(ctx context.Context, r store.LifecycleHeldRecord) error {
	return s.withQuiescedLifecyclePlacement(ctx, r.Coordinate, false, nil, func(path string, repoID int64) error {
		if path == "" {
			return nil
		} // No physical placement was provisioned.
		rows, err := s.store.LifecycleMirrorRefs(ctx, r.Coordinate, repoID)
		if err != nil {
			return err
		}
		for _, row := range rows {
			if _, err := detachLifecyclePR(ctx, path, row.ID, row.Raw); err != nil {
				return err
			}
		}
		return repolifecycle.WriteArchive(ctx, filepath.Dir(s.cfg.DBPath), r.ArchivePath, path)
	})
}

// RetireLifecyclePR removes only the journaled PR ref from current placement.
// Quiesce refreshes upload-pack configuration, including denying any-SHA
// fetches, before the ref is detached.
func (s *Service) RetireLifecyclePR(ctx context.Context, target store.LifecycleHeldRecord) error {
	if target.Coordinate == "" {
		return nil
	}
	contributor, err := s.store.IsContributorAdmission(ctx, target.ID)
	if err != nil {
		return err
	}
	shouldQuiesce := func(repoID int64) (bool, error) {
		if !contributor {
			return true, nil
		}
		return s.store.HasContributorMirror(ctx, target.ID, repoID)
	}
	return s.withQuiescedLifecyclePlacement(ctx, target.Coordinate, false, shouldQuiesce, func(path string, _ int64) error {
		if path == "" {
			return nil
		}
		tip, err := detachLifecyclePR(ctx, path, target.ID, target.Raw)
		if err != nil {
			return err
		}
		rows, err := s.store.HydrationRecords(ctx, target.Coordinate)
		if err != nil {
			return err
		}
		var protected []string
		for _, row := range rows {
			if row.ID == target.ID {
				continue
			}
			var ev nostr.Event
			if err := json.Unmarshal(row.Raw, &ev); err != nil {
				return err
			}
			protected = append(protected, purgatory.RequiredSHAs(&ev)...)
		}
		return pruneLifecyclePR(ctx, path, tip, protected)
	})
}

func detachLifecyclePR(ctx context.Context, path, id string, raw []byte) (string, error) {
	if _, err := nostr.IDFromHex(id); err != nil {
		return "", err
	}
	var event nostr.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return "", err
	}
	tag := event.Tags.Find("c")
	if len(tag) < 2 || !refsnostr.EventIsAcceptedPRWithTip(&event, id, tag[1]) {
		return "", errors.New("lifecycle PR has no valid expected tip")
	}
	ref, tip := refsnostr.RefPrefix+id, tag[1]
	out, err := exec.CommandContext(ctx, "git", "--git-dir", path, "for-each-ref", "--format=%(refname) %(objectname) %(symref)", ref).Output()
	if err != nil {
		return "", err
	}
	if len(out) == 0 {
		return tip, nil
	}
	if string(out) != ref+" "+tip+" \n" {
		return "", errors.New("lifecycle PR no longer matches repository ref")
	}
	return tip, exec.CommandContext(ctx, "git", "--git-dir", path, "-c", "core.hooksPath="+os.DevNull, "update-ref", "--no-deref", "-d", ref, tip).Run()
}

func pruneLifecyclePR(ctx context.Context, repo, tip string, protected []string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	git := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "git", append([]string{"--git-dir", repo}, args...)...)
	}
	// Clear temporary pins even if a pre-restart GC already removed the tip.
	if err := clearPRPrunePins(ctx, repo); err != nil {
		return err
	}
	if err := git("cat-file", "-e", tip+"^{commit}").Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 128 {
			return nil
		}
		return err
	}
	reaches, err := git("for-each-ref", "--count=1", "--format=%(refname)", "--contains", tip).Output()
	if err != nil {
		return err
	}
	if len(reaches) != 0 || slices.Contains(protected, tip) {
		return nil // An installed ref or another admitted demand retains this closure.
	}
	var bytes int64
	entries := 0
	if err := filepath.WalkDir(filepath.Join(repo, "objects"), func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		entries++
		if entries > 250000 {
			return errors.New("PR prune object-entry budget exceeded")
		}
		if !d.IsDir() {
			f, err := d.Info()
			if err != nil {
				return err
			}
			if !f.Mode().IsRegular() {
				return errors.New("unexpected PR object storage entry")
			}
			bytes += f.Size()
			if bytes > 2<<30 {
				return errors.New("PR prune bytes budget exceeded")
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(repo, "objects", "info", "alternates")); err == nil {
		return errors.New("cannot prune a shared Git object database")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// GC may unpack and repack the database, but it must not remove
	// unrelated unreferenced objects. Temporarily pin every object outside
	// the deleted PR's closure and all known queued Git demands.
	exclusive, err := readPRObjectIDs(ctx, git("rev-list", "--objects", "--no-object-names", tip, "--"))
	if err != nil {
		return err
	}
	all, err := readPRObjectIDs(ctx, git("cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
	if err != nil {
		return err
	}
	var pins strings.Builder
	pins.WriteString("start\n")
	for _, oid := range protected {
		delete(exclusive, oid)
	}
	for oid := range all {
		if !exclusive[oid] {
			pins.WriteString("create " + prPrunePins + oid + " " + oid + "\n")
		}
	}
	pins.WriteString("prepare\ncommit\n")
	if err := writePRPrunePins(ctx, repo, pins.String()); err != nil {
		return err
	}
	gc := git("-c", "gc.cruftPacks=false", "gc", "--prune=now", "--quiet")
	gc.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	gc.Cancel = func() error {
		err := syscall.Kill(-gc.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	gc.WaitDelay = 2 * time.Second
	if out, err := gc.CombinedOutput(); err != nil {
		return errors.New("bounded PR pruning failed: " + strings.TrimSpace(string(out)))
	}
	if err := clearPRPrunePins(ctx, repo); err != nil {
		return err
	}
	if err := git("cat-file", "-e", tip+"^{commit}").Run(); err == nil {
		return errors.New("unreachable PR tip still present after pruning")
	} else {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 128 {
			return err
		}
	}
	return nil
}

const prPrunePins = "refs/grasp-lifecycle-prune/"

func readPRObjectIDs(ctx context.Context, cmd *exec.Cmd) (map[string]bool, error) {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ids := make(map[string]bool)
	scan := bufio.NewScanner(out)
	for scan.Scan() {
		oid := scan.Text()
		if len(ids) >= 250000 || (len(oid) != 40 && len(oid) != 64) || strings.Trim(oid, "0123456789abcdef") != "" {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, errors.New("PR object enumeration budget or identity check failed")
		}
		ids[oid] = true
	}
	if err := scan.Err(); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	if err := cmd.Wait(); err != nil {
		return nil, err
	}
	return ids, ctx.Err()
}

func writePRPrunePins(ctx context.Context, repo, input string) error {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repo, "-c", "core.hooksPath="+os.DevNull, "update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(input)
	return cmd.Run()
}

func clearPRPrunePins(ctx context.Context, repo string) error {
	out, err := exec.CommandContext(ctx, "git", "--git-dir", repo, "for-each-ref", "--format=%(objectname)", prPrunePins).Output()
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) > 65*250000 {
		return errors.New("PR prune receipt ref budget exceeded")
	}
	var work strings.Builder
	work.WriteString("start\n")
	for _, oid := range strings.Fields(string(out)) {
		if (len(oid) != 40 && len(oid) != 64) || strings.Trim(oid, "0123456789abcdef") != "" {
			return errors.New("invalid PR prune receipt ref")
		}
		work.WriteString("delete " + prPrunePins + oid + " " + oid + "\n")
	}
	work.WriteString("prepare\ncommit\n")
	return writePRPrunePins(ctx, repo, work.String())
}

func (s *Service) RollbackLifecycleState(ctx context.Context, coordinate string, ev nostr.Event, finalize func() error) error {
	return s.withQuiescedLifecyclePlacement(ctx, coordinate, true, nil, func(path string, id int64) error {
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

func (s *Service) withQuiescedLifecyclePlacement(ctx context.Context, coordinate string, reopening bool, shouldQuiesce func(int64) (bool, error), fn func(string, int64) error) error {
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
	if shouldQuiesce != nil {
		needed, err := shouldQuiesce(m.GiteaRepoID)
		if err != nil || !needed {
			return err
		}
	}
	if m.Migrating {
		return errors.New("lifecycle repository placement is migrating")
	}
	physicalOwner, name := m.PhysicalRepositoryNames()
	repo := filepath.Join(s.cfg.GiteaRepositoriesDir, physicalOwner, name+".git")
	if reopening {
		if err := writeLifecycleQuiesceReceipt(repo); err != nil {
			return err
		}
	}
	if err := s.installer.QuiesceAt(physicalOwner, name, npub, coord.RepoID); err != nil {
		return err
	}
	if err := s.installer.CheckQuiescentAt(physicalOwner, name); err != nil {
		return err
	}
	if err := s.installer.VerifyMigrationAt(physicalOwner, name, npub, coord.RepoID); err != nil {
		return err
	}
	opErr := fn(repo, m.GiteaRepoID)
	if opErr != nil && !errors.Is(opErr, repolifecycle.ErrIncompleteState) {
		return opErr
	}
	if err := s.installer.UnquiesceAt(physicalOwner, name); err != nil {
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
	if !s.cfg.GRASPLifecycleEnabled {
		return nil
	}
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
			physicalOwner, name := m.PhysicalRepositoryNames()
			repo := filepath.Join(s.cfg.GiteaRepositoriesDir, physicalOwner, name+".git")
			if _, err := os.Stat(filepath.Join(repo, lifecycleQuiesceReceipt)); errors.Is(err, os.ErrNotExist) {
				return nil
			} else if err != nil {
				return err
			}
			if err := s.installer.UnquiesceAt(physicalOwner, name); err != nil {
				return err
			}
			return removeLifecycleQuiesceReceipt(repo)
		})
		failures = errors.Join(failures, err)
	}
	return failures
}
