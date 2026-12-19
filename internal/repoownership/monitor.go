// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

// Package repoownership detects ownership and writability drift in managed
// Gitea repositories.
package repoownership

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sharegap/grasp-gitea/internal/metrics"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// MappingLister supplies the repositories managed by this bridge.
type MappingLister interface {
	ListMappings(context.Context) ([]store.Mapping, error)
}

// Mismatch describes one managed repository path that is unsafe for writes.
type Mismatch struct {
	Path   string
	UID    uint32
	GID    uint32
	Reason string
}

// Monitor caches the latest ownership preflight result for readiness checks.
type Monitor struct {
	repositoriesDir string
	mappings        MappingLister
	logger          *slog.Logger
	uid             uint32
	gid             uint32

	scanMu  sync.Mutex
	mu      sync.RWMutex
	scanErr error
}

// New creates a monitor expecting repository files to match the bridge process,
// which the container entrypoint runs as the same uid/gid as Gitea's git user.
func New(repositoriesDir string, mappings MappingLister, logger *slog.Logger) *Monitor {
	return newMonitor(repositoriesDir, mappings, logger, uint32(os.Geteuid()), uint32(os.Getegid()))
}

func newMonitor(repositoriesDir string, mappings MappingLister, logger *slog.Logger, uid, gid uint32) *Monitor {
	if logger == nil {
		logger = slog.Default()
	}
	return &Monitor{repositoriesDir: repositoriesDir, mappings: mappings, logger: logger, uid: uid, gid: gid}
}

func (m *Monitor) Name() string { return "repository_ownership" }

// Scan checks every path in each managed bare repository without following
// symlinks. Drift is reported per path with an explicit operator repair command.
// Any mismatch is returned as an error so callers can fail closed before writes.
func (m *Monitor) Scan(ctx context.Context) error {
	m.scanMu.Lock()
	defer m.scanMu.Unlock()
	if m.mappings == nil {
		return m.storeResult(0, nil)
	}
	mappings, err := m.mappings.ListMappings(ctx)
	if err != nil {
		return m.storeResult(0, fmt.Errorf("list managed repositories: %w", err))
	}

	var total int64
	var scanErrors []error
	for _, mapping := range mappings {
		if err := ctx.Err(); err != nil {
			return m.storeResult(total, err)
		}
		count, err := m.scanRepository(mapping, false)
		total += count
		if err != nil {
			scanErrors = append(scanErrors, err)
		}
	}
	return m.storeResult(total, errors.Join(scanErrors...))
}

// CheckRepository checks the physical repository before provisioning marks it
// installed. It does not replace the cached result of the full-volume scan.
func (m *Monitor) CheckRepository(mapping store.Mapping) error {
	_, err := m.scanRepository(mapping, true)
	return err
}

func (m *Monitor) scanRepository(mapping store.Mapping, required bool) (int64, error) {
	repoPath := repositoryPath(m.repositoriesDir, mapping)
	address := repositoryAddress(mapping)
	mismatches, err := m.inspect(repoPath, required)
	if err != nil {
		m.logger.Error("repository ownership preflight failed", "repo_address", address, "repo_path", repoPath, "error", err)
		return 1, fmt.Errorf("inspect managed repository %s (%s): %w", address, repoPath, err)
	}
	for _, mismatch := range mismatches {
		m.logger.Error("managed repository ownership or writability mismatch",
			"repo_address", address, "repo_path", repoPath, "offending_path", mismatch.Path,
			"actual_uid", mismatch.UID, "actual_gid", mismatch.GID,
			"expected_uid", m.uid, "expected_gid", m.gid, "reason", mismatch.Reason,
		)
	}
	if len(mismatches) != 0 {
		m.logger.Error("managed repository is not safely writable by Gitea git user",
			"repo_address", address, "repo_path", repoPath,
			"repair_command", RepairCommand(repoPath, m.uid, m.gid))
		return int64(len(mismatches)), fmt.Errorf("unsafe managed repository %s (%s): %d ownership/mode mismatches", address, repoPath, len(mismatches))
	}
	return 0, nil
}

func (m *Monitor) inspect(repoPath string, required bool) ([]Mismatch, error) {
	// WalkDir does not follow leaf symlinks but would follow a symlink in a
	// path prefix. Check the configured root and mapped owner explicitly.
	if filepath.Dir(filepath.Dir(repoPath)) != filepath.Clean(m.repositoriesDir) {
		return nil, fmt.Errorf("invalid physical repository path: %s", repoPath)
	}
	for _, dir := range []string{m.repositoriesDir, filepath.Dir(repoPath), repoPath} {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) && !required {
			// Gitea may be between physical paths during placement recovery.
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("expected real directory, not a symlink or file: %s", dir)
		}
	}
	return findMismatches(repoPath, m.uid, m.gid)
}

// Run periodically refreshes the readiness result. Each scan is delayed by the
// interval plus up to 20 percent jitter to avoid synchronized fleet scans.
func (m *Monitor) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	for {
		jitterMax := interval / 5
		jitter := time.Duration(0)
		if jitterMax > 0 {
			jitter = time.Duration(rand.Int64N(int64(jitterMax)))
		}
		timer := time.NewTimer(interval + jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			if err := m.Scan(ctx); err != nil && ctx.Err() == nil {
				m.logger.Error("periodic repository ownership preflight failed", "error", err)
			}
		}
	}
}

func (m *Monitor) storeResult(count int64, err error) error {
	m.mu.Lock()
	m.scanErr = err
	metrics.SetRepositoryOwnershipDrift(count)
	m.mu.Unlock()
	return err
}

// Check implements api.ReadinessProbe using the latest preflight scan.
func (m *Monitor) Check(context.Context) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scanErr
}

// RepairCommand returns the explicit operator-only repair path. The symlink
// and special-file guards must pass before ownership or modes are changed.
// Run only with all writers stopped and after reviewing Git alternates.
//
// Modes are restored selectively rather than with a blanket chmod -R u+rwX:
// owner write is granted only where requiresOwnerWrite can demand it, so the
// commit-graph files Git writes read-only are left as Git made them and the
// next maintenance run has nothing to undo.
func RepairCommand(repoPath string, uid, gid uint32) string {
	quoted := shellQuote(repoPath)
	return fmt.Sprintf("test ! -L %s && test ! -L %s && bad=$(find %s \\( ! -type d ! -type f -o -type f -links +1 \\) -print -quit) && test -z \"$bad\" && chown -R %d:%d %s && (cd %s && %s)", shellQuote(filepath.Dir(filepath.Dir(repoPath))), shellQuote(filepath.Dir(repoPath)), quoted, uid, gid, quoted, quoted, repairModesScript)
}

// repairModesScript runs inside the repository directory.
// scripts/grasp-bridge-entrypoint.sh applies the same rules.
const repairModesScript = `find . -type d -exec chmod u+rwx {} + && ` +
	`find . -type f -exec chmod u+r {} + && ` +
	`find . -type f \( ! -path './objects/*' -o -path './objects/info/*'` +
	` ! -path './objects/info/commit-graph' ! -path './objects/info/commit-graph.lock'` +
	` ! -path './objects/info/commit-graphs/commit-graph-chain'` +
	` ! -path './objects/info/commit-graphs/commit-graph-chain.lock'` +
	` ! -path './objects/info/commit-graphs/graph-*.graph' \) -exec chmod u+w {} +`

func repositoryAddress(mapping store.Mapping) string {
	return fmt.Sprintf("30617:%s:%s", mapping.Pubkey, mapping.RepoID)
}

func repositoryPath(root string, mapping store.Mapping) string {
	name := mapping.RepoName
	if name == "" {
		name = mapping.RepoID
	}
	return filepath.Join(root, mapping.Owner, name+".git")
}

func findMismatches(repoPath string, uid, gid uint32) ([]Mismatch, error) {
	var mismatches []Mismatch
	rootInfo, err := os.Lstat(repoPath)
	if err != nil {
		return nil, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("managed repository path is a symlink: %s", repoPath)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("managed repository path is not a directory: %s", repoPath)
	}

	err = filepath.WalkDir(repoPath, func(path string, entry os.DirEntry, walkErr error) error {
		// Git updates locks and refs by rename; a path may legitimately
		// disappear between readdir and stat during a periodic scan.
		if os.IsNotExist(walkErr) && path != repoPath {
			return nil
		}
		if walkErr != nil {
			return walkErr
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) && path != repoPath {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink in managed repository write path: %s", path)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("ownership metadata unavailable for %s", path)
		}
		reasons := make([]string, 0, 2)
		if stat.Uid != uid || stat.Gid != gid {
			reasons = append(reasons, "uid/gid mismatch")
		}
		if info.IsDir() {
			if info.Mode().Perm()&0o700 != 0o700 {
				reasons = append(reasons, "directory lacks owner read/write/execute permission")
			}
		} else if info.Mode().IsRegular() {
			rel, relErr := filepath.Rel(repoPath, path)
			if relErr != nil {
				return relErr
			}
			perm := info.Mode().Perm()
			if requiresOwnerWrite(rel) {
				if perm&0o600 != 0o600 {
					reasons = append(reasons, "mutable file lacks owner read+write permission")
				}
			} else {
				// Git creates loose objects, packfiles and commit-graph
				// files read-only (0444) by design; require only owner read.
				if perm&0o400 == 0 {
					reasons = append(reasons, "file lacks owner read permission")
				}
			}
		} else {
			reasons = append(reasons, "unsupported filesystem node")
		}
		if len(reasons) > 0 {
			mismatches = append(mismatches, Mismatch{Path: path, UID: stat.Uid, GID: stat.Gid, Reason: strings.Join(reasons, "; ")})
		}
		if path == filepath.Join(repoPath, "objects", "info", "alternates") {
			if err := validateAlternates(repoPath, path); err != nil {
				return err
			}
		}
		return nil
	})
	return mismatches, err
}

// requiresOwnerWrite reports whether a regular file at the given repo-relative
// path must be owner-writable for Git and Gitea to operate. Git creates loose
// objects under objects/<hex>/... and packfiles under objects/pack/... with
// mode 0444 (read-only) by design — the content is content-addressed and the
// files are immutable. Requiring owner-write on those paths is a bug that
// false-positives every normal Git repository. Only paths Git actually
// rewrites in place need write permission.
func requiresOwnerWrite(rel string) bool {
	rel = filepath.ToSlash(rel)
	if gitWritesReadOnly(rel) {
		return false
	}
	switch rel {
	case "HEAD", "ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "BISECT_LOG",
		"packed-refs", "config", "description", "index", "COMMIT_EDITMSG", "MERGE_MSG", "SQUASH_MSG",
		"gc.pid", "shallow", "grasp-migrating":
		return true
	}
	if strings.HasSuffix(rel, ".lock") {
		return true
	}
	// Anything under refs/, hooks/, info/, logs/, worktrees/ Git rewrites in
	// place. objects/info/ (packs, alternates) is likewise mutable, apart from
	// the commit-graph files matched by gitWritesReadOnly; the
	// content-addressed objects/<hex>/ and objects/pack/ trees are
	// intentionally read-only.
	switch {
	case strings.HasPrefix(rel, "refs/"),
		strings.HasPrefix(rel, "hooks/"),
		strings.HasPrefix(rel, "info/"),
		strings.HasPrefix(rel, "logs/"),
		strings.HasPrefix(rel, "worktrees/"),
		strings.HasPrefix(rel, "objects/info/"):
		return true
	}
	return false
}

// gitWritesReadOnly reports whether Git itself creates the file at the given
// slash-separated repo-relative path under objects/info/ with mode 0444. Git
// never rewrites these in place: it writes a 0444 lockfile (or a temporary
// graph layer) and renames it over the target, which needs only a writable
// parent directory. The match is exact so no other read-only content under
// objects/info/ is accepted.
func gitWritesReadOnly(rel string) bool {
	switch rel {
	case "objects/info/commit-graph", "objects/info/commit-graph.lock",
		"objects/info/commit-graphs/commit-graph-chain", "objects/info/commit-graphs/commit-graph-chain.lock":
		return true
	}
	// Split commit-graph layers: objects/info/commit-graphs/graph-<hash>.graph.
	name, ok := strings.CutPrefix(rel, "objects/info/commit-graphs/graph-")
	if !ok {
		return false
	}
	hash, ok := strings.CutSuffix(name, ".graph")
	if !ok || (len(hash) != 40 && len(hash) != 64) {
		return false
	}
	for _, c := range hash {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}

func validateAlternates(repoPath, alternatesPath string) error {
	f, err := os.Open(alternatesPath)
	if err != nil {
		return fmt.Errorf("open git alternates file %s: %w", alternatesPath, err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		value := scanner.Text()
		if value == "" {
			continue
		}
		target := value
		if !filepath.IsAbs(target) {
			target = filepath.Join(repoPath, "objects", target)
		}
		info, err := os.Stat(target + "/.")
		if err != nil {
			return fmt.Errorf("git alternate %q from %s is unavailable: %w", value, alternatesPath, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("git alternate %q from %s is not a directory", value, alternatesPath)
		}
		dir, err := os.Open(target)
		if err != nil {
			return fmt.Errorf("git alternate %q from %s is unreadable: %w", value, alternatesPath, err)
		}
		_, readErr := dir.Readdirnames(1)
		_ = dir.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("git alternate %q from %s is unreadable: %w", value, alternatesPath, readErr)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read git alternates file %s: %w", alternatesPath, err)
	}
	return nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}
