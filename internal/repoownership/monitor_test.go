package repoownership

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/store"
)

type testMappings []store.Mapping

func (m testMappings) ListMappings(context.Context) ([]store.Mapping, error) {
	return append([]store.Mapping(nil), m...), nil
}

func initBareRepo(t *testing.T) (string, store.Mapping, string) {
	t.Helper()
	root := t.TempDir()
	mapping := store.Mapping{Pubkey: strings.Repeat("a", 64), RepoID: "project", Owner: "org", RepoName: "hosted"}
	repoPath := filepath.Join(root, "org", "hosted.git")
	if out, err := exec.Command("git", "init", "--bare", repoPath).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v: %s", err, out)
	}
	return root, mapping, repoPath
}

func TestMonitorDetectsManagedRepositoryOwnershipDriftAndRechecks(t *testing.T) {
	root, mapping, repoPath := initBareRepo(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	var logs bytes.Buffer
	monitor := newMonitor(root, testMappings{mapping}, slog.New(slog.NewTextHandler(&logs, nil)), uid, gid)
	if err := monitor.Scan(t.Context()); err != nil {
		t.Fatalf("clean Scan: %v", err)
	}

	head := filepath.Join(repoPath, "HEAD")
	if err := os.Chmod(head, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := monitor.Scan(t.Context()); err == nil {
		t.Fatal("drifted Scan succeeded")
	}
	if err := monitor.Check(t.Context()); err == nil || !strings.Contains(err.Error(), "unsafe managed repository") {
		t.Fatalf("drifted Check = %v", err)
	}
	for _, want := range []string{"repo_address=30617:" + mapping.Pubkey + ":project", "repo_path=" + repoPath, "offending_path=" + head, "reason=", "repair_command="} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("preflight log missing %q:\n%s", want, logs.String())
		}
	}
	if err := os.Chmod(head, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := monitor.Scan(t.Context()); err != nil {
		t.Fatalf("repaired Scan: %v", err)
	}
	if err := monitor.Check(t.Context()); err != nil {
		t.Fatalf("repaired Check: %v", err)
	}
}

func TestMonitorRejectsWrongGitIdentity(t *testing.T) {
	root, mapping, repoPath := initBareRepo(t)
	// Use deliberately wrong expectations: no privileged test chown needed.
	var logs bytes.Buffer
	monitor := newMonitor(root, testMappings{mapping}, slog.New(slog.NewTextHandler(&logs, nil)), uint32(os.Geteuid())+1, uint32(os.Getegid())+1)
	if err := monitor.CheckRepository(mapping); err == nil {
		t.Fatal("provisioning preflight accepted wrong UID/GID")
	}
	if !strings.Contains(logs.String(), repoPath) || !strings.Contains(logs.String(), "uid/gid mismatch") {
		t.Fatalf("missing ownership diagnosis: %s", logs.String())
	}
}

func TestMonitorRejectsSymlinkedPhysicalOwner(t *testing.T) {
	root, mapping, repoPath := initBareRepo(t)
	owner := filepath.Dir(repoPath)
	moved := filepath.Join(t.TempDir(), "owner")
	if err := os.Rename(owner, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, owner); err != nil {
		t.Fatal(err)
	}
	monitor := New(root, testMappings{mapping}, nil)
	if err := monitor.Scan(t.Context()); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Scan = %v, want symlink rejection", err)
	}
}

func TestFindMismatchesCoversBareRepositoryWritePathsAndModes(t *testing.T) {
	_, _, repoPath := initBareRepo(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	paths := []struct {
		name string
		dir  bool
	}{
		{"packed-refs", false}, {"HEAD", false}, {"config", false},
		{"hooks", true}, {"hooks/grasp", false}, {"info", true}, {"info/marker", false},
		{"refs", true}, {"refs/heads", true}, {"refs/heads/main", false},
		{"objects", true}, {"objects/info", true}, {"objects/info/packs", false},
		{"objects/info/commit-graphs", true},
		{"worktrees", true}, {"worktrees/bridge", true}, {"worktrees/bridge/gitdir", false},
		{"grasp-migrating", false},
	}
	for _, item := range paths {
		path := filepath.Join(repoPath, item.name)
		if item.dir {
			if err := os.MkdirAll(path, 0o700); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("fixture\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	for _, item := range paths {
		t.Run(strings.ReplaceAll(item.name, "/", "_"), func(t *testing.T) {
			path := filepath.Join(repoPath, item.name)
			badMode := os.FileMode(0o500)
			goodMode := os.FileMode(0o700)
			if !item.dir {
				badMode, goodMode = 0o400, 0o600
			}
			if err := os.Chmod(path, badMode); err != nil {
				t.Fatal(err)
			}
			mismatches, err := findMismatches(repoPath, uid, gid)
			if err != nil {
				t.Fatalf("findMismatches: %v", err)
			}
			found := false
			for _, mismatch := range mismatches {
				if mismatch.Path == path && strings.Contains(mismatch.Reason, "lacks owner") {
					found = true
				}
			}
			if !found {
				t.Fatalf("writability mismatch not reported for %s: %+v", path, mismatches)
			}
			if err := os.Chmod(path, goodMode); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFindMismatchesRejectsSymlinkedRefs(t *testing.T) {
	_, _, repoPath := initBareRepo(t)
	if err := os.RemoveAll(filepath.Join(repoPath, "refs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(repoPath, "refs")); err != nil {
		t.Fatal(err)
	}
	_, err := findMismatches(repoPath, uint32(os.Geteuid()), uint32(os.Getegid()))
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("findMismatches error = %v, want symlink rejection", err)
	}
}

func TestFindMismatchesValidatesAlternatesWithoutScanningTarget(t *testing.T) {
	_, _, repoPath := initBareRepo(t)
	alternate := t.TempDir()
	if err := os.Chmod(alternate, 0o500); err != nil {
		t.Fatal(err)
	}
	alternates := filepath.Join(repoPath, "objects", "info", "alternates")
	if err := os.WriteFile(alternates, []byte(alternate+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mismatches, err := findMismatches(repoPath, uint32(os.Geteuid()), uint32(os.Getegid()))
	if err != nil {
		t.Fatalf("readable alternate rejected: %v", err)
	}
	for _, mismatch := range mismatches {
		if strings.HasPrefix(mismatch.Path, alternate) {
			t.Fatalf("alternate target was scanned: %+v", mismatch)
		}
	}
	if err := os.WriteFile(alternates, []byte(filepath.Join(t.TempDir(), "missing")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := findMismatches(repoPath, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("missing alternate error = %v", err)
	}
}

func TestFindMismatchesAllowsReadOnlyLooseObjectsAndPacks(t *testing.T) {
	// Git creates loose objects (objects/<hex>/<hex>...) and packfiles
	// (objects/pack/*.pack, .idx, .rev, .mtimes, .bitmap) with mode 0444 by
	// design; they are content-addressed and intentionally immutable. The
	// monitor must NOT report those files as writability drift or every
	// normal Git repository would fail readiness — the Track B regression
	// on 2026-09-06 that rolled back the deploy.
	_, _, repoPath := initBareRepo(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())

	looseDir := filepath.Join(repoPath, "objects", "ab")
	if err := os.MkdirAll(looseDir, 0o700); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(looseDir, "cdef0123456789")
	if err := os.WriteFile(loose, []byte("loose-content"), 0o444); err != nil {
		t.Fatal(err)
	}
	packDir := filepath.Join(repoPath, "objects", "pack")
	if err := os.MkdirAll(packDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"pack-deadbeef.pack", "pack-deadbeef.idx", "pack-deadbeef.rev",
		"pack-deadbeef.mtimes", "pack-deadbeef.bitmap",
	} {
		if err := os.WriteFile(filepath.Join(packDir, name), []byte("pack"), 0o444); err != nil {
			t.Fatal(err)
		}
	}

	mismatches, err := findMismatches(repoPath, uid, gid)
	if err != nil {
		t.Fatalf("findMismatches: %v", err)
	}
	for _, m := range mismatches {
		t.Errorf("read-only content-addressed path unexpectedly flagged: %+v", m)
	}

	// Sanity: HEAD at 0400 must still be flagged (it needs owner write).
	head := filepath.Join(repoPath, "HEAD")
	if err := os.Chmod(head, 0o400); err != nil {
		t.Fatal(err)
	}
	mismatches, err = findMismatches(repoPath, uid, gid)
	if err != nil {
		t.Fatalf("findMismatches after chmod HEAD: %v", err)
	}
	var sawHEAD bool
	for _, m := range mismatches {
		if m.Path == head && strings.Contains(m.Reason, "read+write") {
			sawHEAD = true
		}
	}
	if !sawHEAD {
		t.Fatalf("HEAD at 0400 must be flagged as needing read+write; got %+v", mismatches)
	}
}

func TestRequiresOwnerWriteClassification(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{"HEAD", true}, {"packed-refs", true}, {"config", true}, {"description", true},
		{"grasp-migrating", true},
		{"refs/heads/main", true}, {"refs/nostr/abc", true},
		{"hooks/pre-receive", true}, {"info/exclude", true}, {"logs/HEAD", true},
		{"objects/info/packed-refs", true}, {"objects/info/packs", true},
		{"objects/info/alternates", true},
		// Git writes commit-graph files (and their lockfiles) 0444.
		{"objects/info/commit-graph", false}, {"objects/info/commit-graph.lock", false},
		{"objects/info/commit-graphs/commit-graph-chain", false},
		{"objects/info/commit-graphs/commit-graph-chain.lock", false},
		{"objects/info/commit-graphs/graph-" + strings.Repeat("a", 40) + ".graph", false},
		{"objects/info/commit-graphs/graph-" + strings.Repeat("a", 64) + ".graph", false},
		// The exemption is exact: lookalikes stay mutable.
		{"objects/info/commit-graph.bak", true}, {"objects/info/commit-graphs/other", true},
		{"objects/info/commit-graphs/graph-zz.graph", true},
		{"objects/info/commit-graphs/graph-" + strings.Repeat("a", 40) + ".graph.lock", true},
		{"objects/info/sub/commit-graph", true}, {"info/commit-graph", true},
		{"refs/heads/main.lock", true}, {"HEAD.lock", true},
		{"objects/ab/cdef0123456789", false},
		{"objects/pack/pack-deadbeef.pack", false},
		{"objects/pack/pack-deadbeef.idx", false},
		{"objects/pack/pack-deadbeef.bitmap", false},
	}
	for _, tc := range cases {
		if got := requiresOwnerWrite(tc.rel); got != tc.want {
			t.Errorf("requiresOwnerWrite(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestRepairCommandShellQuotesRepositoryPath(t *testing.T) {
	got := RepairCommand("/gitea-data/git/repositories/acme team/repo's.git", 1000, 1000)
	if !strings.Contains(got, "chown -R 1000:1000") || !strings.Contains(got, "repo'\"'\"'s.git") {
		t.Fatalf("RepairCommand() = %q", got)
	}
	if strings.Contains(got, "chmod -R") {
		t.Fatalf("RepairCommand() recommends a blanket chmod that Git maintenance undoes: %q", got)
	}
}

// writeCommitGraphs makes Git itself write both commit-graph layouts so the
// fixtures carry the modes Git really uses.
func writeCommitGraphs(t *testing.T, repoPath string) []string {
	t.Helper()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoPath,
			"-c", "user.name=test", "-c", "user.email=test@example.invalid"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
	}
	const emptyTree = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	git("update-ref", "refs/heads/main", commitTree(t, repoPath, emptyTree))
	git("commit-graph", "write", "--reachable", "--split=no-merge")
	chain, err := filepath.Glob(filepath.Join(repoPath, "objects", "info", "commit-graphs", "*"))
	if err != nil || len(chain) < 2 {
		t.Fatalf("split commit-graph not written: %v %v", chain, err)
	}
	// Keep the split layers on disk and add a monolithic graph beside them.
	monolithic := filepath.Join(repoPath, "objects", "info", "commit-graph")
	other := filepath.Join(t.TempDir(), "other.git")
	if out, err := exec.Command("git", "clone", "--bare", "--no-hardlinks", "-q", repoPath, other).CombinedOutput(); err != nil {
		t.Fatalf("git clone: %v: %s", err, out)
	}
	if out, err := exec.Command("git", "-C", other, "commit-graph", "write", "--reachable").CombinedOutput(); err != nil {
		t.Fatalf("git commit-graph write: %v: %s", err, out)
	}
	if err := os.Rename(filepath.Join(other, "objects", "info", "commit-graph"), monolithic); err != nil {
		t.Fatal(err)
	}
	return append(chain, monolithic)
}

func commitTree(t *testing.T, repoPath, tree string) string {
	t.Helper()
	cmd := exec.Command("git", "-C", repoPath, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"hash-object", "-t", "tree", "-w", "/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != tree {
		t.Fatalf("git hash-object: %v: %s", err, out)
	}
	cmd = exec.Command("git", "-C", repoPath, "-c", "user.name=test", "-c", "user.email=test@example.invalid",
		"commit-tree", "-m", "fixture", tree)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git commit-tree: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestMonitorReadyWithGitWrittenReadOnlyCommitGraph(t *testing.T) {
	// Regression: production readiness failed on
	// cascadia/bahia.git/objects/info/commit-graph, which Git writes 0444.
	root, mapping, repoPath := initBareRepo(t)
	graphs := writeCommitGraphs(t, repoPath)
	for _, path := range graphs {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o444 {
			t.Fatalf("Git wrote %s with mode %04o, want 0444", path, info.Mode().Perm())
		}
	}

	var logs bytes.Buffer
	monitor := newMonitor(root, testMappings{mapping}, slog.New(slog.NewTextHandler(&logs, nil)),
		uint32(os.Geteuid()), uint32(os.Getegid()))
	if err := monitor.Scan(context.Background()); err != nil {
		t.Fatalf("Scan with Git-written commit-graph: %v\n%s", err, logs.String())
	}
	if err := monitor.Check(context.Background()); err != nil {
		t.Fatalf("readiness with Git-written commit-graph: %v", err)
	}
	if err := monitor.CheckRepository(mapping); err != nil {
		t.Fatalf("CheckRepository with Git-written commit-graph: %v", err)
	}
}

func TestFindMismatchesKeepsStrictChecksAroundCommitGraph(t *testing.T) {
	_, _, repoPath := initBareRepo(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	graphs := writeCommitGraphs(t, repoPath)
	monolithic := graphs[len(graphs)-1]
	infoDir := filepath.Dir(monolithic)

	reasonFor := func(t *testing.T, path string) string {
		t.Helper()
		mismatches, err := findMismatches(repoPath, uid, gid)
		if err != nil {
			t.Fatalf("findMismatches: %v", err)
		}
		for _, mismatch := range mismatches {
			if mismatch.Path == path {
				return mismatch.Reason
			}
		}
		return ""
	}

	t.Run("wrong owner", func(t *testing.T) {
		mismatches, err := findMismatches(repoPath, uid+1, gid+1)
		if err != nil {
			t.Fatalf("findMismatches: %v", err)
		}
		for _, mismatch := range mismatches {
			if mismatch.Path == monolithic && strings.Contains(mismatch.Reason, "uid/gid mismatch") {
				return
			}
		}
		t.Fatalf("wrongly owned commit-graph not reported: %+v", mismatches)
	})
	t.Run("unreadable", func(t *testing.T) {
		if err := os.Chmod(monolithic, 0o044); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(monolithic, 0o444)
		if reason := reasonFor(t, monolithic); !strings.Contains(reason, "lacks owner read permission") {
			t.Fatalf("unreadable commit-graph reason = %q", reason)
		}
	})
	t.Run("unwritable parent directory", func(t *testing.T) {
		if err := os.Chmod(infoDir, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(infoDir, 0o700)
		if reason := reasonFor(t, infoDir); !strings.Contains(reason, "directory lacks owner") {
			t.Fatalf("unwritable objects/info reason = %q", reason)
		}
	})
	t.Run("read-only sibling", func(t *testing.T) {
		for _, name := range []string{"packs", "alternates-backup", "commit-graph.bak", "commit-graphs/stray"} {
			path := filepath.Join(infoDir, name)
			if err := os.WriteFile(path, nil, 0o444); err != nil {
				t.Fatal(err)
			}
			if reason := reasonFor(t, path); !strings.Contains(reason, "mutable file lacks owner read+write") {
				t.Fatalf("read-only %s reason = %q", name, reason)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		}
	})
	t.Run("repair refuses hard link", func(t *testing.T) {
		// Hard links are rejected by the repair guard, before any chown/chmod.
		link := filepath.Join(t.TempDir(), "commit-graph-link")
		if err := os.Link(monolithic, link); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(link)
		head := filepath.Join(repoPath, "HEAD")
		if err := os.Chmod(head, 0o400); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(head, 0o600)
		if out, err := exec.Command("sh", "-ec", RepairCommand(repoPath, uid, gid)).CombinedOutput(); err == nil {
			t.Fatalf("repair command accepted a hard-linked commit-graph: %s", out)
		}
		if reason := reasonFor(t, head); !strings.Contains(reason, "read+write") {
			t.Fatalf("refused repair still changed modes; HEAD reason = %q", reason)
		}
	})
	t.Run("symlink", func(t *testing.T) {
		target := filepath.Join(t.TempDir(), "commit-graph")
		if err := os.Rename(monolithic, target); err != nil {
			t.Fatal(err)
		}
		defer os.Rename(target, monolithic)
		if err := os.Symlink(target, monolithic); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(monolithic)
		if _, err := findMismatches(repoPath, uid, gid); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlinked commit-graph error = %v", err)
		}
	})
}

func TestRepairCommandRestoresModesWithoutTouchingCommitGraph(t *testing.T) {
	_, _, repoPath := initBareRepo(t)
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid())
	graphs := writeCommitGraphs(t, repoPath)
	for _, path := range []string{"HEAD", "config", "objects/info/packs", "refs/heads/main"} {
		full := filepath.Join(repoPath, path)
		if path == "objects/info/packs" {
			if err := os.WriteFile(full, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Chmod(full, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	refs := filepath.Join(repoPath, "refs")
	if err := os.Chmod(refs, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(refs, 0o700) })
	if mismatches, err := findMismatches(repoPath, uid, gid); err != nil || len(mismatches) != 5 {
		t.Fatalf("fixture drift = %+v, %v; want 5 mismatches", mismatches, err)
	}

	if out, err := exec.Command("sh", "-ec", RepairCommand(repoPath, uid, gid)).CombinedOutput(); err != nil {
		t.Fatalf("repair command: %v: %s", err, out)
	}
	mismatches, err := findMismatches(repoPath, uid, gid)
	if err != nil || len(mismatches) != 0 {
		t.Fatalf("after repair: %+v, %v", mismatches, err)
	}
	for _, path := range graphs {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o444 {
			t.Errorf("repair changed %s to %04o; Git maintenance would undo it", path, info.Mode().Perm())
		}
	}
}
