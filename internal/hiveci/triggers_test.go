package hiveci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunsOnPushReadsTheWorkflowsOwnTrigger(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	files := map[string]string{
		"release.yml":  "name: Release\non:\n  push:\n    branches: [master]\n  workflow_dispatch:\njobs: {}\n",
		"manual.yml":   "name: CI\non:\n  workflow_dispatch:\njobs: {}\n",
		"schedule.yml": "name: Nightly\non:\n  schedule:\n    - cron: '0 3 * * *'\n  push:\n    branches: ['task/**']\njobs: {}\n",
		"bare.yml":     "on: push\njobs: {}\n",
		"list.yml":     "on: [workflow_dispatch, pull_request]\njobs: {}\n",
		"broken.yml":   "on: [push\n",
	}
	git("init", "-q")
	if err := os.MkdirAll(filepath.Join(dir, ".gitea/workflows"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, ".gitea/workflows", name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	git("add", "-A")
	git("commit", "-q", "-m", "workflows")
	commit := git("rev-parse", "HEAD")

	for _, c := range []struct {
		file, branch string
		want         bool
	}{
		{"release.yml", "master", true},
		{"release.yml", "task/x", false},
		{"manual.yml", "master", false},
		{"schedule.yml", "master", false},
		{"schedule.yml", "task/x", true},
		{"bare.yml", "master", true},
		{"list.yml", "master", false},
	} {
		got, err := runsOnPush(context.Background(), filepath.Join(dir, ".git"), commit, ".gitea/workflows/"+c.file, c.branch)
		if err != nil || got != c.want {
			t.Errorf("%s on %s: got %v, %v; want %v", c.file, c.branch, got, err, c.want)
		}
	}
	if _, err := runsOnPush(context.Background(), filepath.Join(dir, ".git"), commit, ".gitea/workflows/broken.yml", "master"); err == nil {
		t.Error("an unreadable workflow must be an error, not a quiet skip")
	}
}

// A repository mirrored to GitHub keeps GitHub's workflows in .github/workflows.
// The fleet must run only its own directory's workflows when it has one.
func TestDetectWorkflowsUsesOnlyTheFleetsOwnDirectory(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("on: push\njobs: {}\n"), 0600); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
		git("commit", "-q", "-m", name)
	}
	detect := func() string {
		t.Helper()
		got, err := detectWorkflows(context.Background(), filepath.Join(dir, ".git"), git("rev-parse", "HEAD"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(got, " ")
	}
	git("init", "-q")

	write(".github/workflows/ci.yml")
	if got := detect(); got != ".github/workflows/ci.yml" {
		t.Errorf("with only .github: got %q", got)
	}
	write(".gitea/workflows/release.yml")
	if got := detect(); got != ".gitea/workflows/release.yml" {
		t.Errorf(".gitea must replace .github: got %q", got)
	}
	write(".hive/workflows/release.yml")
	if got := detect(); got != ".hive/workflows/release.yml" {
		t.Errorf(".hive must replace .gitea: got %q", got)
	}
}

func TestCommitLineageNamesTheTreeAndTheWorkflowBytes(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	const file = ".github/workflows/release.yml"
	body := []byte("on: push\njobs: {}\n")
	if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(file)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, file), body, 0o644); err != nil {
		t.Fatal(err)
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "workflow")
	commit := git("rev-parse", "HEAD")
	sum := sha256.Sum256(body)

	tree, digest, err := commitLineage(context.Background(), filepath.Join(dir, ".git"), commit, file)
	if err != nil {
		t.Fatal(err)
	}
	if tree != git("rev-parse", "HEAD^{tree}") || digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("lineage = %s %s", tree, digest)
	}
	if _, _, err := commitLineage(context.Background(), filepath.Join(dir, ".git"), commit, "missing.yml"); err == nil {
		t.Fatal("a workflow that is not in the commit must be an error")
	}
}
