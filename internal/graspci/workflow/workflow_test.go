package workflow

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const basic = `version: 1
system: x86_64-linux
on:
  push: {branches: [main], paths: ['src/**', '!src/tests/**']}
  pull_request: {types: [opened, closed]}
  issues: {types: [opened]}
  release: {types: [published], applications: [bridge], channels: [stable]}
  workflow_dispatch:
jobs:
  build: {build: packages.x86_64-linux.example}
  test:
    needs: [build]
    steps:
      - compile: {build: packages.x86_64-linux.fixture, cache: none}
      - check: {run: fixture.check, artifacts: {report: report.txt}}
  report:
    needs: [test#check]
    inputs: {test#check: {artifacts: {report: required}}}
`

func TestGrammarAndTriggerSelection(t *testing.T) {
	w, err := Parse([]byte(basic))
	if err != nil {
		t.Fatal(err)
	}
	if got := w.Jobs["report"].Run; got != "report" {
		t.Fatalf("implicit run = %s", got)
	}
	for _, test := range []struct {
		trigger Trigger
		want    bool
	}{
		{Trigger{Kind: Push, Ref: "refs/heads/main", ChangedFiles: []string{"src/main.go"}}, true},
		{Trigger{Kind: Push, Ref: "refs/heads/main", ChangedFiles: []string{"src/tests/main.go"}}, false},
		{Trigger{Kind: Push, Ref: "refs/tags/main"}, false},
		{Trigger{Kind: PullRequest, Activity: "closed"}, true},
		{Trigger{Kind: PullRequest, Activity: "synchronize"}, false},
		{Trigger{Kind: Issues, Activity: "opened"}, true},
		{Trigger{Kind: Release, Application: "bridge", Channel: "stable"}, true},
		{Trigger{Kind: Release, Application: "bridge", Channel: "testing"}, false},
		{Trigger{Kind: Manual}, true},
	} {
		if got := w.On.Matches(test.trigger); got != test.want {
			t.Errorf("%+v: got %v want %v", test.trigger, got, test.want)
		}
	}
	for _, pair := range [][2]string{
		{"cache: none", "cache: none, shell: sh"},
		{"needs: [test#check]", "needs: [test#undeclared]"},
		{"needs: [build]", "needs: [report]"},
		{"channels: [stable]", "shell: [sh]"},
		{"version: 1", "version: '1'"},
		{"version: 1", "version: 1\nversion: 1"},
		{"needs: [build]", "needs: [true]"},
		{"report.txt", "../report.txt"},
		{"cache: none", "cache: none, run: other"},
	} {
		t.Run(pair[1], func(t *testing.T) {
			if _, err := Parse([]byte(strings.Replace(basic, pair[0], pair[1], 1))); err == nil {
				t.Fatal("accepted invalid workflow")
			}
		})
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}
func put(t *testing.T, dir, path, data string) {
	t.Helper()
	p := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}
func TestDiscoveryUsesExactCommitAndSingleRoot(t *testing.T) {
	dir := t.TempDir()
	git(t, dir, "init", "-q")
	git(t, dir, "config", "user.name", "Workflow Fixture")
	git(t, dir, "config", "user.email", "workflow@example.test")
	commit := func() string {
		git(t, dir, "add", "--all")
		git(t, dir, "-c", "core.hooksPath=/dev/null", "commit", "-qm", "fixture")
		return git(t, dir, "rev-parse", "HEAD")
	}
	put(t, dir, "flake.nix", "{}\n")
	put(t, dir, "flake.lock", "{}\n")
	put(t, dir, LegacyRoot+"/ci.yaml", basic)
	legacy := commit()
	put(t, dir, PreferredRoot+"/default.nix", "{}\n")
	empty := commit()
	put(t, dir, PreferredRoot+"/native.yaml", basic)
	preferred := commit()
	if err := os.Symlink("native.yaml", filepath.Join(dir, PreferredRoot, "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	unsafe := commit()
	for _, test := range []struct {
		commit, path string
		bad          bool
	}{{legacy, LegacyRoot + "/ci.yaml", false}, {empty, "", false}, {preferred, PreferredRoot + "/native.yaml", false}, {unsafe, "", true}} {
		files, err := Discover(t.Context(), filepath.Join(dir, ".git"), test.commit)
		if test.bad {
			if err == nil {
				t.Error("accepted symlink")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if test.path == "" {
			if len(files) != 0 {
				t.Errorf("empty canonical root fell back: %+v", files)
			}
			continue
		}
		if len(files) != 1 || files[0].Path != test.path || !sha256Hex.MatchString(files[0].SHA256) {
			t.Errorf("incorrect immutable source: %+v", files)
		}
	}
	// A comment-only YAML stream makes the parser return io.EOF.
	const emptyYAML = "# no workflow\n"
	if _, err := Parse([]byte(emptyYAML)); !errors.Is(err, io.EOF) {
		t.Fatalf("fixture did not produce EOF: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, PreferredRoot, "linked.yaml")); err != nil {
		t.Fatal(err)
	}
	put(t, dir, PreferredRoot+"/native.yaml", emptyYAML)
	_, err := Discover(t.Context(), filepath.Join(dir, ".git"), commit())
	if !errors.Is(err, ErrInvalidWorkflow) || errors.Is(err, io.EOF) {
		t.Fatalf("discovery must classify parser EOF as invalid source, not an I/O error: %v", err)
	}

}

func TestPathsIgnoreMixedChanges(t *testing.T) {
	tr := Triggers{Push: {"paths-ignore": {"docs/**"}}}
	for _, v := range []struct {
		ref   string
		files []string
		want  bool
	}{
		{"refs/heads/main", []string{"docs/readme.md", "main.go"}, true},
		{"refs/heads/main", []string{"docs/readme.md"}, false},
		{"refs/heads/main", nil, true},
		{"refs/tags/v1", []string{"docs/readme.md"}, true},
	} {
		if tr.Matches(Trigger{Kind: Push, Ref: v.ref, ChangedFiles: v.files}) != v.want {
			t.Fatalf("wrong trigger decision: %+v", v)
		}
	}
}

func TestPinnedReferenceWorkflows(t *testing.T) {
	ref := os.Getenv("NGIT_CI_REFERENCE_CHECKOUT")
	if ref == "" {
		t.Skip("set NGIT_CI_REFERENCE_CHECKOUT to verify the pinned checkout")
	}
	const pin = "8b2b76914e343b316f608989e3e334065f6961b2"
	files, err := Discover(t.Context(), git(t, ref, "rev-parse", "--absolute-git-dir"), pin)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no reference workflow files parsed")
	}
	t.Logf("parsed %d workflows at %s", len(files), pin)
}
