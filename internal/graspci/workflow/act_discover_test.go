package workflow

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func TestActDiscoveryPrecedence(t *testing.T) {
	dir := t.TempDir()
	git := func(input string, args ...string) string {
		t.Helper()
		c := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir, "-c", "user.name=Act Test", "-c", "user.email=act@example.invalid"}, args...)...)
		c.Stdin = strings.NewReader(input)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("", "init", "--bare", "-q")
	blob := func(content string) string { return git(content, "hash-object", "-w", "--stdin") }
	// Build Git trees directly: a checkout cannot represent an empty tree.
	tree := func(entries ...string) string { return git(strings.Join(entries, "\n")+"\n", "mktree") }
	dirEntry := func(name, id string) string { return "040000 tree " + id + "\t" + name }
	fileEntry := func(name, content string) string { return "100644 blob " + blob(content) + "\t" + name }
	canonicalBytes := "on: push\r\njobs: {}"
	canonical := tree(fileEntry("same.yml", canonicalBytes), fileEntry("repeat.yaml", "duplicate"), fileEntry("repeat-again.yaml", "duplicate"), dirEntry("sub", tree(fileEntry("deep.yml", "deep"))))
	legacy := tree(fileEntry("old.yaml", "legacy"))
	gitea := tree(fileEntry("same.yml", "gitea"), fileEntry("shadow.yaml", "duplicate"), fileEntry("gitea.yaml", "gitea-specific"))
	github := tree(fileEntry("shadow.yaml", "must stay shadowed"), fileEntry("same.yml", "github"), fileEntry("github.yaml", "github-specific"))
	hive := tree(fileEntry("copied.yml", "github-specific"), fileEntry("hive.yml", "hive-specific"))
	commit := func(preferred, gha string) string {
		t.Helper()
		roots := []string{dirEntry(".ngit", tree(dirEntry("act", tree(dirEntry("workflows", legacy))))), dirEntry(".gitea", tree(dirEntry("workflows", gitea))), dirEntry(".github", tree(dirEntry("workflows", gha))), dirEntry(".hive", tree(dirEntry("workflows", hive)))}
		if preferred != "" {
			roots = append(roots, dirEntry(".grasp", tree(dirEntry("act", tree(dirEntry("workflows", preferred))))))
		}
		sort.Strings(roots)
		return git("act fixture\n", "commit-tree", tree(roots...))
	}
	for _, tc := range []struct {
		name, preferred string
		want, discarded []string
	}{
		{"canonical", canonical, []string{ActPreferredRoot + "/repeat-again.yaml", ActPreferredRoot + "/repeat.yaml", ActPreferredRoot + "/same.yml", ActPreferredRoot + "/sub/deep.yml", ".gitea/workflows/gitea.yaml", ".github/workflows/github.yaml", ".hive/workflows/hive.yml"}, []string{".gitea/workflows/same.yml", ".gitea/workflows/shadow.yaml", ".github/workflows/same.yml", ".github/workflows/shadow.yaml", ".hive/workflows/copied.yml"}},
		{"legacy", "", []string{ActLegacyRoot + "/old.yaml", ".gitea/workflows/gitea.yaml", ".gitea/workflows/same.yml", ".gitea/workflows/shadow.yaml", ".github/workflows/github.yaml", ".hive/workflows/hive.yml"}, []string{".github/workflows/same.yml", ".github/workflows/shadow.yaml", ".hive/workflows/copied.yml"}},
		{"empty-canonical", git("", "mktree"), []string{".gitea/workflows/gitea.yaml", ".gitea/workflows/same.yml", ".gitea/workflows/shadow.yaml", ".github/workflows/github.yaml", ".hive/workflows/hive.yml"}, []string{".github/workflows/same.yml", ".github/workflows/shadow.yaml", ".hive/workflows/copied.yml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var discarded []string
			got, err := DiscoverAct(t.Context(), dir, commit(tc.preferred, github), func(path, reason string) {
				if reason == "" {
					t.Error("missing discard reason")
				}
				discarded = append(discarded, path)
			})
			if err != nil {
				t.Fatal(err)
			}
			var paths []string
			for _, f := range got {
				paths = append(paths, f.Path)
				if f.SHA256 != fmt.Sprintf("%x", sha256.Sum256(f.Content)) {
					t.Errorf("incorrect hash: %s", f.Path)
				}
				if f.Path == ActPreferredRoot+"/same.yml" && (string(f.Content) != canonicalBytes || f.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(canonicalBytes)))) {
					t.Errorf("incorrect winning blob: %q", f.Content)
				}
			}
			if !reflect.DeepEqual(paths, tc.want) || !reflect.DeepEqual(discarded, tc.discarded) {
				t.Fatalf("paths=%v, discarded=%v", paths, discarded)
			}
		})
	}
	for name, bad := range map[string]string{
		"symlink":   "120000 blob " + blob("same.yml") + "\tbad.yml",
		"gitlink":   "160000 commit " + commit(canonical, github) + "\tsubmodule",
		"unsafe":    fileEntry("dir\\bad.yml", "unsafe"),
		"oversized": fileEntry("big.yml", strings.Repeat("a", MaxFileBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DiscoverAct(context.Background(), dir, commit(canonical, tree(bad)), nil); !errors.Is(err, ErrInvalidActSource) {
				t.Fatalf("want invalid act source, got %v", err)
			}
		})
	}
}
