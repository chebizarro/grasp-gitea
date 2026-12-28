package proactivesync

import (
	"context"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"

	"github.com/sharegap/grasp-gitea/internal/nostrstate"
)

func TestApplyAdmittedStateValidatesAllRefsBeforeMutation(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "repo.git")
	run := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"--git-dir", path}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
		return strings.TrimSpace(string(out))
	}
	run("", "init", "--bare")
	run("", "config", "user.name", "Test")
	run("", "config", "user.email", "test@example.test")
	tree := run("", "mktree")
	old := run("old\n", "commit-tree", tree)
	next := run("next\n", "commit-tree", tree, "-p", old)
	for _, ref := range []string{"refs/heads/main", "refs/tags/old", "refs/nostr/keep"} {
		run("", "update-ref", ref, old)
	}
	svc := New("", nil, slog.Default())
	ev := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{{"refs/heads/main", next}, {"refs/heads/bad..ref", next}}}
	if err := svc.ApplyAdmittedState(ctx, path, ev); err == nil {
		t.Fatal("invalid signed ref was accepted")
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != old {
		t.Fatal("invalid revision changed main")
	}
	if got := run("", "rev-parse", "refs/tags/old"); got != old {
		t.Fatal("invalid revision pruned an unrelated tag")
	}
	run("", "symbolic-ref", "HEAD", "refs/heads/previous")
	ev.Tags[1] = nostr.Tag{"HEAD", "ref: refs/heads/undeclared"}
	if err := svc.ApplyAdmittedState(ctx, path, ev); err != nil {
		t.Fatalf("legacy HEAD hint blocked mutation: %v", err)
	}
	if got := run("", "symbolic-ref", "HEAD"); got != "refs/heads/previous" {
		t.Fatalf("unusable HEAD hint mutated HEAD: %s", got)
	}
	ev.Tags[1] = nostr.Tag{"HEAD", "ref: refs/heads/main"}
	if err := svc.ApplyAdmittedState(ctx, path, ev); err != nil {
		t.Fatal(err)
	}
	if err := svc.ApplyAdmittedState(ctx, path, ev); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != next {
		t.Fatalf("main: %s", got)
	}
	if got := run("", "for-each-ref", "--format=%(refname)", "refs/tags"); got != "" {
		t.Fatalf("omitted tag still present: %s", got)
	}
	if got := run("", "rev-parse", "refs/nostr/keep"); got != old {
		t.Fatal("admitted state pruned unrelated namespace")
	}
	if got := run("", "symbolic-ref", "HEAD"); got != "refs/heads/main" {
		t.Fatalf("HEAD: %s", got)
	}
}

type fixedSnapshots map[string]bool

func (f fixedSnapshots) IsBridgeStateSnapshot(_ context.Context, coordinate, digest string) (bool, error) {
	return f[coordinate+" "+digest], nil
}

// After a plain push the bridge publishes a state built from the repository's
// own refs. When that state comes back, a later push may already have moved a
// ref; the snapshot must be recognised so that it is not applied over it.
func TestOwnSnapshotIsRecognisedByDigestAndRepository(t *testing.T) {
	ctx := context.Background()
	oid := strings.Repeat("a", 40)
	ev := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{
		{"d", "repo"}, {"refs/heads/main", oid}, {"HEAD", "ref: refs/heads/main"}}}
	digest, err := nostrstate.EventStateDigest(&ev)
	if err != nil {
		t.Fatal(err)
	}
	svc := New("", nil, slog.Default())
	if svc.OwnSnapshot(ctx, "30617:owner:repo", ev) {
		t.Fatal("a state was taken for an own snapshot without a ledger")
	}
	svc.SetSnapshotLedger(fixedSnapshots{"30617:owner:repo " + digest: true})
	if !svc.OwnSnapshot(ctx, "30617:owner:repo", ev) {
		t.Fatal("the bridge's own snapshot was not recognised")
	}
	if svc.OwnSnapshot(ctx, "30617:other:repo", ev) {
		t.Fatal("a snapshot of one repository was recognised for another")
	}
	moved := ev
	moved.Tags = nostr.Tags{{"d", "repo"}, {"refs/heads/main", strings.Repeat("b", 40)}, {"HEAD", "ref: refs/heads/main"}}
	if svc.OwnSnapshot(ctx, "30617:owner:repo", moved) {
		t.Fatal("a state from elsewhere was taken for an own snapshot")
	}
}
