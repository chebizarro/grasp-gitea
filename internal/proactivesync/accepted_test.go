package proactivesync

import (
	"context"
	"errors"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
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

type fixedSnapshots struct {
	known map[string]bool
	err   error
}

func (f fixedSnapshots) IsBridgeStateSnapshotEvent(_ context.Context, eventID string) (bool, error) {
	return f.known[eventID], f.err
}

// After a plain push the bridge publishes a state built from the repository's
// own refs. When that state comes back, a later push may already have moved a
// ref; the event must be recognised so that it is not applied over it.
func TestOwnSnapshotIsRecognisedByEvent(t *testing.T) {
	ctx := context.Background()
	own := nostr.Event{ID: nostr.ID{1}, Kind: nostr.KindRepositoryState}
	// The same refs published by someone else are a request to move refs.
	other := nostr.Event{ID: nostr.ID{2}, Kind: nostr.KindRepositoryState}
	svc := New("", nil, slog.Default())
	if known, err := svc.OwnSnapshot(ctx, own); known || err != nil {
		t.Fatalf("without a ledger: %v, %v", known, err)
	}
	svc.SetSnapshotLedger(fixedSnapshots{known: map[string]bool{own.ID.Hex(): true}})
	if known, err := svc.OwnSnapshot(ctx, own); !known || err != nil {
		t.Fatalf("the bridge's own snapshot was not recognised: %v, %v", known, err)
	}
	if known, err := svc.OwnSnapshot(ctx, other); known || err != nil {
		t.Fatalf("a state from elsewhere was taken for an own snapshot: %v, %v", known, err)
	}
	// Not knowing is reported, so that the caller leaves refs alone.
	svc.SetSnapshotLedger(fixedSnapshots{err: errors.New("database is locked")})
	if known, err := svc.OwnSnapshot(ctx, own); known || err == nil {
		t.Fatalf("a failed lookup was not reported: %v, %v", known, err)
	}
}

func TestAdmittedStateLeavesTheMergeBotBranchAlone(t *testing.T) {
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
	stale := run("stale\n", "commit-tree", tree)
	merged := run("merged\n", "commit-tree", tree, "-p", stale)
	run("", "update-ref", "refs/heads/main", merged)
	run("", "update-ref", "refs/heads/task/old", stale)
	run("", "config", "grasp.mergeBotProtectedRef", "refs/heads/main")
	svc := New("", nil, slog.Default())

	// The state's author last saw main one commit back.
	behind := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{{"refs/heads/main", stale}, {"refs/heads/task/new", stale}}}
	if err := svc.ApplyAdmittedState(ctx, path, behind); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != merged {
		t.Fatalf("admitted state moved the merge bot's branch to %s", got)
	}
	if got := run("", "rev-parse", "refs/heads/task/new"); got != stale {
		t.Fatal("admitted state did not create the other branch")
	}
	// In the merge bot's repository a state does not delete what it omits.
	if got := run("", "rev-parse", "refs/heads/task/old"); got != stale {
		t.Fatalf("branch omitted from the state was changed: %s", got)
	}

	// A state that omits main must not delete it.
	without := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{{"refs/heads/task/new", stale}}}
	if err := svc.ApplyAdmittedState(ctx, path, without); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != merged {
		t.Fatalf("admitted state deleted the merge bot's branch (now %s)", got)
	}

	// Without the setting the same state moves main, as before.
	run("", "config", "--unset", "grasp.mergeBotProtectedRef")
	if err := svc.ApplyAdmittedState(ctx, path, behind); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != stale {
		t.Fatalf("unprotected main not applied: %s", got)
	}
}

// A branch that is a symbolic ref to the merge bot's branch must not be a way
// to move or delete it through proactive sync's ref writes.
func TestProactiveRefWritesDoNotFollowSymbolicRefs(t *testing.T) {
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
	stale := run("stale\n", "commit-tree", tree)
	merged := run("merged\n", "commit-tree", tree, "-p", stale)
	run("", "update-ref", "refs/heads/main", merged)
	run("", "symbolic-ref", "refs/heads/alias", "refs/heads/main")

	var g execGitRunner
	if err := g.UpdateRef(ctx, path, "refs/heads/alias", stale); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != merged {
		t.Fatalf("writing the alias moved main to %s", got)
	}
	run("", "symbolic-ref", "refs/heads/alias", "refs/heads/main")
	if err := g.DeleteRef(ctx, path, "refs/heads/alias"); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/main"); got != merged {
		t.Fatalf("deleting the alias removed main (now %s)", got)
	}

	run("", "config", "grasp.mergeBotProtectedRef", "main")
	if _, err := mergeBotProtectedRef(ctx, path); err == nil {
		t.Fatal("a protected ref that is not a full branch ref was accepted")
	}
}

// An owner's client republished the state it last saw, weeks old, and every
// branch and tag made since left the forge. In the merge bot's repository a
// state adds refs and moves branches forward; it deletes and rewinds nothing.
func TestAdmittedStateInAMergeBotRepositoryOnlyAddsAndAdvances(t *testing.T) {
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
	newer := run("newer\n", "commit-tree", tree, "-p", old)
	newest := run("newest\n", "commit-tree", tree, "-p", newer)
	run("", "update-ref", "refs/heads/main", newer)
	run("", "update-ref", "refs/heads/task/recent", newer)
	run("", "update-ref", "refs/heads/task/moving", newer)
	run("", "update-ref", "refs/tags/v2", newer)
	run("", "config", "grasp.mergeBotProtectedRef", "refs/heads/main")
	svc := New("", nil, slog.Default())

	// The old view: no task/recent, no v2, task/moving one commit back, and
	// a branch and a tag the forge does not have.
	republished := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{
		{"refs/heads/main", old}, {"refs/heads/task/moving", old},
		{"refs/heads/task/returned", old}, {"refs/tags/v1", old},
	}}
	if err := svc.ApplyAdmittedState(ctx, path, republished); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"refs/heads/main": newer, "refs/heads/task/recent": newer, "refs/heads/task/moving": newer,
		"refs/tags/v2": newer, "refs/heads/task/returned": old, "refs/tags/v1": old,
	} {
		if got := run("", "rev-parse", ref); got != want {
			t.Errorf("%s is %s, want %s", ref, got, want)
		}
	}

	// A state that moves a branch forward is applied; one that would point an
	// existing tag somewhere else is not.
	forward := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{
		{"refs/heads/task/moving", newest}, {"refs/tags/v2", newest},
	}}
	if err := svc.ApplyAdmittedState(ctx, path, forward); err != nil {
		t.Fatal(err)
	}
	if got := run("", "rev-parse", "refs/heads/task/moving"); got != newest {
		t.Errorf("a branch was not moved forward: %s", got)
	}
	if got := run("", "rev-parse", "refs/tags/v2"); got != newer {
		t.Errorf("an existing tag was moved: %s", got)
	}

	// Outside a merge bot repository the state still decides, omissions included.
	run("", "config", "--unset", "grasp.mergeBotProtectedRef")
	if err := svc.ApplyAdmittedState(ctx, path, republished); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "--git-dir", path, "rev-parse", "--verify", "--quiet", "refs/heads/task/recent").Output(); err == nil {
		t.Errorf("without the merge bot an omitted branch must go: %s", out)
	}
}
