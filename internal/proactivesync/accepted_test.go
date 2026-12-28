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
