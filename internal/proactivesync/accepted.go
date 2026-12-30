package proactivesync

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

// ApplyGitFeed applies accepted Git views. Hydration can replay the same
// admitted revision; both paths share the current-admission placement gate.
func (s *Service) ApplyGitFeed(ctx context.Context, admission *repoadmission.Service, item repoadmission.FeedItem) error {
	if !item.Visible {
		return nil
	}
	switch item.Event.Kind {
	case nostr.KindRepositoryState:
		return admission.WithCurrentState(ctx, item, func(path string) error {
			if own, err := s.OwnSnapshot(ctx, item.Event); err != nil || own {
				return err
			}
			heads, err := admission.ReflectedHeads(ctx, item.Coordinate)
			if err != nil {
				return err
			}
			return s.applyAdmittedState(ctx, path, item.Event, nostrstate.ParseParitySignedRefs, func(ref string) bool {
				branch, ok := strings.CutPrefix(ref, "refs/heads/")
				return heads[ref] || (ok && nostrstate.IsReflectedBranch(branch))
			})
		})
	case nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate:
		return admission.WithCurrentPR(ctx, item, func(path, oid string) error {
			if err := admission.TrackPRRef(ctx, item.Coordinate, item.Event.ID.Hex(), oid); err != nil {
				return err
			}
			return repoadmission.RepairAdmittedPRRef(ctx, path, item.Event.ID, oid)
		})
	}
	return nil
}

// SnapshotLedger knows which repository-state events the bridge built itself
// from a repository's own refs.
type SnapshotLedger interface {
	IsBridgeStateSnapshotEvent(ctx context.Context, eventID string) (bool, error)
}

// SetSnapshotLedger makes the service leave refs alone for states the bridge
// published from its own snapshot of the repository.
func (s *Service) SetSnapshotLedger(ledger SnapshotLedger) {
	if s != nil {
		s.snapshots = ledger
	}
}

// OwnSnapshot reports whether ev is a state the bridge built from this
// repository's own refs after a push. Such a state holds nothing the Git
// server lacks, so it is never applied: by the time it comes back through
// admission a later push may have moved a ref, and applying the snapshot
// would silently undo that push. On an error the caller must not apply the
// state either: not knowing is not permission to move refs.
//
// Consequence: a repository re-created under the same coordinate is not
// refilled from a state this bridge once published as a snapshot.
func (s *Service) OwnSnapshot(ctx context.Context, ev nostr.Event) (bool, error) {
	if s == nil || s.snapshots == nil {
		return false, nil
	}
	known, err := s.snapshots.IsBridgeStateSnapshotEvent(ctx, ev.ID.Hex())
	if err != nil {
		return false, fmt.Errorf("check whether state %s is the bridge's own snapshot: %w", ev.ID.Hex(), err)
	}
	if known {
		s.logger.Info("repository state is the bridge's own snapshot of the Git server; refs left as they are", "event", ev.ID.Hex())
	}
	return known, nil
}

// ApplyAdmittedState changes branch/tag refs together, using expected-old
// checks to detect concurrent Git writers. Admission calls it with current
// placement and while holding the repository-placement gate. No relay or
// network operation belongs here.
func (s *Service) ApplyAdmittedState(ctx context.Context, path string, ev nostr.Event) error {
	return s.applyAdmittedState(ctx, path, ev, nostrstate.ParseLegacySignedRefs, func(string) bool { return false })
}

func (s *Service) applyAdmittedState(ctx context.Context, path string, ev nostr.Event, parse func(nostr.Event) (map[string]string, string, error), ownedByReflector func(string) bool) error {
	desired, head, err := parse(ev)
	if err != nil {
		return err
	}
	git := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "git", append([]string{"--git-dir", path}, args...)...)
	}
	// The merge bot's branch is written by the bot alone. A signed state is
	// its author's view of the refs at the time of signing; applied here it
	// would put that branch back and undo what the bot has merged since.
	//
	// The same holds for the rest of the bot's repository: a state signed
	// from an old view (a client republishing what it last saw) would delete
	// every branch and tag made since. So there a state only adds refs and
	// moves branches forward. Deleting or rewinding a ref takes a push that
	// says so, which the pre-receive hook checks against the state.
	protected, err := mergeBotProtectedRef(ctx, path)
	if err != nil {
		return err
	}
	wanted := ""
	if protected != "" {
		wanted = desired[protected]
		delete(desired, protected)
	}
	for ref, oid := range desired {
		if ownedByReflector(ref) {
			delete(desired, ref)
			if head == ref {
				head = ""
			}
			continue
		}
		exists, err := s.git.ObjectExists(ctx, path, oid)
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("object %s not present locally", oid)
		}
	}
	buf, err := git("for-each-ref", "--format=%(refname) %(objectname) %(symref)", "refs/heads/", "refs/tags/").Output()
	if err != nil {
		return err
	}
	old := map[string]string{}
	keys := make([]string, 0, len(desired))
	for _, line := range strings.Split(strings.TrimRight(string(buf), "\n"), "\n") {
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) != 3 || parts[2] != "" {
			return fmt.Errorf("unexpected symbolic or invalid branch/tag ref: %q", line)
		}
		if ownedByReflector(parts[0]) {
			continue
		}
		if protected != "" && parts[0] == protected {
			if wanted != parts[1] {
				s.logger.Info("admitted repository state left the merge bot's branch as it is", "repo", path, "event", ev.ID.Hex(),
					"ref", protected, "have", parts[1], "state", wanted)
			}
			continue
		}
		old[parts[0]] = parts[1]
		keys = append(keys, parts[0])
	}
	for ref := range desired {
		if old[ref] == "" {
			keys = append(keys, ref)
		}
	}
	slices.Sort(keys)
	var input strings.Builder
	var changes, kept []string
	input.WriteString("start\n")
	for _, ref := range keys {
		before, after := old[ref], desired[ref]
		switch {
		case after == before:
			continue
		case protected != "" && before != "" && (after == "" || !advancesRef(ctx, path, ref, before, after)):
			kept = append(kept, ref)
		case after == "":
			fmt.Fprintf(&input, "option no-deref\ndelete %s %s\n", ref, before)
			changes = append(changes, "delete "+ref+" "+before)
		case before == "":
			fmt.Fprintf(&input, "option no-deref\ncreate %s %s\n", ref, after)
			changes = append(changes, "create "+ref+" "+after)
		default:
			fmt.Fprintf(&input, "option no-deref\nupdate %s %s %s\n", ref, after, before)
			changes = append(changes, "update "+ref+" "+before+".."+after)
		}
	}
	input.WriteString("prepare\ncommit\n")
	cmd := git("update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(input.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("admitted ref transaction: %w: %s", err, out)
	}
	if len(changes) > 0 {
		// A ref moved by admitted state leaves no trace in the Git server's
		// own activity feed, so this line is the only record of it.
		shown := changes
		if len(shown) > 50 {
			shown = shown[:50]
		}
		s.logger.Info("admitted repository state changed refs", "repo", path, "event", ev.ID.Hex(),
			"changed", len(changes), "refs", shown)
	}
	if len(kept) > 0 {
		shown := kept
		if len(shown) > 50 {
			shown = shown[:50]
		}
		s.logger.Info("admitted repository state would delete or rewind refs in a merge bot repository; left as they are",
			"repo", path, "event", ev.ID.Hex(), "kept", len(kept), "refs", shown)
	}
	if head != "" {
		return s.git.SetSymbolicHEAD(ctx, path, head)
	}
	return nil
}

// mergeBotProtectedRef returns the full ref that only the merge bot may write
// in this repository, or "" when the repository has none. It reads the same
// repository-local setting as the receive hook and the bot.
func mergeBotProtectedRef(ctx context.Context, path string) (string, error) {
	out, err := exec.CommandContext(ctx, "git", "--git-dir", path, "config", "--local", "--get", "grasp.mergeBotProtectedRef").Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 {
			return "", nil
		}
		return "", fmt.Errorf("read the merge bot's protected ref: %w", err)
	}
	ref := strings.TrimSpace(string(out))
	if ref != "" && (!strings.HasPrefix(ref, "refs/heads/") || ref == "refs/heads/") {
		// The hook and the bot take this value as a branch. Anything else
		// is a misconfiguration; do not guess which ref was meant.
		return "", fmt.Errorf("grasp.mergeBotProtectedRef is %q, not a full branch ref", ref)
	}
	return ref, nil
}
