package repolifecycle

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
)

var ErrIncompleteState = errors.New("retained state Git objects are incomplete")

// ReconcileParkedRefs applies one complete signed view to a quiesced
// repository. Caller must own the bridge placement fence, verify the installed
// reference hook, and establish the external-writer barrier first.
func ReconcileParkedRefs(ctx context.Context, repository string, candidate nostr.Event, reflected map[string]bool) error {
	desired, head, err := nostrstate.ParseSignedRefs(candidate)
	if err != nil {
		return err
	}
	git := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "git", append([]string{"--git-dir", repository}, args...)...)
	}
	managed := func(ref string) bool {
		branch, isBranch := strings.CutPrefix(ref, "refs/heads/")
		return reflected[ref] || isBranch && nostrstate.IsReflectedBranch(branch)
	}
	var wants []string
	for ref, oid := range desired {
		if managed(ref) {
			delete(desired, ref)
			if head == ref {
				head = ""
			}
			continue
		}
		obj, err := git("cat-file", "-t", oid).Output()
		if err != nil {
			return fmt.Errorf("%w: %s", ErrIncompleteState, oid)
		}
		if strings.HasPrefix(ref, "refs/heads/") && strings.TrimSpace(string(obj)) != "commit" {
			return fmt.Errorf("signed branch target is not a commit: %s", ref)
		}
		wants = append(wants, oid)
	}
	if len(wants) > 0 {
		args := append([]string{"rev-list", "--objects", "--missing=print", "--no-object-names"}, wants...)
		cmd := git(append(args, "--")...)
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		var missing bool
		var buf [8192]byte
		for {
			n, readErr := out.Read(buf[:])
			if strings.Contains(string(buf[:n]), "?") {
				missing = true
			}
			if readErr != nil {
				break
			}
		}
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("%w: check retained objects: %v", ErrIncompleteState, err)
		}
		if missing {
			return ErrIncompleteState
		}
	}
	buf, err := git("for-each-ref", "--format=%(refname) %(objectname) %(symref)", "refs/heads/", "refs/tags/").Output()
	if err != nil {
		return err
	}
	old := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(string(buf), "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, " ", 3)
		if len(fields) != 3 || fields[2] != "" {
			return fmt.Errorf("unsafe branch or tag state: %s", line)
		}
		if !managed(fields[0]) {
			old[fields[0]] = fields[1]
		}
	}
	keys := make([]string, 0, len(old)+len(desired))
	for ref := range old {
		keys = append(keys, ref)
	}
	for ref := range desired {
		if _, ok := old[ref]; !ok {
			keys = append(keys, ref)
		}
	}
	slices.Sort(keys)
	var tx strings.Builder
	tx.WriteString("start\n")
	for _, ref := range keys {
		before, after := old[ref], desired[ref]
		switch {
		case before == after:
			continue
		case after == "":
			fmt.Fprintf(&tx, "option no-deref\ndelete %s %s\n", ref, before)
		case before == "":
			fmt.Fprintf(&tx, "option no-deref\ncreate %s %s\n", ref, after)
		default:
			fmt.Fprintf(&tx, "option no-deref\nupdate %s %s %s\n", ref, after, before)
		}
	}
	tx.WriteString("prepare\ncommit\n")
	// Quiesce blocks all reference transactions. Only this local, expected-old
	// writer runs without the verified guard; no incoming process inherits it.
	cmd := git("-c", "core.hooksPath="+os.DevNull, "update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(tx.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("rollback ref transaction: %w: %s", err, out)
	}
	if head != "" {
		if out, err := git("-c", "core.hooksPath="+os.DevNull, "symbolic-ref", "HEAD", head).CombinedOutput(); err != nil {
			return fmt.Errorf("rollback HEAD: %w: %s", err, out)
		}
	}
	return nil
}
