package proactivesync

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
)

// ApplyAdmittedState changes branch/tag refs together, using expected-old
// checks to detect concurrent Git writers. Admission calls it with current
// placement and while holding the repository-placement gate. No relay or
// network operation belongs here.
func (s *Service) ApplyAdmittedState(ctx context.Context, path string, ev nostr.Event) error {
	desired, head, err := nostrstate.ParseLegacySignedRefs(ev)
	if err != nil {
		return err
	}
	git := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "git", append([]string{"--git-dir", path}, args...)...)
	}
	for _, oid := range desired {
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
	input.WriteString("start\n")
	for _, ref := range keys {
		before, after := old[ref], desired[ref]
		switch {
		case after == before:
			continue
		case after == "":
			fmt.Fprintf(&input, "option no-deref\ndelete %s %s\n", ref, before)
		case before == "":
			fmt.Fprintf(&input, "option no-deref\ncreate %s %s\n", ref, after)
		default:
			fmt.Fprintf(&input, "option no-deref\nupdate %s %s %s\n", ref, after, before)
		}
	}
	input.WriteString("prepare\ncommit\n")
	cmd := git("update-ref", "--stdin")
	cmd.Stdin = strings.NewReader(input.String())
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("admitted ref transaction: %w: %s", err, out)
	}
	if head != "" {
		return s.git.SetSymbolicHEAD(ctx, path, head)
	}
	return nil
}
