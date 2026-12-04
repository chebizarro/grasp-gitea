package reflector

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

var errLocalPRCommit = errors.New("reflected event commit not present locally")

// setLocalPRHead is called only under the parity placement fence. It does
// not fetch, and a concurrent Git writer cannot be silently overwritten.
func setLocalPRHead(ctx context.Context, path, branch, tip string, update bool) error {
	if (len(tip) != 40 && len(tip) != 64) || !validSHA.MatchString(tip) {
		return errLocalPRCommit
	}
	git := func(args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "git", append([]string{"--git-dir", path}, args...)...).Output()
	}
	kind, err := git("cat-file", "-t", "--", tip)
	if err != nil || strings.TrimSpace(string(kind)) != "commit" {
		return errLocalPRCommit
	}
	ref := "refs/heads/" + branch
	old, err := git("for-each-ref", "--format=%(objectname) %(symref)", ref)
	if err != nil {
		return err
	}
	before := strings.Repeat("0", len(tip))
	if len(old) > 0 {
		left, right, ok := strings.Cut(strings.TrimSuffix(string(old), "\n"), " ")
		if !ok || right != "" || len(left) != len(tip) || !validSHA.MatchString(left) {
			return fmt.Errorf("invalid reflected branch %s", ref)
		}
		if left == tip {
			return nil
		}
		if !update {
			return fmt.Errorf("reflected head %s already exists", ref)
		}
		before = left
	}
	_, err = git("update-ref", "--no-deref", ref, tip, before)
	return err
}
