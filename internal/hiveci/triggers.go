package hiveci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"

	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"gopkg.in/yaml.v3"
)

// runsOnPush reports whether the workflow file at the commit declares a push
// trigger that covers the branch. A workflow runs only when it asks to: one
// that names only workflow_dispatch or a schedule is never started by a push
// or a merge. Other triggers in the file are not read, so a trigger this
// bridge does not know cannot hide the push beside it.
func runsOnPush(ctx context.Context, repoPath, commit, file, branch string) (bool, error) {
	raw, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "show", commit+":"+file).Output()
	if err != nil {
		return false, fmt.Errorf("read workflow %s: %w", file, err)
	}
	var doc map[string]yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Errorf("parse workflow %s: %w", file, err)
	}
	on, ok := doc["on"]
	if !ok {
		// YAML 1.1 readers turn a bare `on` key into the boolean true.
		on, ok = doc["true"]
	}
	if !ok {
		return false, nil
	}
	push := yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}
	switch on.Kind {
	case yaml.ScalarNode:
		if on.Value != workflow.Push {
			return false, nil
		}
	case yaml.SequenceNode:
		var names []string
		if err := on.Decode(&names); err != nil {
			return false, fmt.Errorf("parse workflow %s triggers: %w", file, err)
		}
		found := false
		for _, name := range names {
			found = found || name == workflow.Push
		}
		if !found {
			return false, nil
		}
	case yaml.MappingNode:
		found := false
		for i := 0; i+1 < len(on.Content); i += 2 {
			if on.Content[i].Value == workflow.Push {
				push, found = *on.Content[i+1], true
			}
		}
		if !found {
			return false, nil
		}
	default:
		return false, nil
	}
	only := yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		{Kind: yaml.ScalarNode, Tag: "!!str", Value: workflow.Push}, &push}}
	var triggers workflow.Triggers
	if err := only.Decode(&triggers); err != nil {
		return false, fmt.Errorf("parse workflow %s push trigger: %w", file, err)
	}
	return triggers.Matches(workflow.Trigger{Kind: workflow.Push, Ref: "refs/heads/" + branch}), nil
}

// commitLineage returns the tree the commit holds and the SHA-256 of the
// workflow file at that commit, so the run event names exactly what was built
// and by which instructions.
func commitLineage(ctx context.Context, repoPath, commit, file string) (tree, workflowDigest string, err error) {
	rawTree, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "rev-parse", "--verify", commit+"^{tree}").Output()
	if err != nil {
		return "", "", fmt.Errorf("read tree of %s: %w", commit, err)
	}
	raw, err := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "show", commit+":"+file).Output()
	if err != nil {
		return "", "", fmt.Errorf("read workflow %s: %w", file, err)
	}
	sum := sha256.Sum256(raw)
	return strings.TrimSpace(string(rawTree)), hex.EncodeToString(sum[:]), nil
}
