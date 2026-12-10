package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

const PreferredRoot = ".grasp/nix/workflows"
const LegacyRoot = ".ngit/nix/workflows"

// ErrInvalidWorkflow marks deterministic rejection of immutable source, not
// a transient Git or storage failure. Intake must not stall unrelated events.
var ErrInvalidWorkflow = errors.New("invalid Nix workflow source")

var objectID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

type File struct {
	Path, SHA256 string
	Workflow     *Workflow
}

type treeEntry struct{ mode, kind, oid, name string }

// PeelCommit verifies each advertised object is a commit or annotated tag,
// and that all objects peel to one exact commit in the admitted object database.
func PeelCommit(ctx context.Context, gitDir string, objects []string) (string, error) {
	if len(objects) == 0 || len(objects) > 32 {
		return "", fmt.Errorf("invalid workflow source object count")
	}
	var commit string
	for _, oid := range objects {
		if !objectID.MatchString(oid) {
			return "", fmt.Errorf("invalid workflow source object ID")
		}
		raw, err := gitOutput(ctx, gitDir, 256, "rev-parse", "--verify", "--end-of-options", oid+"^{commit}")
		next := strings.TrimSuffix(string(raw), "\n")
		if err != nil || !objectID.MatchString(next) || commit != "" && commit != next {
			return "", fmt.Errorf("workflow source objects do not identify one available commit")
		}
		commit = next
	}
	return commit, nil
}

// ChangedFiles compares two exact admitted object IDs. A missing predecessor
// leaves the diff unknown (nil), rather than misreporting an empty diff.
func ChangedFiles(ctx context.Context, gitDir, before, after string, mergeBase bool) ([]string, error) {
	if before == "" {
		return nil, nil
	}
	base, err := PeelCommit(ctx, gitDir, []string{before})
	if err != nil {
		return nil, err
	}
	head, err := PeelCommit(ctx, gitDir, []string{after})
	if err != nil {
		return nil, err
	}
	ref := head
	if mergeBase {
		ref = base + "..." + head
	}
	args := []string{"diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z"}
	if !mergeBase {
		args = append(args, base)
	}
	args = append(args, ref, "--")
	raw, err := gitOutput(ctx, gitDir, 2<<20, args...)
	if err != nil {
		return nil, err
	}
	files := []string{}
	for n := range bytes.SplitSeq(raw, []byte{0}) {
		if len(n) != 0 {
			files = append(files, string(n))
		}
	}
	return files, nil
}

// Discover reads immediate workflow files from one immutable Git tree. A
// preferred tree with no workflows still suppresses the legacy tree.
func Discover(ctx context.Context, gitDir, commit string) ([]File, error) {
	if !objectID.MatchString(commit) {
		return nil, fmt.Errorf("workflow discovery requires an exact commit ID")
	}
	typ, err := gitOutput(ctx, gitDir, 64, "cat-file", "-t", commit)
	if err != nil || string(typ) != "commit\n" {
		return nil, fmt.Errorf("workflow source is not an available commit")
	}
	var root string
	var tree string
	for _, candidate := range []string{PreferredRoot, LegacyRoot} {
		tree, err = lookupTree(ctx, gitDir, commit, candidate)
		if err != nil {
			return nil, err
		}
		if tree != "" {
			root = candidate
			break
		}
	}
	if tree == "" {
		return nil, nil
	}
	raw, err := gitOutput(ctx, gitDir, 4<<20, "ls-tree", "-z", tree)
	if err != nil {
		return nil, err
	}
	var entries []treeEntry
	for entry := range bytes.SplitSeq(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		e, err := parseTreeEntry(string(entry))
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(e.name, ".yaml") && !strings.HasSuffix(e.name, ".yml") {
			continue
		}
		if !IsFilename(e.name) || !regular(e) {
			return nil, fmt.Errorf("%w: invalid workflow file %s/%s", ErrInvalidWorkflow, root, e.name)
		}
		entries = append(entries, e)
		if len(entries) > maxWorkflows {
			return nil, fmt.Errorf("%w: too many workflow files", ErrInvalidWorkflow)
		}
	}
	if len(entries) == 0 {
		return nil, nil
	}
	for _, name := range []string{"flake.nix", "flake.lock"} {
		e, err := lookupEntry(ctx, gitDir, commit, name)
		if err != nil {
			return nil, err
		}
		if !regular(e) {
			return nil, fmt.Errorf("%w: workflow source requires regular %s", ErrInvalidWorkflow, name)
		}
	}
	// Parser and graph errors describe invalid source, not operational failures; expose only ErrInvalidWorkflow.
	var files []File
	workflows := make(map[string]*Workflow, len(entries))
	slices.SortFunc(entries, func(a, b treeEntry) int { return strings.Compare(a.name, b.name) })
	for _, e := range entries {
		content, err := gitOutput(ctx, gitDir, MaxFileBytes, "cat-file", "blob", e.oid)
		if err != nil {
			return nil, err
		}
		w, err := Parse(content)
		if err != nil {
			return nil, fmt.Errorf("%w: %s/%s: %v", ErrInvalidWorkflow, root, e.name, err)
		}
		digest := sha256.Sum256(content)
		files = append(files, File{root + "/" + e.name, hex.EncodeToString(digest[:]), w})
		workflows[e.name] = w
	}
	if err := validateGraph(workflows, true); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidWorkflow, err)
	}
	return files, nil
}

func regular(e treeEntry) bool { return e.kind == "blob" && (e.mode == "100644" || e.mode == "100755") }

type gitReader func(context.Context, string, int, ...string) ([]byte, error)

func lookupTree(ctx context.Context, gitDir, commit, path string) (string, error) {
	return lookupTreeWith(ctx, gitOutput, gitDir, commit, path)
}

func lookupTreeWith(ctx context.Context, read gitReader, gitDir, commit, path string) (string, error) {
	tree := commit
	for part := range strings.SplitSeq(path, "/") {
		e, err := lookupEntryWith(ctx, read, gitDir, tree, part)
		if err != nil {
			return "", err
		}
		if e.name == "" {
			return "", nil
		}
		if e.kind != "tree" || e.mode != "040000" {
			return "", fmt.Errorf("%w: workflow directory component %q is not a tree", ErrInvalidWorkflow, part)
		}
		tree = e.oid
	}
	return tree, nil
}
func lookupEntry(ctx context.Context, gitDir, tree, name string) (treeEntry, error) {
	return lookupEntryWith(ctx, gitOutput, gitDir, tree, name)
}

func lookupEntryWith(ctx context.Context, read gitReader, gitDir, tree, name string) (treeEntry, error) {
	raw, err := read(ctx, gitDir, 4096, "ls-tree", "-z", tree, "--", name)
	if err != nil || len(raw) == 0 {
		return treeEntry{}, err
	}
	e, err := parseTreeEntry(strings.TrimSuffix(string(raw), "\x00"))
	if err == nil && e.name != name {
		err = fmt.Errorf("unexpected Git tree path")
	}
	return e, err
}
func parseTreeEntry(line string) (treeEntry, error) {
	header, name, ok := strings.Cut(line, "\t")
	fields := strings.Fields(header)
	if !ok || len(fields) != 3 || !objectID.MatchString(fields[2]) || strings.ContainsRune(name, 0) {
		return treeEntry{}, fmt.Errorf("invalid Git tree entry")
	}
	return treeEntry{fields[0], fields[1], fields[2], name}, nil
}
func gitOutput(ctx context.Context, gitDir string, max int, args ...string) ([]byte, error) {
	return gitOutputLimited(ctx, gitDir, max, nil, nil, args...)
}

func gitOutputLimited(ctx context.Context, gitDir string, max int, env []string, limitErr error, args ...string) ([]byte, error) {
	// No checkout, hooks, or user-controlled revision syntax.
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-replace-objects", "--git-dir", gitDir}, args...)...)
	if env != nil {
		cmd.Env = append(cmd.Environ(), env...)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(out, int64(max)+1))
	if len(data) > max || readErr != nil {
		_ = cmd.Process.Kill()
	}
	err = cmd.Wait()
	if len(data) > max {
		err := fmt.Errorf("Git workflow read exceeds %d bytes", max)
		return nil, errors.Join(limitErr, err)
	}
	return data, errors.Join(readErr, err)
}
