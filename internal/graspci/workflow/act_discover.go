package workflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const ActPreferredRoot = ".grasp/act/workflows"
const ActLegacyRoot = ".ngit/act/workflows"

var ErrInvalidActSource = errors.New("invalid act workflow source")

type ActFile struct {
	Path, SHA256 string
	Content      []byte
}

// DiscoverAct reads the union of workflow roots at an exact commit without materializing a
// checkout. Results retain the exact source path and hash of the raw blob.
func DiscoverAct(ctx context.Context, gitDir, commit string, discard func(path, reason string)) ([]ActFile, error) {
	if !objectID.MatchString(commit) {
		return nil, fmt.Errorf("%w: exact commit required", ErrInvalidActSource)
	}
	typ, err := actGitOutput(ctx, gitDir, 64, "cat-file", "-t", commit)
	if err != nil {
		return nil, err
	}
	if string(typ) != "commit\n" {
		return nil, fmt.Errorf("%w: source is not a commit", ErrInvalidActSource)
	}
	lookup := func(root string) (string, error) {
		tree, err := lookupTreeWith(ctx, actGitOutput, gitDir, commit, root)
		if errors.Is(err, ErrInvalidWorkflow) {
			return "", fmt.Errorf("%w: %s contains a non-tree directory component", ErrInvalidActSource, root)
		}
		return tree, err
	}
	preferred, err := lookup(ActPreferredRoot)
	if err != nil {
		return nil, err
	}
	first := ActPreferredRoot
	if preferred == "" {
		first = ActLegacyRoot
	}
	var files []ActFile
	paths := map[string]bool{}
	digests := map[[sha256.Size]byte]string{}
	count := 0
	for _, root := range []string{first, ".gitea/workflows", ".github/workflows", ".hive/workflows"} {
		tree := preferred
		if root != ActPreferredRoot {
			tree, err = lookup(root)
			if err != nil {
				return nil, err
			}
		}
		if tree == "" {
			continue
		}
		raw, err := actGitOutput(ctx, gitDir, 4<<20, "ls-tree", "-r", "-t", "-z", tree)
		if err != nil {
			return nil, err
		}
		var entries []treeEntry
		for line := range bytes.SplitSeq(raw, []byte{0}) {
			if len(line) == 0 {
				continue
			}
			e, err := parseTreeEntry(string(line))
			if err != nil || !safeActPath(e.name) || (!regular(e) && (e.kind != "tree" || e.mode != "040000")) {
				return nil, fmt.Errorf("%w: invalid entry under %s: %q", ErrInvalidActSource, root, e.name)
			}
			if !regular(e) || (!strings.HasSuffix(e.name, ".yaml") && !strings.HasSuffix(e.name, ".yml")) {
				continue
			}
			count++
			if count > maxWorkflows {
				return nil, fmt.Errorf("%w: too many workflow files", ErrInvalidActSource)
			}
			entries = append(entries, e)
		}
		slices.SortFunc(entries, func(a, b treeEntry) int { return strings.Compare(a.name, b.name) })
		for _, e := range entries {
			path := root + "/" + e.name
			if paths[e.name] {
				if discard != nil {
					discard(path, "relative path shadowed by higher precedence root")
				}
				continue
			}
			// Even a byte-deduplicated winner shadows lower precedence paths.
			paths[e.name] = true
			content, err := actGitOutput(ctx, gitDir, MaxFileBytes, "cat-file", "blob", e.oid)
			if err != nil {
				return nil, fmt.Errorf("read act workflow %q: %w", path, err)
			}
			digest := sha256.Sum256(content)
			if previous, found := digests[digest]; found && previous != root {
				if discard != nil {
					discard(path, "identical workflow bytes in higher precedence root")
				}
				continue
			}
			digests[digest] = root
			files = append(files, ActFile{Path: path, SHA256: hex.EncodeToString(digest[:]), Content: content})
		}
	}
	return files, nil
}

// ActArchive exports only the admitted commit's tracked files. It never
// exposes repository metadata, remotes, worktree config or credentials.
func ActArchive(ctx context.Context, gitDir, commit string, max int) ([]byte, error) {
	if !objectID.MatchString(commit) || max < 1 || max > 32<<20 {
		return nil, fmt.Errorf("%w: invalid snapshot bounds", ErrInvalidActSource)
	}
	return actGitOutput(ctx, gitDir, max, "archive", "--format=tar", commit)
}

func actGitOutput(ctx context.Context, gitDir string, max int, args ...string) ([]byte, error) {
	return gitOutputLimited(ctx, gitDir, max, []string{"GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL="}, ErrInvalidActSource, args...)
}

func safeActPath(relative string) bool {
	if len(relative) > 512 || !utf8.ValidString(relative) || strings.ContainsAny(relative, "\\:") || strings.ContainsFunc(relative, unicode.IsControl) {
		return false
	}
	for part := range strings.SplitSeq(relative, "/") {
		if part == "" || part == "." || part == ".." || strings.EqualFold(part, ".git") {
			return false
		}
	}
	return true
}
