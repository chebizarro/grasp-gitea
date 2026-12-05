package nostrstate

import (
	"encoding/hex"
	"fmt"
	"strings"

	"fiatjaf.com/nostr"
)

// ParseSignedRefs validates the complete branch/tag view before a caller may
// reconcile it. Missing or malformed fields must not be mistaken for deletes.
// NIP-34 peeled tag annotations do not name independent Git refs.
func ParseSignedRefs(ev nostr.Event) (map[string]string, string, error) {
	return parseSignedRefs(ev, false, false, false)
}

// ParseLegacySignedRefs preserves the legacy treatment of HEAD as a hint.
// The branch/tag set must still be valid as a whole before mutation.
func ParseLegacySignedRefs(ev nostr.Event) (map[string]string, string, error) {
	return parseSignedRefs(ev, true, false, false)
}

const ReflectedBranchPrefix = "grasp-reflected/"

func IsReflectedBranch(branch string) bool {
	return branch == strings.TrimSuffix(ReflectedBranchPrefix, "/") || strings.HasPrefix(branch, ReflectedBranchPrefix)
}

func ParseParitySignedRefs(ev nostr.Event) (map[string]string, string, error) {
	return parseParitySignedRefs(ev, false)
}

// ParseHoldableParitySignedRefs checks the shape of a state for inert storage.
// Its output must not be used to resolve, fetch or apply any object ID.
func ParseHoldableParitySignedRefs(ev nostr.Event) (map[string]string, string, error) {
	return parseParitySignedRefs(ev, true)
}

func parseParitySignedRefs(ev nostr.Event, holdable bool) (map[string]string, string, error) {
	for _, tag := range ev.Tags {
		if len(tag) > 0 {
			if name, ok := strings.CutPrefix(tag[0], "refs/heads/"); ok && IsReflectedBranch(name) {
				return nil, "", fmt.Errorf("signed state cannot claim reflected heads")
			}
		}
	}
	return parseSignedRefs(ev, false, holdable, true)
}

func parseSignedRefs(ev nostr.Event, legacyHEAD, holdable, bareHEAD bool) (refs map[string]string, head string, err error) {
	refs = map[string]string{}
	seen := map[string]bool{}
	for _, tag := range ev.Tags {
		if len(tag) == 0 {
			continue
		}
		ref := tag[0]
		switch {
		case ref == "HEAD":
			if seen[ref] || len(tag) < 2 || !(strings.HasPrefix(tag[1], "ref: refs/heads/") || bareHEAD && strings.HasPrefix(tag[1], "refs/heads/")) {
				if legacyHEAD {
					continue
				}
				return nil, "", fmt.Errorf("invalid signed HEAD")
			}
			seen[ref] = true
			head = strings.TrimPrefix(tag[1], "ref: ")
		case strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/"):
			if strings.HasPrefix(ref, "refs/tags/") && strings.HasSuffix(ref, "^{}") {
				continue
			}
			if seen[ref] || len(tag) < 2 || !validRefName(ref) || (!fullOID(tag[1]) && !(holdable && abbreviatedOID(tag[1]))) {
				return nil, "", fmt.Errorf("invalid or duplicate signed ref %q", ref)
			}
			seen[ref] = true
			if strings.Trim(tag[1], "0") != "" {
				refs[ref] = tag[1]
			}
		}
	}
	for ref := range refs {
		for parent := ref; strings.Contains(parent, "/"); {
			parent = parent[:strings.LastIndexByte(parent, '/')]
			if _, conflict := refs[parent]; conflict {
				return nil, "", fmt.Errorf("conflicting signed refs %q and %q", parent, ref)
			}
		}
	}
	if head != "" && refs[head] == "" {
		if legacyHEAD {
			return refs, "", nil
		}
		return nil, "", fmt.Errorf("signed HEAD must name a declared branch")
	}
	return refs, head, nil
}

func abbreviatedOID(raw string) bool {
	if len(raw) < 4 || len(raw) >= 64 || len(raw) == 40 {
		return false
	}
	for _, r := range raw {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return false
		}
	}
	return true
}

func fullOID(raw string) bool {
	if (len(raw) != 40 && len(raw) != 64) || strings.ToLower(raw) != raw {
		return false
	}
	var bytes [32]byte
	_, err := hex.Decode(bytes[:], []byte(raw))
	return err == nil
}

func validRefName(ref string) bool {
	if strings.Contains(ref, "..") || strings.Contains(ref, "@{") || strings.HasSuffix(ref, ".") {
		return false
	}
	for _, part := range strings.Split(ref, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f || strings.ContainsRune("~^:?*[\\", r) {
			return false
		}
	}
	return true
}
