package grasp06

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

type scope struct{ owner, identifier string }

func parseScope(npub, repo string) (scope, bool) {
	kind, key, err := nip19.Decode(npub)
	pk, ok := key.(nostr.PubKey)
	if err != nil || kind != "npub" || !ok || npub != nip19.EncodeNpub(pk) {
		return scope{}, false
	}
	raw, ok := strings.CutSuffix(repo, ".git")
	if !ok {
		return scope{}, false
	}
	id, err := url.PathUnescape(raw)
	if err != nil || !validIdentifier(id) {
		return scope{}, false
	}
	return scope{pk.Hex(), id}, true
}

func validIdentifier(id string) bool {
	return id != "" && id != "." && id != ".." && len(id) <= 251 && utf8.ValidString(id) &&
		!strings.ContainsAny(id, `/\`) && strings.IndexFunc(id, unicode.IsControl) < 0
}

func fullHex(s string, n int) bool {
	return len(s) == n && strings.IndexFunc(s, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) < 0
}

// realDir refuses symlink and physical aliases (including case-folding and
// Unicode normalization on volumes that apply them).
func realDir(path string, makeDir bool) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && makeDir {
		if err = os.Mkdir(path, 0700); err != nil {
			return err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("submission path is not a real directory")
	}
	parent := filepath.Dir(path)
	if parent == path {
		return nil
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		if ent.Name() == filepath.Base(path) {
			return nil
		}
	}
	return errors.New("submission path has a physical alias")
}

// Match checks only signed metadata; admission owns signature verification,
// policy restrictions, the hold and the relay visibility transition. The bool
// distinguishes an unrelated PR from an invalid claim on our /prs/ namespace.
func (s *Service) Match(ev nostr.Event) (nostrauthz.RepositoryCoordinate, bool, error) {
	if ev.Kind != nostr.KindGitPullRequest && ev.Kind != nostr.KindGitPullRequestUpdate {
		return nostrauthz.RepositoryCoordinate{}, false, nil
	}
	var target nostrauthz.RepositoryCoordinate
	claimed := false
	for _, tag := range ev.Tags {
		if len(tag) == 0 || tag[0] != "clone" {
			continue
		}
		for _, raw := range tag[1:] {
			u, err := url.Parse(raw)
			if err != nil || !strings.EqualFold(u.Host, s.origin.Host) {
				continue
			}
			prefix := strings.TrimRight(s.origin.EscapedPath(), "/") + "/prs/"
			escaped := u.EscapedPath()
			if !strings.HasPrefix(escaped, prefix) && !strings.HasPrefix(u.Path, strings.TrimRight(s.origin.Path, "/")+"/prs/") {
				continue
			}
			claimed = true
			if !strings.HasPrefix(escaped, prefix) || u.Scheme != s.origin.Scheme || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(raw, "#") {
				continue
			}
			parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(escaped, prefix), "/"), "/")
			if len(parts) != 2 {
				continue
			}
			sc, ok := parseScope(parts[0], parts[1])
			if !ok || sc.owner != ev.PubKey.Hex() {
				continue
			}
			for _, a := range ev.Tags {
				if len(a) < 2 || a[0] != "a" {
					continue
				}
				c, e := nostrauthz.ParseRepositoryCoordinate(a[1])
				if e != nil || c.RepoID != sc.identifier {
					continue
				}
				if target.RepoID != "" && target != c {
					return target, true, errors.New("ambiguous contributor target")
				}
				target = c
			}
		}
	}
	if !claimed {
		return target, false, nil
	}
	if target.RepoID == "" || commitOf(ev) == "" {
		return target, true, errors.New("invalid contributor clone, target or commit")
	}
	return target, true, nil
}

func commitOf(ev nostr.Event) string {
	commit := ""
	for _, tag := range ev.Tags {
		if len(tag) == 0 || tag[0] != "c" {
			continue
		}
		// As in normal admission, a hold may name either full Git OID
		// format. Only an exact received commit can ever release it.
		if len(tag) < 2 || commit != "" || (!fullHex(tag[1], 40) && !fullHex(tag[1], 64)) || strings.Trim(tag[1], "0") == "" {
			return ""
		}
		commit = tag[1]
	}
	return commit
}
