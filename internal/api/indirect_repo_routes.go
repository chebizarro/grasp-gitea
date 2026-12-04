package api

import "strings"

// Gitea 1.24's global attachment UUID, signed artifact preview and storage
// avatar handlers do not bind the request to a repository in the path. Do
// not proxy them in guarded deployments: this bridge cannot reverse-map
// those keys before the backend opens the object. Repository-scoped versions
// of these handlers remain behind the ordinary owner/repo or numeric-ID gate.
// LFS object hashes, raw file refs, release assets, and Git archives in the
// native repository routes are bound by their containing repository path.
func unboundRepositoryContent(parts []string) bool {
	if len(parts) == 0 {
		return false
	}
	is := func(i int, v string) bool { return i < len(parts) && strings.EqualFold(parts[i], v) }
	if is(0, "attachments") || is(0, "repo-avatars") || is(0, "v2") {
		return true
	}
	if is(0, "-") && is(1, "actions") && is(2, "artifacts") {
		return true
	}
	if is(0, "api") && (is(1, "actions_pipeline") || is(1, "packages")) {
		return true
	}
	if is(0, "api") && is(1, "v1") && (is(2, "packages") || (is(2, "admin") && is(3, "packages"))) {
		return true
	}
	// Registry packages have their own namespace but may be linked to a
	// repository. A standalone download does not prove which repository.
	return is(1, "-") && is(2, "packages")
}
