package api

import (
	"net/http"
	"strings"
)

// A repository prefix does not prove which repository owns an attachment
// UUID. Gitea 1.26 checks the path's repo ID only for newer attachments and
// may otherwise use the wrong repo's permissions. Gitea 28 checks the linked
// repo without a date cutoff, but 1.26 remains supported. Keep these aliases closed
// even without the indirect-content guard. Release tag/filename downloads
// resolve the attachment through a release in the path's repository instead.
func ambiguousRepositoryAttachmentAlias(parts []string) bool {
	return (len(parts) >= 4 && strings.EqualFold(parts[2], "attachments")) ||
		(len(parts) >= 5 && strings.EqualFold(parts[2], "releases") && strings.EqualFold(parts[3], "attachments")) ||
		(len(parts) >= 6 && (strings.EqualFold(parts[2], "issues") || strings.EqualFold(parts[2], "pulls")) && strings.EqualFold(parts[4], "attachments"))
}

// Global UUID, signed artifact preview and avatar handlers do not bind the
// request to a repository in the path. Do not proxy these routes when the
// bridge must enforce repository visibility.
func unboundRepositoryContent(method string, parts []string) bool {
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
	if is(0, "twirp") && is(1, "github.actions.results.api.v1.ArtifactService") {
		return true
	}
	if is(0, "api") && (is(1, "actions_pipeline") || is(1, "packages")) {
		return true
	}
	if is(0, "api") && is(1, "v1") {
		if is(2, "packages") || (is(2, "admin") && is(3, "packages")) {
			return true
		}
		// The organization bulk-delete endpoint targets every repo in the
		// org, none of which can be authorized by this URL.
		if method == http.MethodDelete && is(2, "orgs") && is(4, "repos") && len(parts) == 5 {
			return true
		}
		// Owner boards can list and move issues across repositories using
		// global IDs. Only repository-scoped boards bind those IDs to the
		// repository checked by the bridge.
		if (is(2, "user") && is(3, "projects")) ||
			((is(2, "orgs") || is(2, "users")) && is(4, "projects")) {
			return true
		}
	}
	// Registry packages have their own namespace but may be linked to a
	// repository. A standalone download does not prove which repository.
	return is(1, "-") && is(2, "packages")
}
