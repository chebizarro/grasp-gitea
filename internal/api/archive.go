package api

import (
	"net/http"
	"path"
	"strings"

	"github.com/sharegap/grasp-gitea/internal/archiveplacement"
	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

func (s *Server) allowPhysicalPlacement(w http.ResponseWriter, owner, repo string) bool {
	if s.archivePlacementDir == "" || owner == "" || repo == "" {
		return true
	}
	pending, err := archiveplacement.Pending(s.archivePlacementDir, owner, repo)
	if err != nil {
		http.Error(w, "repository visibility unavailable", http.StatusServiceUnavailable)
		return false
	}
	if pending {
		http.NotFound(w, nil)
		return false
	}
	return true
}

func archiveNativeWrite(r *http.Request) bool {
	route := strings.ToLower(path.Clean(r.URL.Path))
	if strings.HasSuffix(route, "/git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack" {
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	case http.MethodPost:
		// Gitea's git upload-pack and LFS batch-download are read-only POSTs.
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 3)
		if len(parts) == 3 && strings.HasSuffix(strings.ToLower(parts[1]), ".git") {
			if parts[2] == "git-upload-pack" {
				return false
			}
			if giteaproxy.IsLFSBatchPath(parts[2]) {
				return mappedRequestWrites(r, parts[2])
			}
		}
	}
	return true
}

// repositoryPushAccess is an authenticated local hook check, independent of
// Nostr state lookup (even refs/nostr-only pushes must pass it).
func (s *Server) repositoryPushAccess(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	c, err := nostrauthz.ParseRepositoryCoordinate("30617:" + q.Get("pubkey") + ":" + q.Get("repo_id"))
	if err != nil {
		http.Error(w, "invalid repository coordinate", http.StatusBadRequest)
		return
	}
	if s.store == nil {
		http.Error(w, "repository access unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _, writable, err := s.store.RepositoryAccess(r.Context(), c.String())
	if err != nil {
		http.Error(w, "repository access unavailable", http.StatusServiceUnavailable)
		return
	}
	if !writable {
		http.Error(w, "repository is not writable", http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
