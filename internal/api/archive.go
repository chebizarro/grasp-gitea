package api

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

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

// archiveTeamTarget resolves the native organization-team endpoints that
// carry a repository outside the ordinary repository path pattern.
func archiveTeamTarget(r *http.Request, parts []string) (owner, repo string, id int64, matched, valid bool) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return "", "", 0, false, false
	}
	if len(parts) == 7 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "teams" && parts[4] == "repos" {
		return parts[5], parts[6], 0, true, true
	}
	if len(parts) != 7 || parts[0] != "org" || parts[2] != "teams" || parts[4] != "action" || parts[5] != "repo" {
		return "", "", 0, false, false
	}
	switch parts[6] {
	case "addall", "removeall":
		return parts[1], "", 0, true, true
	case "add", "remove":
		// Read and restore the small form before streaming it to Gitea.
		if r.Body == nil {
			return "", "", 0, true, false
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodySize+1))
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err != nil || len(raw) > maxRequestBodySize {
			return "", "", 0, true, false
		}
		form, err := url.ParseQuery(string(raw))
		if err != nil {
			return "", "", 0, true, false
		}
		if parts[6] == "add" {
			repo = path.Base(form.Get("repo_name"))
			return parts[1], repo, 0, true, repo != "." && repo != "/"
		}
		id, err = strconv.ParseInt(form.Get("repoid"), 10, 64)
		return "", "", id, true, err == nil && id > 0
	}
	return "", "", 0, false, false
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
	pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
	if err != nil {
		http.Error(w, "invalid owner", http.StatusBadRequest)
		return
	}
	mapping, err := s.store.GetMapping(r.Context(), nip19.EncodeNpub(pk), c.RepoID)
	owner, repo := mapping.PhysicalRepositoryNames()
	if err != nil || mapping.Pubkey != c.OwnerPubkey || mapping.GiteaRepoID <= 0 || !mapping.HookInstalled || mapping.Migrating || q.Get("owner") != owner || q.Get("repo") != repo {
		http.Error(w, "repository placement is not authorized", http.StatusForbidden)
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
