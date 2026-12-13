package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

const (
	gitHTTPCORSAllowOrigin  = "*"
	gitHTTPCORSAllowMethods = "GET, POST"
	// Git-Protocol lets browser clients opt in to git wire protocol v2
	// ("Git-Protocol: version=2"). Without it in the preflight allow-list a
	// browser would strip the header and every client would silently fall
	// back to protocol v0. Clients that never send it (git-natural-api)
	// keep the byte-identical v0 advertisement.
	gitHTTPCORSAllowHeaders = "Content-Type, Git-Protocol"
)

// rootHandler is the catch-all. It dispatches, in order: the GRASP-01 relay
// at the service root, canonical npub git paths, and — in full-proxy mode —
// every remaining Gitea request.
func (s *Server) rootHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" && s.rootRelayHandler != nil {
		w.Header().Set("Access-Control-Allow-Origin", gitHTTPCORSAllowOrigin)
		w.Header().Set("Access-Control-Allow-Methods", gitHTTPCORSAllowMethods)
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if s.isRelayRootRequest(r) {
			s.rootRelayHandler.ServeHTTP(w, r)
			return
		}
	}

	npub, repoID, gitSubpath, ok, err := parseNpubGitHTTPPath(r)
	if err != nil {
		setGitHTTPCORS(w.Header())
		http.Error(w, "bad git smart-http path", http.StatusBadRequest)
		return
	}
	if ok {
		s.gitHTTPNpubProxy(w, r, npub, repoID, gitSubpath)
		return
	}

	// Full-proxy mode: the bridge fronts all of Gitea.
	if s.giteaProxy != nil && s.giteaProxy.FullProxyEnabled() {
		if !s.allowPhysicalRepository(w, r) {
			return
		}
		s.giteaProxy.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}

// Check both conventional Git/browser aliases and repository REST paths
// before the generic Gitea proxy can reach the backend.
func (s *Server) allowPhysicalRepository(w http.ResponseWriter, r *http.Request) bool {
	parts := strings.Split(strings.TrimPrefix(path.Clean(r.URL.Path), "/"), "/")
	if ambiguousRepositoryAttachmentAlias(parts) || (s.guardIndirectRepo && unboundRepositoryContent(r.Method, parts)) {
		http.NotFound(w, r)
		return false
	}
	if s.store == nil {
		return true
	}
	var owner, repo string
	var id int64
	teamMatched := false
	if s.archiveReadOnly {
		var valid bool
		owner, repo, id, teamMatched, valid = archiveTeamTarget(r, parts)
		if teamMatched && !valid {
			http.Error(w, "invalid team repository target", http.StatusBadRequest)
			return false
		}
	}
	if teamMatched {
		// The target was resolved from the team route, not its path prefix.
	} else if len(parts) >= 5 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "repos" {
		owner, repo = parts[3], parts[4]
	} else if len(parts) >= 4 && parts[0] == "api" && parts[1] == "v1" && parts[2] == "repositories" {
		id, _ = strconv.ParseInt(parts[3], 10, 64)
		if s.guardIndirectRepo && id <= 0 {
			http.NotFound(w, r)
			return false
		}
	} else if len(parts) >= 2 {
		owner, repo = parts[0], parts[1]
	}
	if !teamMatched && (owner == "" || repo == "") && id <= 0 {
		return true
	}
	if !s.allowPhysicalPlacement(w, owner, repo) {
		return false
	}
	visible, writable, err := s.store.PhysicalRepositoryAccess(r.Context(), owner, repo, id)
	for _, suffix := range []string{".git", ".wiki.git"} {
		if err == nil && visible && strings.HasSuffix(strings.ToLower(repo), suffix) {
			alias := repo[:len(repo)-len(suffix)]
			if !s.allowPhysicalPlacement(w, owner, alias) {
				return false
			}
			var aliasWritable bool
			visible, aliasWritable, err = s.store.PhysicalRepositoryAccess(r.Context(), owner, alias, id)
			writable = writable && aliasWritable
		}
	}
	if err != nil {
		http.Error(w, "repository visibility unavailable", http.StatusServiceUnavailable)
		return false
	}
	if !visible {
		http.NotFound(w, r)
		return false
	}
	if !writable && archiveNativeWrite(r) {
		http.Error(w, "repository is read-only", http.StatusForbidden)
		return false
	}
	return true
}

// isRelayRootRequest reports whether a request to "/" is relay traffic.
//
// While nginx still routes ordinary Gitea traffic directly, everything the
// bridge sees at "/" is relay traffic. Once the bridge fronts all of Gitea,
// browsers reach "/" too, so the relay is selected only by an actual
// WebSocket upgrade or NIP-11 content negotiation.
func (s *Server) isRelayRootRequest(r *http.Request) bool {
	if s.giteaProxy == nil || !s.giteaProxy.FullProxyEnabled() {
		return true
	}
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "application/nostr+json")
}

// gitHTTPNpubProxy serves the GRASP-01 git smart-HTTP npub path:
// /<npub>/<percent-encoded-repo-id>.git/{info/refs,git-upload-pack,git-receive-pack}.
// The bridge stores repositories under their Gitea owner/org name, so this
// handler resolves (npub, repo-id) through the mapping store and hands the
// request to the shared streaming proxy, which decides credentials.
func (s *Server) gitHTTPNpubProxy(w http.ResponseWriter, r *http.Request, npub, repoID, gitSubpath string) {
	if s.private != nil {
		w = &privateGitResponse{ResponseWriter: w}
	}
	setGitHTTPCORS(w.Header())
	var allowed bool
	if r, allowed = s.checkPrivateGit(w, r, npub, repoID, gitSubpath); !allowed {
		return
	}
	isLFS := giteaproxy.IsLFSSubpath(gitSubpath)
	if isLFS {
		// LFS clients preflight PUT/DELETE carrying an Authorization header;
		// advertise the full method/header set before the OPTIONS short-
		// circuit so the preflight succeeds.
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept")
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if isLFS {
		// LFS uses PUT (object upload) and DELETE (locks) beyond GET/POST.
		switch r.Method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead:
		default:
			w.Header().Set("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	} else if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST, OPTIONS")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.store == nil {
		http.NotFound(w, r)
		return
	}

	if gitSubpath == "" && r.Method == http.MethodGet && s.pendingGitLanding != nil {
		pending, err := s.pendingGitLanding(r.Context(), npub, repoID)
		if err != nil {
			http.Error(w, "pending Git admission unavailable", http.StatusServiceUnavailable)
			return
		}
		if pending {
			w.Header().Set("Cache-Control", "no-store")
			s.serveRepoLandingPage(w, r, npub, repoID, true)
			return
		}
	}
	mapping, err := s.store.GetMapping(r.Context(), npub, repoID)
	if err == nil {
		coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: mapping.Pubkey, RepoID: mapping.RepoID}
		_, visible, writable, visibilityErr := s.store.RepositoryAccess(r.Context(), coordinate.String())
		if visibilityErr != nil {
			http.Error(w, "repository visibility unavailable", http.StatusServiceUnavailable)
			return
		}
		if !visible {
			if s.pendingGit != nil && !mapping.Migrating && s.pendingGit(w, r, npub, repoID, gitSubpath) {
				return
			}
			http.NotFound(w, r)
			return
		}
		if !writable && mappedRequestWrites(r, gitSubpath) {
			http.Error(w, "repository is read-only", http.StatusForbidden)
			return
		}
	}
	if err == nil && mapping.Migrating && mappedRequestWrites(r, gitSubpath) {
		if s.logger != nil {
			s.logger.Info("refusing write while repository migration is in progress", "npub", npub, "repo_id", repoID)
		}
		http.Error(w, "repository migration in progress; writes are temporarily disabled", http.StatusLocked)
		return
	}
	if err == nil && !mapping.HookInstalled {
		// Provisioning did not finish, so grasp-pre-receive is not installed.
		// Serving it would let a push bypass Nostr authority enforcement.
		if s.logger != nil {
			s.logger.Warn("refusing git smart-http for repository without the GRASP hook",
				"npub", npub, "repo_id", repoID)
		}
		err = sql.ErrNoRows
	}
	if errors.Is(err, sql.ErrNoRows) {
		if s.pendingGit != nil && s.pendingGit(w, r, npub, repoID, gitSubpath) {
			return
		}
		if gitSubpath == "" {
			s.serveRepoLandingPage(w, r, npub, repoID, false)
			return
		}
		http.NotFound(w, r)
		return
	}
	if err != nil {
		if s.logger != nil {
			s.logger.Error("git smart-http mapping lookup failed", "npub", npub, "repo_id", repoID, "error", err)
		}
		http.Error(w, "mapping lookup failed", http.StatusInternalServerError)
		return
	}

	if gitSubpath == "" {
		s.serveRepoLandingPage(w, r, npub, repoID, true)
		return
	}

	if s.giteaProxy == nil {
		if s.logger != nil {
			s.logger.Error("git smart-http proxy is not configured")
		}
		http.Error(w, "git backend unavailable", http.StatusBadGateway)
		return
	}
	mapped := giteaproxy.MappedRepo{Owner: mapping.Owner, Name: mapping.RepoName, ExpectedID: mapping.GiteaRepoID, PrivateMember: s.private != nil}
	if s.completeGitReceive != nil {
		mapped.ReceiveComplete = func(ctx context.Context, refs ...string) error { return s.completeGitReceive(ctx, mapping, refs...) }
	}
	s.giteaProxy.ServeMappedGit(w, r, mapped, gitSubpath)
}

func mappedRequestWrites(r *http.Request, gitSubpath string) bool {
	if strings.Contains(gitSubpath, "git-receive-pack") || r.URL.Query().Get("service") == "git-receive-pack" {
		return true
	}
	if giteaproxy.IsLFSSubpath(gitSubpath) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			return false
		}
		if giteaproxy.IsLFSBatchPath(gitSubpath) && r.Method == http.MethodPost && r.Body != nil {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodySize+1))
			r.Body = io.NopCloser(bytes.NewReader(body))
			if err == nil && len(body) <= maxRequestBodySize {
				var batch struct {
					Operation string `json:"operation"`
				}
				if json.Unmarshal(body, &batch) == nil && batch.Operation == "download" {
					return false
				}
			}
		}
		return true
	}
	return false
}

func parseNpubGitHTTPPath(r *http.Request) (npub string, repoID string, gitSubpath string, ok bool, err error) {
	path := r.URL.EscapedPath()
	if !strings.HasPrefix(path, "/") {
		return "", "", "", false, nil
	}

	rest := strings.TrimPrefix(path, "/")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", "", false, nil
	}

	encodedNpub := rest[:slash]
	if !strings.HasPrefix(encodedNpub, "npub1") {
		return "", "", "", false, nil
	}

	repoAndGitPath := rest[slash+1:]
	gitMarker := ".git/"
	marker := strings.Index(repoAndGitPath, gitMarker)
	var encodedRepoID string
	if marker <= 0 {
		// GRASP-01 recommends a human-facing page at the bare
		// /<npub>/<identifier>.git path itself.
		trimmed := strings.TrimSuffix(repoAndGitPath, "/")
		if !strings.HasSuffix(trimmed, ".git") || len(trimmed) <= len(".git") {
			return "", "", "", false, nil
		}
		encodedRepoID = strings.TrimSuffix(trimmed, ".git")
		gitSubpath = ""
	} else {
		encodedRepoID = repoAndGitPath[:marker]
		gitSubpath = repoAndGitPath[marker+len(gitMarker):]
		// git-lfs derives its endpoint from the clone URL, so a canonical
		// npub clone requests .git/info/lfs/... as well as the three smart
		// HTTP endpoints. Both are served through the mapped repository.
		if !giteaproxy.IsGitSmartHTTPSubpath(gitSubpath) && !giteaproxy.IsLFSSubpath(gitSubpath) {
			return "", "", "", false, nil
		}
	}

	npub, err = url.PathUnescape(encodedNpub)
	if err != nil {
		return "", "", "", true, err
	}
	if !strings.HasPrefix(npub, "npub1") {
		return "", "", "", false, nil
	}

	repoID, err = url.PathUnescape(encodedRepoID)
	if err != nil {
		return "", "", "", true, err
	}
	if repoID == "" {
		return "", "", "", false, nil
	}

	return npub, repoID, gitSubpath, true, nil
}

// serveRepoLandingPage renders the human-facing page GRASP-01 recommends at
// /<npub>/<identifier>.git: a pointer to the clone URL and a Nostr git
// browser for known repositories, and a useful 404 for unknown ones.
func (s *Server) serveRepoLandingPage(w http.ResponseWriter, r *http.Request, npub string, repoID string, known bool) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if s.private != nil {
		if !known {
			http.NotFound(w, r)
			return
		}
		cloneURL := s.private.origin + "/" + url.PathEscape(npub) + "/" + url.PathEscape(repoID) + ".git"
		fmt.Fprintf(w, `<!doctype html><html><head><title>Private repository</title></head><body><h1>Private repository</h1><p>Use a GRASP-08 client or supply a repository-scoped Nostr credential with each Git request.</p><p>Clone URL: <code>%s</code></p></body></html>`, template.HTMLEscapeString(cloneURL))
		return
	}
	cloneURL := "https://" + r.Host + "/" + url.PathEscape(npub) + "/" + url.PathEscape(repoID) + ".git"
	naddr := url.PathEscape(npub) + "/" + url.PathEscape(repoID)
	if !known {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `<!doctype html><html><head><title>repository not found</title></head><body>
<h1>Repository not found</h1>
<p>No GRASP repository is mapped for <code>%s</code>.</p>
<p>Repositories appear here after an owner-signed NIP-34 announcement
(kind 30617) naming this service in both <code>clone</code> and
<code>relays</code> tags is accepted.</p>
</body></html>`, template.HTMLEscapeString(naddr))
		return
	}
	fmt.Fprintf(w, `<!doctype html><html><head><title>%[1]s</title></head><body>
<h1><code>%[1]s</code></h1>
<p>This is a GRASP-01 git repository. Clone it without credentials:</p>
<pre>git clone %[2]s</pre>
<p>Browse it on <a href="https://gitworkshop.dev/%[3]s">gitworkshop.dev</a>.</p>
</body></html>`,
		template.HTMLEscapeString(repoID),
		template.HTMLEscapeString(cloneURL),
		template.HTMLEscapeString(naddr))
}

func setGitHTTPCORS(h http.Header) {
	h.Set("Access-Control-Allow-Origin", gitHTTPCORSAllowOrigin)
	h.Set("Access-Control-Allow-Methods", gitHTTPCORSAllowMethods)
	h.Set("Access-Control-Allow-Headers", gitHTTPCORSAllowHeaders)
}
