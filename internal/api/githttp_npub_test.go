package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type observedGitBackendRequest struct {
	method   string
	path     string
	rawQuery string
}

// stubRepoInspector models Gitea's live repository visibility, which the
// proxy consults before serving anonymous mapped-npub traffic.
type stubRepoInspector struct {
	id      int64
	private bool
	err     error
}

func (s stubRepoInspector) GetRepo(_ context.Context, org, repo string) (gitea.Repository, error) {
	if s.err != nil {
		return gitea.Repository{}, s.err
	}
	return gitea.Repository{ID: s.id, Owner: org, Name: repo, Private: s.private}, nil
}

// newGitProxyTestServer builds a Server whose proxy sees the supplied
// repository visibility. Passing a nil inspector exercises the fail-closed
// path where visibility cannot be determined.
func newGitProxyTestServer(t *testing.T, cfg config.Config, st *store.SQLiteStore, inspector giteaproxy.RepositoryInspector) *Server {
	t.Helper()
	srv := New(cfg, nil, nil, st, testLogger())
	proxy, err := giteaproxy.New(giteaproxy.Config{
		GiteaURL:           cfg.GiteaURL,
		PublicURL:          cfg.BridgePublicURL,
		EdgeSharedSecret:   cfg.EdgeSharedSecret,
		GitBackendUser:     cfg.GitBackendUser,
		GitBackendPassword: cfg.GitBackendPassword,
		FullProxy:          cfg.FullProxyEnabled,
	}, nil, inspector, nil, testLogger())
	if err != nil {
		t.Fatalf("build proxy: %v", err)
	}
	srv.SetGiteaProxy(proxy)
	return srv
}

// publicRepo describes a public repository whose live Gitea id matches the
// seeded mapping, which the proxy verifies before serving.
func publicRepo(id int64) stubRepoInspector { return stubRepoInspector{id: id} }

func TestGitHTTPNpubProxyResolvesTenantPlacedRepoByCanonicalNpubURL(t *testing.T) {
	ctx := context.Background()
	backendRequests := make(chan observedGitBackendRequest, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendRequests <- observedGitBackendRequest{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery}
		_, _ = w.Write([]byte("backend git response"))
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub:        "npub1owner",
		RepoID:      "repo one",
		Pubkey:      "pubkey",
		Owner:       "grasp-t-placement",
		RepoName:    "repo-one-a1b2c3d4e5f607182930",
		GiteaRepoID: 101,
		CloneURL:    backend.URL + "/grasp-t-placement/repo-one-a1b2c3d4e5f607182930.git",
		SourceEvent: "event1",
	})

	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(101))
	req := httptest.NewRequest(http.MethodGet, "/npub1owner/repo%20one.git/info/refs?service=git-upload-pack", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Body.String(); got != "backend git response" {
		t.Fatalf("expected backend body, got %q", got)
	}
	assertGitHTTPCORS(t, w.Result().Header)

	seen := <-backendRequests
	if seen.method != http.MethodGet {
		t.Fatalf("expected backend GET, got %s", seen.method)
	}
	if seen.path != "/grasp-t-placement/repo-one-a1b2c3d4e5f607182930.git/info/refs" {
		t.Fatalf("expected rewritten backend path, got %q", seen.path)
	}
	if seen.rawQuery != "service=git-upload-pack" {
		t.Fatalf("expected query to be preserved, got %q", seen.rawQuery)
	}
}

func TestParkedManagedRepositoryCannotReachProxyByPhysicalAlias(t *testing.T) {
	ctx := t.Context()
	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(http.StatusOK) }))
	defer backend.Close()
	dbPath := filepath.Join(t.TempDir(), "bridge.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := store.Mapping{Npub: "npub1owner", RepoID: "identifier", Pubkey: "owner-pubkey", Owner: "Tenant", RepoName: "Moved", GiteaRepoID: 101, CloneURL: backend.URL}
	seedGitHTTPProxyMapping(t, ctx, st, m)
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, `INSERT INTO repo_lifecycle (coordinate,visibility,disposition) VALUES ('30617:owner-pubkey:identifier','parked','listed')`); err != nil {
		t.Fatal(err)
	}
	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL, FullProxyEnabled: true}, st, publicRepo(101))
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/npub1owner/identifier.git/info/refs?service=git-upload-pack"},
		{http.MethodPost, "/npub1owner/identifier.git/git-upload-pack"},
		{http.MethodPost, "/npub1owner/identifier.git/info/lfs/objects/batch"},
		{http.MethodGet, "/tenant/moved.git/info/refs?service=git-upload-pack"},
		{http.MethodPost, "/tenant/moved.git/git-upload-pack"},
		{http.MethodPost, "/tenant/moved.git/info/lfs/objects/batch"},
		{http.MethodGet, "/TENANT/MOVED.git/info/lfs/objects/object-id"},
		{http.MethodGet, "/tenant/moved.wiki.git/info/refs?service=git-upload-pack"},
		{http.MethodGet, "/tenant/moved/wiki/Home"},
		{http.MethodGet, "/tenant/moved"},
		{http.MethodGet, "/tenant/moved/archive/main.zip"},
		{http.MethodGet, "/api/v1/repos/tenant/moved/contents"},
		{http.MethodGet, "/api/v1/repositories/101"},
	} {
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: got %d, want 404", route.method, route.path, rec.Code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("%d parked repository requests reached Gitea", hits.Load())
	}
	if _, err := db.ExecContext(ctx, `UPDATE repo_lifecycle SET visibility='active'`); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tenant/moved.git/info/refs?service=git-upload-pack", nil))
	if rec.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("active alias should pass: %d, hits=%d", rec.Code, hits.Load())
	}
}

func TestGitHTTPNpubProxyKeepsCanonicalReadsAndQuiescesWritesDuringMigration(t *testing.T) {
	ctx := context.Background()
	paths := make(chan string, 2)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths <- r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{Npub: "npub1owner", RepoID: "repo", Pubkey: "pubkey", Owner: "old", RepoName: "repo", GiteaRepoID: 101, CloneURL: backend.URL, SourceEvent: "event", Migrating: true})
	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(101))

	read := httptest.NewRecorder()
	srv.Handler().ServeHTTP(read, httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-upload-pack", nil))
	if read.Code != http.StatusOK || <-paths != "/old/repo.git/info/refs" {
		t.Fatalf("canonical read during migration failed: %d %s", read.Code, read.Body.String())
	}
	write := httptest.NewRecorder()
	srv.Handler().ServeHTTP(write, httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-receive-pack", nil))
	if write.Code != http.StatusLocked || !strings.Contains(write.Body.String(), "migration in progress") {
		t.Fatalf("canonical write during migration=%d %q", write.Code, write.Body.String())
	}

	if err := st.UpdateMappingPhysical(ctx, "npub1owner", "repo", "tenant", "repo-suffix", "example.com", backend.URL, true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMappingMigrating(ctx, "npub1owner", "repo", false); err != nil {
		t.Fatal(err)
	}
	after := httptest.NewRecorder()
	srv.Handler().ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-upload-pack", nil))
	if after.Code != http.StatusOK || <-paths != "/tenant/repo-suffix.git/info/refs" {
		t.Fatalf("canonical read after migration failed: %d %s", after.Code, after.Body.String())
	}
}

func TestGitHTTPNpubProxyRoutesLFSToMappedRepo(t *testing.T) {
	ctx := context.Background()
	backendRequests := make(chan observedGitBackendRequest, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendRequests <- observedGitBackendRequest{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery}
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		_, _ = w.Write([]byte(`{"objects":[]}`))
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub: "npub1owner", RepoID: "repo one", Pubkey: "pubkey",
		Owner: "nip05-org", RepoName: "gitea-repo", GiteaRepoID: 101,
		CloneURL: backend.URL + "/nip05-org/gitea-repo.git", SourceEvent: "event1",
	})

	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(101))

	// Anonymous LFS batch on a public mapped repo routes to the mapped
	// owner/repo, not the npub coordinate Gitea has never heard of.
	req := httptest.NewRequest(http.MethodPost, "/npub1owner/repo%20one.git/info/lfs/objects/batch",
		strings.NewReader(`{"operation":"download"}`))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	seen := <-backendRequests
	if seen.path != "/nip05-org/gitea-repo.git/info/lfs/objects/batch" {
		t.Fatalf("LFS batch not rewritten to mapped repo: %q", seen.path)
	}

	// An LFS object GET routes too.
	req = httptest.NewRequest(http.MethodGet, "/npub1owner/repo%20one.git/info/lfs/objects/abc123", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("LFS object GET status = %d", w.Code)
	}
	seen = <-backendRequests
	if seen.path != "/nip05-org/gitea-repo.git/info/lfs/objects/abc123" {
		t.Fatalf("LFS object path not rewritten: %q", seen.path)
	}
}

func TestGitHTTPNpubProxyUnknownMappingReturns404(t *testing.T) {
	backendHit := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHit <- struct{}{}
		w.WriteHeader(http.StatusTeapot)
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(1))
	req := httptest.NewRequest(http.MethodGet, "/npub1missing/unknown.git/info/refs?service=git-upload-pack", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d: %s", w.Code, w.Body.String())
	}
	assertGitHTTPCORS(t, w.Result().Header)

	select {
	case <-backendHit:
		t.Fatal("backend should not be called for unknown mapping")
	default:
	}
}

func TestGitHTTPNpubProxyOptionsReturns204WithCORS(t *testing.T) {
	st := openGitHTTPProxyTestStore(t)
	srv := newGitProxyTestServer(t, config.Config{GiteaURL: "http://gitea.invalid"}, st, publicRepo(1))
	req := httptest.NewRequest(http.MethodOptions, "/npub1owner/repo.git/info/refs?service=git-upload-pack", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		body, _ := io.ReadAll(w.Result().Body)
		t.Fatalf("expected 204, got %d: %s", w.Code, string(body))
	}
	assertGitHTTPCORS(t, w.Result().Header)
}

func TestGitHTTPNpubProxyDecodesPercentEncodedIdentifier(t *testing.T) {
	ctx := context.Background()
	backendRequests := make(chan observedGitBackendRequest, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendRequests <- observedGitBackendRequest{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery}
		_, _ = w.Write([]byte("decoded"))
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub:        "npub1owner",
		RepoID:      "repo/with space",
		Pubkey:      "pubkey",
		Owner:       "resolved-org",
		RepoName:    "decoded-repo",
		GiteaRepoID: 102,
		CloneURL:    backend.URL + "/resolved-org/decoded-repo.git",
		SourceEvent: "event2",
	})

	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(102))
	req := httptest.NewRequest(http.MethodPost, "/npub1owner/repo%2Fwith%20space.git/git-upload-pack", nil)
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := w.Body.String(); got != "decoded" {
		t.Fatalf("expected backend body, got %q", got)
	}
	assertGitHTTPCORS(t, w.Result().Header)

	seen := <-backendRequests
	if seen.path != "/resolved-org/decoded-repo.git/git-upload-pack" {
		t.Fatalf("expected decoded mapping to rewrite backend path, got %q", seen.path)
	}
}

func openGitHTTPProxyTestStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "mappings.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func seedGitHTTPProxyMapping(t *testing.T, ctx context.Context, st *store.SQLiteStore, mapping store.Mapping) {
	t.Helper()
	mapping.HookInstalled = true
	if err := st.UpsertMapping(ctx, mapping); err != nil {
		t.Fatalf("seed mapping: %v", err)
	}
}

func assertGitHTTPCORS(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("expected Access-Control-Allow-Origin *, got %q", got)
	}
	if got := h.Get("Access-Control-Allow-Methods"); got != "GET, POST" {
		t.Fatalf("expected Access-Control-Allow-Methods GET, POST, got %q", got)
	}
	if got := h.Get("Access-Control-Allow-Headers"); got != "Content-Type, Git-Protocol" {
		t.Fatalf("expected Access-Control-Allow-Headers \"Content-Type, Git-Protocol\", got %q", got)
	}
}

func TestGitHTTPNpubProxyStripsCallerCredentialsAndInjectsServiceIdentity(t *testing.T) {
	ctx := context.Background()
	type observedAuth struct {
		authorization string
		cookie        string
		proxyAuth     string
	}
	backendAuth := make(chan observedAuth, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendAuth <- observedAuth{
			authorization: r.Header.Get("Authorization"),
			cookie:        r.Header.Get("Cookie"),
			proxyAuth:     r.Header.Get("Proxy-Authorization"),
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub: "npub1owner", RepoID: "repo", Pubkey: "pubkey",
		Owner: "org", RepoName: "repo", GiteaRepoID: 1,
		CloneURL: backend.URL + "/org/repo.git", SourceEvent: "event1",
	})

	srv := newGitProxyTestServer(t, config.Config{
		GiteaURL:           backend.URL,
		GitBackendUser:     "grasp-bridge",
		GitBackendPassword: "service-secret",
	}, st, publicRepo(1))

	req := httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("Authorization", "Basic Y2FsbGVyOnNlY3JldA==")
	req.Header.Set("Proxy-Authorization", "Basic cHJveHk6c2VjcmV0")
	req.Header.Set("Cookie", "i_like_gitea=session-token")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	seen := <-backendAuth
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("grasp-bridge:service-secret"))
	if seen.authorization != wantAuth {
		t.Fatalf("expected service identity auth %q, got %q", wantAuth, seen.authorization)
	}
	if seen.cookie != "" {
		t.Fatalf("expected caller cookie to be stripped, got %q", seen.cookie)
	}
	if seen.proxyAuth != "" {
		t.Fatalf("expected caller proxy auth to be stripped, got %q", seen.proxyAuth)
	}
}

func TestGitHTTPNpubProxyForwardsNoCredentialsWhenUnconfigured(t *testing.T) {
	ctx := context.Background()
	backendAuth := make(chan string, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendAuth <- r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub: "npub1owner", RepoID: "repo", Pubkey: "pubkey",
		Owner: "org", RepoName: "repo", GiteaRepoID: 1,
		CloneURL: backend.URL + "/org/repo.git", SourceEvent: "event1",
	})

	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(1))
	req := httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("Authorization", "Basic Y2FsbGVyOnNlY3JldA==")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if got := <-backendAuth; got != "" {
		t.Fatalf("expected no credentials forwarded to backend, got %q", got)
	}
}

func TestGitHTTPNpubProxyNeverSurfacesGiteaBasicChallenge(t *testing.T) {
	ctx := context.Background()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="Gitea"`)
		w.Header().Set("Set-Cookie", "i_like_gitea=abc; Path=/")
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
	}))
	defer backend.Close()

	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub: "npub1owner", RepoID: "repo", Pubkey: "pubkey",
		Owner: "org", RepoName: "repo", GiteaRepoID: 1,
		CloneURL: backend.URL + "/org/repo.git", SourceEvent: "event1",
	})

	srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL}, st, publicRepo(1))
	req := httptest.NewRequest(http.MethodGet, "/npub1owner/repo.git/info/refs?service=git-receive-pack", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("expected backend 401 to surface as 502, got %d", w.Code)
	}
	if got := w.Result().Header.Get("WWW-Authenticate"); got != "" {
		t.Fatalf("expected no WWW-Authenticate on public response, got %q", got)
	}
	if got := w.Result().Header.Get("Set-Cookie"); got != "" {
		t.Fatalf("expected no Set-Cookie on public response, got %q", got)
	}
	assertGitHTTPCORS(t, w.Result().Header)
}

func TestGitHTTPNpubLandingPageForKnownAndUnknownRepos(t *testing.T) {
	ctx := context.Background()
	st := openGitHTTPProxyTestStore(t)
	seedGitHTTPProxyMapping(t, ctx, st, store.Mapping{
		Npub: "npub1owner", RepoID: "repo one", Pubkey: "pubkey",
		Owner: "org", RepoName: "repo", GiteaRepoID: 1,
		CloneURL: "http://gitea/org/repo.git", SourceEvent: "event1",
	})
	srv := New(config.Config{GiteaURL: "http://gitea:3000"}, nil, nil, st, testLogger())

	// Known repository: human-facing landing page at the bare .git path.
	req := httptest.NewRequest(http.MethodGet, "/npub1owner/repo%20one.git", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 landing page, got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "git clone") || !strings.Contains(body, "/npub1owner/repo%20one.git") {
		t.Fatalf("expected clone instructions in landing page, got %q", body)
	}

	// Unknown repository: useful 404.
	req = httptest.NewRequest(http.MethodGet, "/npub1owner/unknown.git", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown repo, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "kind 30617") {
		t.Fatalf("expected explanatory 404 body, got %q", w.Body.String())
	}
}

func TestPublicRootCORS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("forge"))
	}))
	defer backend.Close()
	for _, full := range []bool{false, true} {
		srv := newGitProxyTestServer(t, config.Config{GiteaURL: backend.URL, FullProxyEnabled: full}, nil, nil)
		srv.SetRootRelayHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("relay"))
		}))
		for _, method := range []string{http.MethodGet, http.MethodOptions} {
			req := httptest.NewRequest(method, "/", nil)
			req.Header.Set("Origin", "https://example.invalid")
			if method == http.MethodOptions {
				req.Header.Set("Access-Control-Request-Method", http.MethodPost)
			}
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if h := w.Result().Header; h.Get("Access-Control-Allow-Origin") != "*" || h.Get("Access-Control-Allow-Methods") != "GET, POST" || h.Get("Access-Control-Allow-Headers") != "Content-Type, Git-Protocol" {
				t.Fatalf("full proxy=%v %s: wrong CORS headers: %v", full, method, h)
			}
			if method == http.MethodOptions {
				if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
					t.Fatalf("full proxy=%v: preflight got %d %q", full, w.Code, w.Body.String())
				}
				continue
			}
			want := "relay"
			if full {
				want = "forge"
			}
			if w.Code != http.StatusOK || w.Body.String() != want {
				t.Fatalf("full proxy=%v: root routing got %d %q, want %q", full, w.Code, w.Body.String(), want)
			}
		}
	}
}

func TestRootPathServesRelayHandlerWhenConfigured(t *testing.T) {
	srv := New(config.Config{GiteaURL: "http://gitea:3000"}, nil, nil, nil, testLogger())
	srv.SetRootRelayHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept"), "application/nostr+json") {
			w.Header().Set("Content-Type", "application/nostr+json")
			_, _ = w.Write([]byte(`{"supported_grasps":["GRASP-01"]}`))
			return
		}
		_, _ = w.Write([]byte("relay root"))
	}))

	// NIP-11 negotiation at the root.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "application/nostr+json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "GRASP-01") {
		t.Fatalf("expected NIP-11 at root, got %d %q", w.Code, w.Body.String())
	}

	// Plain root request also reaches the relay handler (WebSocket upgrades
	// arrive as GET / and are handled inside the relay handler).
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Body.String() != "relay root" {
		t.Fatalf("expected relay handler at root, got %q", w.Body.String())
	}

	// Git npub paths are unaffected.
	req = httptest.NewRequest(http.MethodGet, "/npub1x/repo.git/info/refs?service=git-upload-pack", nil)
	w = httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Body.String() == "relay root" {
		t.Fatalf("git path must not hit relay handler")
	}
}
