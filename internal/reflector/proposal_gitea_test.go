// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package reflector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// TestProposalDisposableGitea expects the empty, auto-initialized
// org1/repo1 fixture and its repository volume. Never aim it at production.
func TestProposalDisposableGitea(t *testing.T) {
	baseURL := os.Getenv("GRASP_PROPOSAL_TEST_GITEA_URL")
	if baseURL == "" {
		t.Skip("disposable Gitea not configured")
	}
	token, dir := os.Getenv("GRASP_PROPOSAL_TEST_GITEA_TOKEN"), os.Getenv("GRASP_PROPOSAL_TEST_REPOSITORIES")
	if token == "" || dir == "" {
		t.Fatal("missing disposable Gitea token or repository volume")
	}
	ctx := context.Background()
	c := gitea.NewClient(baseURL, token)
	remote, err := c.GetRepo(ctx, "org1", "repo1")
	if err != nil {
		t.Fatal(err)
	}
	_, mapping, addr := newReflectorTestStore(t)
	mapping.GiteaRepoID = remote.ID
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertMapping(ctx, mapping); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "org1", "repo1.git")
	work := filepath.Join(t.TempDir(), "author")
	reflectorGit(t, "", "clone", path, work)
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("root\nfeature\n"), 0644); err != nil {
		t.Fatal(err)
	}
	reflectorGit(t, work, "add", "README.md")
	reflectorGit(t, work, "commit", "-m", "fixture base")
	reflectorGit(t, "", "--git-dir", path, "fetch", work, "+HEAD:refs/heads/main")
	repo := reflectorGitRepo{workDir: work, repoPath: path, repositoriesDir: dir}
	actor := nostr.Generate().Hex()
	patches := proposalEvents(t, repo, addr, actor)

	upstream, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	var dropped atomic.Bool
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.Method == http.MethodPost && resp.StatusCode == http.StatusCreated && dropped.CompareAndSwap(false, true) {
			resp.StatusCode = http.StatusServiceUnavailable
		}
		return nil
	}
	server := httptest.NewServer(proxy)
	defer server.Close()
	r := New(st, gitea.NewClient(server.URL, token), dir, nil)
	send := func(ev *nostr.Event) error { return r.HandleEvent(ctx, ev, "") }
	if err := send(patches[2]); err != nil {
		t.Fatal(err)
	}
	if err := send(patches[1]); err != nil {
		t.Fatal(err)
	}
	if err := send(patches[0]); err == nil || !dropped.Load() {
		t.Fatalf("did not lose create response: %v", err)
	}
	if err := send(patches[0]); err != nil {
		t.Fatalf("recover real Gitea pull: %v", err)
	}
	p := checkProposalHead(t, st, repo, addr, patches[0], patches[2], "root\nfeature\nseries step 3\n")
	get := func(endpoint string, dst any) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/repos/org1/repo1/"+endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "token "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("GET %s: %s", endpoint, resp.Status)
		}
		if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
			t.Fatal(err)
		}
	}
	var pulls []struct {
		Number int
		Head   struct{ SHA string }
	}
	get("pulls", &pulls)
	if len(pulls) != 1 || pulls[0].Number != 1 || pulls[0].Head.SHA != p.HeadSHA {
		t.Fatalf("unexpected native pulls: %+v", pulls)
	}
	var commits []struct{ SHA string }
	get("pulls/1/commits", &commits)
	if len(commits) != 3 {
		t.Fatalf("Gitea sees %d commits: %+v", len(commits), commits)
	}
	t.Logf("one native pull with %d commits, head %s", len(commits), p.HeadSHA)

	reflectorGit(t, work, "reset", "--hard", "main~3")
	content, _ := patchFixture(t, work, "README.md", "root\nfeature\nreplacement\n")
	revision := signedEvent(t, actor, nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root-revision"}, {"e", patches[0].ID.Hex(), "", "reply"}}, content)
	if err := send(revision); err != nil {
		t.Fatal(err)
	}
	revised := checkProposalHead(t, st, repo, addr, patches[0], revision, "root\nfeature\nreplacement\n")
	get("pulls", &pulls)
	get("pulls/1/commits", &commits)
	if len(pulls) != 1 || pulls[0].Number != 1 || pulls[0].Head.SHA != revised.HeadSHA || len(commits) != 1 || commits[0].SHA != revised.HeadSHA {
		t.Fatalf("native PR did not reflect replacement: pulls=%+v commits=%+v", pulls, commits)
	}
}
