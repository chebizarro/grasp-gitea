// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package reflector

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"

	"github.com/sharegap/grasp-gitea/internal/echofp"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"

	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestPrivateStatusAuthorityNeverDialsRecordedSource(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "status.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var dials atomic.Int64
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dials.Add(1); w.WriteHeader(500) }))
	defer source.Close()
	owner, actor := nostr.Generate(), nostr.Generate()
	ann := nostr.Event{Kind: 30617, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", "private-repo"}}}
	if err := ann.Sign(owner); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ann)
	mapping := store.Mapping{RepoID: "private-repo", Pubkey: owner.Public().Hex(), AnnouncementEventJSON: string(raw)}
	r := &Reflector{store: db}
	r.SetLocalStatusAuthority(func(_ context.Context, m store.Mapping, found nostr.PubKey) (bool, error) {
		return m.RepoID == mapping.RepoID && found == actor.Public(), nil
	})
	ok, err := r.issueStatusAuthorized(t.Context(), mapping, &nostr.Event{PubKey: actor.Public()}, ann.ID.Hex(), strings.Replace(source.URL, "http", "ws", 1))
	if err != nil || !ok || dials.Load() != 0 {
		t.Fatalf("local recursive status lookup: allowed=%v err=%v network=%d", ok, err, dials.Load())
	}
}

type reflectorFakeGitea struct {
	mu       sync.Mutex
	next     int64
	issues   map[int64]gitea.Issue
	pulls    map[int64]reflectorPR
	comments map[int64][]string
	labels   map[int64][]gitea.Label
}

type reflectorPR struct {
	gitea.PullRequest
	Head string
	Base string
	Body string
}

type reflectorFakePublisher struct {
	mu     sync.Mutex
	events []*nostr.Event
}

func (p *reflectorFakePublisher) PublishEvent(ctx context.Context, ev *nostr.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	clone := *ev
	clone.Tags = append(nostr.Tags(nil), ev.Tags...)
	p.events = append(p.events, &clone)
	return nil
}

func (p *reflectorFakePublisher) published() []*nostr.Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]*nostr.Event, len(p.events))
	copy(out, p.events)
	return out
}

func newReflectorFakeGitea() *reflectorFakeGitea {
	return &reflectorFakeGitea{
		next: 1, issues: map[int64]gitea.Issue{}, pulls: map[int64]reflectorPR{},
		comments: map[int64][]string{}, labels: map[int64][]gitea.Label{},
	}
}

func (f *reflectorFakeGitea) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/repositories/42" {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "owner": map[string]string{"username": "org1"}, "name": "repo1"})
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/repos/"), "/")
	if len(parts) < 3 || parts[0] != "org1" || parts[1] != "repo1" {
		http.NotFound(w, r)
		return
	}

	if parts[2] == "pulls" && r.Method == http.MethodPost && len(parts) == 3 {
		var body struct {
			Head  string `json:"head"`
			Base  string `json:"base"`
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		idx := f.next
		f.next++
		pr := reflectorPR{
			PullRequest: gitea.PullRequest{ID: idx, Index: idx, Number: idx, Title: body.Title, State: "open", HTMLURL: "https://git.example/org1/repo1/pulls/" + strconv.FormatInt(idx, 10)},
			Head:        body.Head,
			Base:        body.Base,
			Body:        body.Body,
		}
		f.pulls[idx] = pr
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(pr.PullRequest)
		return
	}

	if parts[2] != "issues" {
		http.NotFound(w, r)
		return
	}

	if r.Method == http.MethodPost && len(parts) == 3 {
		var body struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		idx := f.next
		f.next++
		issue := gitea.Issue{ID: idx, Index: idx, Number: idx, Title: body.Title, Body: body.Body, State: "open"}
		f.issues[idx] = issue
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(issue)
		return
	}

	if len(parts) >= 4 {
		idx, err := strconv.ParseInt(parts[3], 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		issue, ok := f.issues[idx]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 5 && parts[4] == "labels" {
			switch r.Method {
			case http.MethodPost:
				var body struct {
					Labels []string `json:"labels"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				for _, name := range body.Labels {
					f.labels[idx] = append(f.labels[idx], gitea.Label{ID: int64(len(f.labels[idx]) + 1), Name: name})
				}
				_ = json.NewEncoder(w).Encode(f.labels[idx])
				return
			case http.MethodGet:
				_ = json.NewEncoder(w).Encode(f.labels[idx])
				return
			}
		}
		if r.Method == http.MethodDelete && len(parts) == 6 && parts[4] == "labels" {
			labelID, _ := strconv.ParseInt(parts[5], 10, 64)
			labels := f.labels[idx]
			for i, label := range labels {
				if label.ID == labelID {
					f.labels[idx] = append(labels[:i], labels[i+1:]...)
					break
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodPost && len(parts) == 5 && parts[4] == "comments" {
			var body struct {
				Body string `json:"body"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.comments[idx] = append(f.comments[idx], body.Body)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(gitea.IssueComment{ID: int64(len(f.comments[idx])), Body: body.Body})
			return
		}
		if r.Method == http.MethodPatch && len(parts) == 4 {
			var body struct {
				State string `json:"state"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			issue.State = body.State
			f.issues[idx] = issue
			_ = json.NewEncoder(w).Encode(issue)
			return
		}
	}

	http.NotFound(w, r)
}

func TestReflectorReflectsIssueCommentStatusAndDedupes(t *testing.T) {
	ctx := context.Background()
	st, mapping, coord := newReflectorTestStore(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetStatusSyncEnabled(true)
	actorPriv := nostr.Generate().Hex()

	issueEv := signedEvent(t, actorPriv, nostr.KindIssue, nostr.Tags{
		{"a", coord},
		{"subject", "Nostr issue title"},
	}, "issue body")
	if err := r.HandleEvent(ctx, issueEv, "wss://relay.test"); err != nil {
		t.Fatalf("reflect issue: %v", err)
	}

	fake.mu.Lock()
	if len(fake.issues) != 1 {
		t.Fatalf("expected 1 Gitea issue, got %d", len(fake.issues))
	}
	if got := fake.issues[1].Title; got != "Nostr issue title" {
		t.Fatalf("issue title = %q", got)
	}
	fake.mu.Unlock()

	ref, err := st.GetReflectedEvent(ctx, issueEv.ID.Hex())
	if err != nil {
		t.Fatalf("get reflected issue row: %v", err)
	}
	if ref.GiteaRepoID != mapping.GiteaRepoID || ref.GiteaIndex != 1 || ref.Kind != int(nostr.KindIssue) || ref.EchoFingerprint != echofp.Issue("Nostr issue title", "issue body") {
		t.Fatalf("unexpected reflected issue row: %+v", ref)
	}

	// Recreate the reflector to prove the root-only NIP-22 comment resolves from
	// durable state rather than the old process-local thread map.
	restarted := New(st, gitea.NewClient(ts.URL, "tok"), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	commentEv := signedEvent(t, actorPriv, nostr.KindComment, nostr.Tags{
		{"E", issueEv.ID.Hex(), "", issueEv.PubKey.Hex()},
		{"K", strconv.Itoa(int(nostr.KindIssue))},
	}, "comment body")
	if err := restarted.HandleEvent(ctx, commentEv, "wss://relay.test"); err != nil {
		t.Fatalf("reflect comment: %v", err)
	}
	fake.mu.Lock()
	if got := fake.comments[1]; len(got) != 1 || got[0] != "comment body" {
		t.Fatalf("comments = %#v", got)
	}
	fake.mu.Unlock()

	statusEv := signedEvent(t, actorPriv, nostr.KindStatusClosed, nostr.Tags{
		{"a", coord},
		{"e", issueEv.ID.Hex(), "", "root"},
	}, "")
	if err := r.HandleEvent(ctx, statusEv, "wss://relay.test"); err != nil {
		t.Fatalf("reflect status: %v", err)
	}
	fake.mu.Lock()
	if got := fake.issues[1].State; got != "closed" {
		t.Fatalf("issue state = %q", got)
	}
	fake.mu.Unlock()

	openEv := signedEvent(t, actorPriv, nostr.KindStatusOpen, nostr.Tags{{"a", coord}, {"e", issueEv.ID.Hex(), "", "root"}}, "")
	if err := r.HandleEvent(ctx, openEv, "wss://relay.test"); err != nil {
		t.Fatalf("reflect open status: %v", err)
	}
	fake.mu.Lock()
	if got := fake.issues[1].State; got != "open" {
		t.Fatalf("issue state after open = %q", got)
	}
	fake.mu.Unlock()

	if _, err := st.RecordNostrObjectMapping(ctx, store.ReflectedEvent{
		NostrEventID: "gitea-origin-root",
		GiteaRepoID:  mapping.GiteaRepoID,
		GiteaIndex:   1,
		Kind:         int(nostr.KindIssue),
	}); err != nil {
		t.Fatalf("record gitea-origin root mapping: %v", err)
	}
	giteaRootComment := signedEvent(t, actorPriv, nostr.KindComment, nostr.Tags{
		{"a", coord},
		{"E", "gitea-origin-root", "", "root"},
	}, "comment on gitea-origin root")
	if err := r.HandleEvent(ctx, giteaRootComment, "wss://relay.test"); err != nil {
		t.Fatalf("reflect comment on gitea-origin root: %v", err)
	}
	fake.mu.Lock()
	if got := fake.comments[1]; len(got) != 2 || got[1] != "comment on gitea-origin root" {
		t.Fatalf("comments after gitea-origin root comment = %#v", got)
	}
	fake.mu.Unlock()

	unknownEv := signedEvent(t, actorPriv, nostr.KindIssue, nostr.Tags{
		{"a", "30617:" + mapping.Pubkey + ":unknown"},
		{"subject", "ignored"},
	}, "ignored")
	if err := r.HandleEvent(ctx, unknownEv, "wss://relay.test"); err != nil {
		t.Fatalf("unknown repo event should be ignored: %v", err)
	}
	fake.mu.Lock()
	if len(fake.issues) != 1 {
		t.Fatalf("unknown repo should not create an issue, got %d issues", len(fake.issues))
	}
	fake.mu.Unlock()

	if err := r.HandleEvent(ctx, issueEv, "wss://relay.test"); err != nil {
		t.Fatalf("duplicate issue event should be ignored: %v", err)
	}
	fake.mu.Lock()
	if len(fake.issues) != 1 {
		t.Fatalf("duplicate issue should not create another issue, got %d", len(fake.issues))
	}
	fake.mu.Unlock()
}

func TestReflectorRejectsUnauthorizedIssueClose(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetStatusSyncEnabled(true)
	authorPriv := nostr.Generate().Hex()
	issueEv := signedEvent(t, authorPriv, nostr.KindIssue, nostr.Tags{
		{"a", coord},
		{"subject", "authorization regression"},
	}, "must remain open")
	if err := r.HandleEvent(ctx, issueEv, ""); err != nil {
		t.Fatalf("reflect issue: %v", err)
	}

	attackerPriv := nostr.Generate().Hex()
	closeEv := signedEvent(t, attackerPriv, nostr.KindStatusClosed, nostr.Tags{
		{"a", coord},
		{"e", issueEv.ID.Hex(), "", "root"},
	}, "")
	if err := r.HandleEvent(ctx, closeEv, ""); err != nil {
		t.Fatalf("unauthorized status should be rejected without poisoning subscriber: %v", err)
	}

	fake.mu.Lock()
	state := fake.issues[1].State
	fake.mu.Unlock()
	if state != "open" {
		t.Fatalf("unauthorized close changed issue state to %q", state)
	}
	processed, err := st.EventProcessed(ctx, closeEv.ID.Hex())
	if err != nil {
		t.Fatalf("check rejected event dedupe: %v", err)
	}
	if !processed {
		t.Fatal("rejected unauthorized status was not durably deduplicated")
	}
}

func TestReflectorAppliesAndRemovesInboundNIP32Label(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	actorPriv := nostr.Generate().Hex()
	issueEv := signedEvent(t, actorPriv, nostr.KindIssue, nostr.Tags{
		{"a", coord},
		{"subject", "label target"},
	}, "")
	if err := r.HandleEvent(ctx, issueEv, ""); err != nil {
		t.Fatalf("reflect issue: %v", err)
	}

	addEv := signedEvent(t, actorPriv, nostr.KindLabel, nostr.Tags{
		{"a", coord},
		{"e", issueEv.ID.Hex(), "", "root"},
		{"L", "gitea/label"},
		{"l", "bug", "gitea/label"},
		{"action", "apply"},
	}, "")
	if err := r.HandleEvent(ctx, addEv, ""); err != nil {
		t.Fatalf("reflect label apply: %v", err)
	}
	fake.mu.Lock()
	if got := fake.labels[1]; len(got) != 1 || got[0].Name != "bug" {
		fake.mu.Unlock()
		t.Fatalf("labels after apply = %#v", got)
	}
	fake.mu.Unlock()

	removeEv := signedEvent(t, actorPriv, nostr.KindLabel, nostr.Tags{
		{"a", coord},
		{"e", issueEv.ID.Hex(), "", "root"},
		{"L", "gitea/label"},
		{"l", "bug", "gitea/label"},
		{"action", "remove"},
	}, "")
	if err := r.HandleEvent(ctx, removeEv, ""); err != nil {
		t.Fatalf("reflect label removal: %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if got := fake.labels[1]; len(got) != 0 {
		t.Fatalf("labels after removal = %#v", got)
	}
}

func TestParityGitFirstPRReconcilesGiteaEmptyMetadata(t *testing.T) {
	ctx := t.Context()
	st, mapping, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	reflectorGit(t, "", "--git-dir", repo.repoPath, "config", "http.receivepack", "true")
	cgiBackend := &cgi.Handler{Path: strings.TrimSpace(reflectorGitOutput(t, "", "--exec-path")) + "/git-http-backend",
		Env: []string{"GIT_PROJECT_ROOT=" + repo.repositoriesDir, "GIT_HTTP_EXPORT_ALL=1"}}
	canonical := "/" + mapping.Npub + "/" + mapping.RepoID + ".git"
	physical := "/" + mapping.Owner + "/" + mapping.RepoName
	var empty atomic.Bool
	empty.Store(true) // Signed main was installed on disk, not via Gitea's first-push hook.
	var created atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasPrefix(req.URL.Path, canonical+"/"):
			req.URL.Path = physical + ".git" + strings.TrimPrefix(req.URL.Path, canonical)
			cgiBackend.ServeHTTP(w, req)
		case req.Method == http.MethodGet && req.URL.Path == "/api/v1/repositories/"+strconv.FormatInt(mapping.GiteaRepoID, 10):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": mapping.GiteaRepoID, "empty": empty.Load(), "owner": map[string]string{"username": mapping.Owner}, "name": mapping.RepoName})
		case req.Method == http.MethodGet && req.URL.Path == physical:
			if req.Header.Get("Authorization") != "" || bareRun(req.Context(), repo.repoPath, "rev-parse", "--verify", "refs/heads/main^{commit}") != nil {
				t.Error("unsafe or empty metadata refresh")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			empty.Store(false)
			http.Redirect(w, req, "http://127.0.0.1:1/must-not-follow", http.StatusFound)
		case req.Method == http.MethodPost && req.URL.Path == "/api/v1/repos"+physical+"/pulls":
			if empty.Load() {
				http.NotFound(w, req) // Gitea mustAllowPulls.
				return
			}
			var payload struct{ Base, Head string }
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil || payload.Base != "main" ||
				!strings.HasPrefix(payload.Head, "grasp-reflected/") ||
				bareRun(req.Context(), repo.repoPath, "rev-parse", "--verify", "refs/heads/"+payload.Head+"^{commit}") != nil {
				t.Errorf("invalid PR target: %+v (%v)", payload, err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			created.Store(true)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(gitea.PullRequest{Index: 1})
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	pr := signedEvent(t, nostr.Generate().Hex(), nostr.KindGitPullRequest, nostr.Tags{
		{"a", addr}, {"c", repo.tip}, {"clone", server.URL + canonical}, {"subject", "Git-first PR"},
	}, "")
	ref := "refs/nostr/" + pr.ID.Hex()
	reflectorGit(t, repo.workDir, "push", server.URL+canonical, repo.tip+":"+ref)
	if err := bareRun(ctx, repo.repoPath, "rev-parse", "--verify", ref+"^{commit}"); err != nil {
		t.Fatal(err)
	}
	r := New(st, gitea.NewClient(server.URL, "token"), repo.repositoriesDir, nil)
	r.validateGitCloneURL = func(context.Context, string) error { t.Fatal("parity reflector tried to fetch"); return nil }
	r.SetParityGitGate(func(_ context.Context, _ nostr.Event, m store.Mapping, apply func(func() error) error) (bool, error) {
		if m.GiteaRepoID != mapping.GiteaRepoID || m.Owner != mapping.Owner || m.RepoName != mapping.RepoName {
			t.Fatal("wrong placement")
		}
		return true, apply(func() error { return nil })
	})
	coord, err := nostrauthz.ParseRepositoryCoordinate(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.HandleAcceptedEvent(ctx, pr, "", coord); err != nil {
		t.Fatal(err)
	}
	if !created.Load() {
		t.Fatal("no native PR created after a successful Git-first canonical push")
	}
}

func TestNativePullRefusalAndPlacementRecheck(t *testing.T) {
	st, mapping, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	reflectorGit(t, "", "--git-dir", repo.repoPath, "fetch", "--no-write-fetch-head", repo.workDir, repo.tip)
	var archived atomic.Bool
	archived.Store(true)
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodGet && req.URL.Path == "/api/v1/repositories/42" {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "owner": map[string]string{"username": "org1"}, "name": "repo1", "archived": archived.Load()})
			return
		}
		requests.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	r := New(st, gitea.NewClient(server.URL, "tok"), repo.repositoriesDir, nil)
	coord, err := nostrauthz.ParseRepositoryCoordinate(addr)
	if err != nil {
		t.Fatal(err)
	}
	newPR := func(subject string) *nostr.Event {
		return signedEvent(t, nostr.Generate().Hex(), nostr.KindGitPullRequest, nostr.Tags{{"a", addr}, {"c", repo.tip}, {"subject", subject}}, "")
	}
	r.SetParityGitGate(func(ctx context.Context, _ nostr.Event, got store.Mapping, f func(func() error) error) (bool, error) {
		return true, f(func() error { return nil })
	})
	pr := newPR("readonly")
	if err := r.HandleAcceptedEvent(t.Context(), pr, "", coord); err != nil {
		t.Fatalf("permanent refusal must be acknowledged: %v", err)
	}
	if stored, err := st.GetReflectedEvent(t.Context(), pr.ID.Hex()); err != nil || stored.GiteaIndex != 0 || stored.GiteaRepoID != mapping.GiteaRepoID {
		t.Fatalf("missing durable skip: %+v %v", stored, err)
	}
	// After the repair/readiness request, the fence revalidation fails.
	archived.Store(false)
	changed := errors.New("placement moved")
	r.SetParityGitGate(func(ctx context.Context, _ nostr.Event, got store.Mapping, f func(func() error) error) (bool, error) {
		n := 0
		return true, f(func() error {
			n++
			if n > 1 {
				return changed
			}
			return nil
		})
	})
	if err := r.HandleAcceptedEvent(t.Context(), newPR("moved"), "", coord); !errors.Is(err, changed) {
		t.Fatalf("missing final placement check: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("unexpected mutations: %d", requests.Load())
	}
}

func TestNativePullConflictRecoversOnlyExactExistingPull(t *testing.T) {
	for _, match := range []bool{true, false} {
		t.Run(fmt.Sprintf("match=%v", match), func(t *testing.T) {
			st, mapping, addr := newReflectorTestStore(t)
			ev := signedEvent(t, nostr.Generate().Hex(), nostr.KindGitPullRequest, nostr.Tags{{"a", addr}}, "")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET /api/v1/repositories/42":
					fmt.Fprint(w, `{"id":42,"owner":{"username":"org1"},"name":"repo1"}`)
				case "POST /api/v1/repos/org1/repo1/pulls":
					w.WriteHeader(http.StatusConflict)
					fmt.Fprint(w, `{"message":"pull request already exists for these targets [id: 52, issue_id: 3, head_repo_id: 42, base_repo_id: 42, head_branch: reflected, base_branch: main]"}`)
				case "GET /api/v1/repos/org1/repo1/pulls/3":
					id := 42
					if !match {
						id = 27
					}
					fmt.Fprintf(w, `{"number":3,"head":{"label":"reflected","ref":"refs/pull/3/head","repo_id":%d},"base":{"ref":"main","repo_id":42}}`, id)
				default:
					t.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
					http.NotFound(w, req)
				}
			}))
			defer server.Close()
			r := New(st, gitea.NewClient(server.URL, "tok"), "", nil)
			ok, err := r.createReflectedPR(t.Context(), mapping, ev, "", "reflected", "main", func() error { return nil })
			if !match {
				if ok || err == nil || errors.Is(err, gitea.ErrNativePullUnavailable) {
					t.Fatalf("mismatched conflict should defer: %v %v", ok, err)
				}
				if row, err := st.GetReflectedEvent(t.Context(), ev.ID.Hex()); err == nil {
					t.Fatalf("linked mismatched PR: %+v", row)
				}
				return
			}
			if !ok || err != nil {
				t.Fatalf("recover native pull: %v %v", ok, err)
			}
			if row, err := st.GetReflectedEvent(t.Context(), ev.ID.Hex()); err != nil || row.GiteaIndex != 3 {
				t.Fatalf("missing native PR link: %+v %v", row, err)
			}
		})
	}
}

func TestLegacyReflectorDoesNotFallBackToLogicalRepoName(t *testing.T) {
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	m.RepoName = "" // Legacy must not try repo1.git even though it exists.
	r := New(st, gitea.NewClient("http://127.0.0.1:1", "tok"), repo.repositoriesDir, nil)
	r.validateGitCloneURL = func(context.Context, string) error {
		t.Fatal("legacy path fell back to logical repository name")
		return nil
	}
	pr := signedEvent(t, nostr.Generate().Hex(), nostr.KindGitPullRequest, nostr.Tags{{"a", addr}, {"c", repo.tip}, {"clone", "https://unreachable.test/x"}}, "")
	if ok, err := r.reflectPatch(t.Context(), m, pr); err != nil || !ok {
		t.Fatalf("legacy unavailable physical path: %v %v", ok, err)
	}
}

func TestParityReflectorUsesOnlyLocalObjectsInsideGate(t *testing.T) {
	ctx := t.Context()
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	reflectorGit(t, "", "--git-dir", repo.repoPath, "fetch", "--no-write-fetch-head", repo.workDir, repo.tip)
	fake := newReflectorFakeGitea()
	server := httptest.NewServer(fake)
	defer server.Close()
	r := New(st, gitea.NewClient(server.URL, "tok"), repo.repositoriesDir, nil)
	r.validateGitCloneURL = func(context.Context, string) error { t.Fatal("parity reflector consulted clone URL"); return nil }
	var gated int
	r.SetParityGitGate(func(_ context.Context, _ nostr.Event, got store.Mapping, apply func(func() error) error) (bool, error) {
		gated++
		if got.GiteaRepoID != m.GiteaRepoID {
			t.Fatal("wrong mapping")
		}
		return true, apply(func() error { return nil })
	})
	coord, _ := nostrauthz.ParseRepositoryCoordinate(addr)
	author := nostr.Generate().Hex()
	root := signedEvent(t, author, nostr.KindGitPullRequest, nostr.Tags{{"a", addr}, {"c", repo.tip}, {"clone", "https://unreachable.test/repo.git"}, {"branch-name", "main"}}, "PR")
	if err := r.HandleAcceptedEvent(ctx, root, "wss://peer.test", coord); err != nil {
		t.Fatal(err)
	}
	update := signedEvent(t, author, nostr.KindGitPullRequestUpdate, nostr.Tags{{"a", addr}, {"E", root.ID.Hex()}, {"P", m.Pubkey}, {"c", repo.base}}, "revision")
	if err := r.HandleAcceptedEvent(ctx, update, "wss://peer.test", coord); err != nil {
		t.Fatal(err)
	}
	if gated != 2 {
		t.Fatalf("local branch updates took %d placement gates", gated)
	}
	ref := "refs/heads/grasp-reflected/" + root.ID.Hex()
	if tip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", ref)); tip != repo.base {
		t.Fatalf("updated head %s", tip)
	}
	if _, err := os.Stat(filepath.Join(repo.repoPath, "FETCH_HEAD")); !os.IsNotExist(err) {
		t.Fatalf("unexpected FETCH_HEAD: %v", err)
	}
}

func TestReflectorTipPatchCreatesPullRequest(t *testing.T) {
	for _, kind := range []nostr.Kind{nostr.KindPatch, nostr.KindGitPullRequest} {
		t.Run(strconv.Itoa(int(kind)), func(t *testing.T) {
			ctx := context.Background()
			st, mapping, coord := newReflectorTestStore(t)
			repo := setupReflectorGitRepo(t)
			fake := newReflectorFakeGitea()
			ts := httptest.NewServer(fake)
			defer ts.Close()

			r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
			r.validateGitCloneURL = func(context.Context, string) error { return nil }
			actorPriv := nostr.Generate().Hex()
			ev := signedEvent(t, actorPriv, kind, nostr.Tags{
				{"a", coord},
				{"subject", "Tip PR"},
				{"c", repo.tip},
				{"clone", repo.workDir},
				{"branch-name", "feature/tip"},
			}, "tip body")

			if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err != nil {
				t.Fatalf("reflect tip patch: %v", err)
			}
			fake.mu.Lock()
			if len(fake.pulls) != 1 {
				fake.mu.Unlock()
				t.Fatalf("expected 1 PR, got %d", len(fake.pulls))
			}
			pr := fake.pulls[1]
			fake.mu.Unlock()
			if pr.Head != "feature/tip" || pr.Base != "main" || pr.Title != "Tip PR" {
				t.Fatalf("unexpected PR request: %+v", pr)
			}
			if !strings.Contains(pr.Body, ev.ID.Hex()) {
				t.Fatalf("PR body missing source event id: %q", pr.Body)
			}

			gotTip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", "refs/heads/feature/tip"))
			if gotTip != repo.tip {
				t.Fatalf("head branch tip = %s, want %s", gotTip, repo.tip)
			}
			ref, err := st.GetReflectedEvent(ctx, ev.ID.Hex())
			if err != nil {
				t.Fatalf("get reflected PR row: %v", err)
			}
			if ref.GiteaRepoID != mapping.GiteaRepoID || ref.GiteaIndex != 1 || ref.HeadBranch != "feature/tip" || ref.Kind != int(nostr.KindGitPullRequest) {
				t.Fatalf("unexpected reflected row: %+v", ref)
			}
		})
	}
}

func TestReflectorPRUpdateMovesExistingHeadBranchAndRecordsEchoGuard(t *testing.T) {
	ctx := context.Background()
	st, mapping, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return nil }
	rootID := "reflected-pr-root"
	headBranch := "feature/tip"
	if err := bareRun(ctx, repo.repoPath, "fetch", repo.workDir, "+"+repo.tip+":refs/heads/"+headBranch); err != nil {
		t.Fatalf("seed PR head branch: %v", err)
	}
	if _, err := st.RecordReflectedEvent(ctx, store.ReflectedEvent{
		NostrEventID: rootID,
		GiteaRepoID:  mapping.GiteaRepoID,
		GiteaIndex:   7,
		HeadBranch:   headBranch,
		Kind:         int(nostr.KindGitPullRequest),
	}); err != nil {
		t.Fatalf("record reflected root PR: %v", err)
	}

	if err := os.WriteFile(filepath.Join(repo.workDir, "README.md"), []byte("root\nfeature\nrevision\n"), 0o644); err != nil {
		t.Fatalf("write revised README: %v", err)
	}
	reflectorGit(t, repo.workDir, "add", "README.md")
	reflectorGit(t, repo.workDir, "commit", "-m", "revision")
	newTip := strings.TrimSpace(reflectorGitOutput(t, repo.workDir, "rev-parse", "HEAD"))

	actorPriv := nostr.Generate().Hex()
	updateEv := signedEvent(t, actorPriv, nostr.KindGitPullRequestUpdate, nostr.Tags{
		{"a", coord},
		{"E", rootID},
		{"P", mapping.Pubkey},
		{"c", newTip},
		{"clone", repo.workDir},
	}, "")

	if err := r.HandleEvent(ctx, updateEv, "wss://relay.test"); err != nil {
		t.Fatalf("reflect PR update: %v", err)
	}
	gotTip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", "refs/heads/"+headBranch))
	if gotTip != newTip {
		t.Fatalf("head branch tip = %s, want %s", gotTip, newTip)
	}
	ref, err := st.GetReflectedEvent(ctx, updateEv.ID.Hex())
	if err != nil {
		t.Fatalf("get reflected PR update row: %v", err)
	}
	if ref.GiteaRepoID != mapping.GiteaRepoID || ref.GiteaIndex != 7 || ref.HeadBranch != headBranch || ref.Kind != int(nostr.KindGitPullRequestUpdate) || ref.EchoFingerprint != echofp.PRUpdate(newTip) {
		t.Fatalf("unexpected reflected PR update row: %+v", ref)
	}
	matched, err := st.CheckReflectedGiteaEcho(ctx, mapping.GiteaRepoID, 7, int(nostr.KindGitPullRequestUpdate), echofp.PRUpdate(newTip), time.Now().UTC(), store.DefaultEchoGuardWindow)
	if err != nil {
		t.Fatalf("check reflected PR-update echo: %v", err)
	}
	if !matched {
		t.Fatal("expected PR-update reflected row to arm echo guard")
	}
}

func TestReflectorPRUpdateUnknownRootIsIgnored(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return nil }
	headBranch := "feature/tip"
	if err := bareRun(ctx, repo.repoPath, "fetch", repo.workDir, "+"+repo.tip+":refs/heads/"+headBranch); err != nil {
		t.Fatalf("seed PR head branch: %v", err)
	}
	actorPriv := nostr.Generate().Hex()
	updateEv := signedEvent(t, actorPriv, nostr.KindGitPullRequestUpdate, nostr.Tags{
		{"a", coord},
		{"E", "unknown-root"},
		{"c", repo.tip},
		{"clone", repo.workDir},
	}, "")

	if err := r.HandleEvent(ctx, updateEv, "wss://relay.test"); err != nil {
		t.Fatalf("unknown-root PR update should be ignored: %v", err)
	}
	gotTip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", "refs/heads/"+headBranch))
	if gotTip != repo.tip {
		t.Fatalf("head branch changed to %s, want unchanged %s", gotTip, repo.tip)
	}
	if _, err := st.GetReflectedEvent(ctx, updateEv.ID.Hex()); err != sql.ErrNoRows {
		t.Fatalf("unexpected reflected row for ignored PR update: %v", err)
	}
	processed, err := st.EventProcessed(ctx, updateEv.ID.Hex())
	if err != nil {
		t.Fatalf("check processed: %v", err)
	}
	if processed {
		t.Fatal("ignored unknown-root PR update should not be marked processed")
	}
}

func TestReflectorExistingBranchNameFallsBackToEventBranch(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return nil }
	actorPriv := nostr.Generate().Hex()
	ev := signedEvent(t, actorPriv, nostr.KindGitPullRequest, nostr.Tags{
		{"a", coord},
		{"subject", "Do not overwrite main"},
		{"c", repo.tip},
		{"clone", repo.workDir},
		{"branch-name", "main"},
	}, "tip body")

	if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err != nil {
		t.Fatalf("reflect protected branch patch: %v", err)
	}
	wantHead := "nostr-pr-" + ev.ID.Hex()[:12]
	fake.mu.Lock()
	pr := fake.pulls[1]
	fake.mu.Unlock()
	if pr.Head != wantHead || pr.Base != "main" {
		t.Fatalf("PR head/base = %q/%q, want %q/main", pr.Head, pr.Base, wantHead)
	}
	mainTip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", "refs/heads/main"))
	if mainTip != repo.base {
		t.Fatalf("main was moved to %s, want base %s", mainTip, repo.base)
	}
	fallbackTip := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", "refs/heads/"+wantHead))
	if fallbackTip != repo.tip {
		t.Fatalf("fallback branch tip = %s, want %s", fallbackTip, repo.tip)
	}
}

func TestReflectorContentPatchAppliesAndCreatesPullRequest(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	patch := reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout", "HEAD")
	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return nil }
	actorPriv := nostr.Generate().Hex()
	ev := signedEvent(t, actorPriv, nostr.KindPatch, nostr.Tags{
		{"a", coord},
		{"subject", "Content patch"},
		{"branch-name", "content patch"},
	}, patch)

	if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err != nil {
		t.Fatalf("reflect content patch: %v", err)
	}
	fake.mu.Lock()
	if len(fake.pulls) != 1 {
		fake.mu.Unlock()
		t.Fatalf("expected 1 PR, got %d", len(fake.pulls))
	}
	pr := fake.pulls[1]
	fake.mu.Unlock()
	if pr.Head != "content-patch" || pr.Base != "main" || pr.Title != "Content patch" {
		t.Fatalf("unexpected PR request: %+v", pr)
	}
	readme := reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "show", "refs/heads/content-patch:README.md")
	if !strings.Contains(readme, "feature") {
		t.Fatalf("applied branch README = %q, want feature change", readme)
	}
	ref, err := st.GetReflectedEvent(ctx, ev.ID.Hex())
	if err != nil {
		t.Fatalf("get reflected content PR row: %v", err)
	}
	if ref.GiteaIndex != 1 || ref.Kind != int(nostr.KindGitPullRequest) {
		t.Fatalf("unexpected reflected content row: %+v", ref)
	}
}

func TestReflectorGarbagePatchFallsBackAndCleansWorktree(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return nil }
	rejectionPub := &reflectorFakePublisher{}
	r.SetPatchRejectionPublisher(rejectionPub)
	actorPriv := nostr.Generate().Hex()
	garbage := "From bad patch\n\ndiff --git a/README.md b/README.md\nthis is not a valid patch\n"
	ev := signedEvent(t, actorPriv, nostr.KindPatch, nostr.Tags{
		{"a", coord},
		{"subject", "Bad patch"},
		{"branch-name", "bad-patch"},
	}, garbage)

	if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err != nil {
		t.Fatalf("garbage patch should fall back without crashing: %v", err)
	}
	fake.mu.Lock()
	if len(fake.pulls) != 0 {
		fake.mu.Unlock()
		t.Fatalf("garbage patch created PRs: %#v", fake.pulls)
	}
	fake.mu.Unlock()
	ref, err := st.GetReflectedEvent(ctx, ev.ID.Hex())
	if err != nil {
		t.Fatalf("get reflected fallback row: %v", err)
	}
	if ref.GiteaIndex != 0 || ref.Kind != int(nostr.KindPatch) {
		t.Fatalf("unexpected fallback reflected row: %+v", ref)
	}
	rejections := rejectionPub.published()
	if len(rejections) != 1 {
		t.Fatalf("expected 1 rejection event, got %d", len(rejections))
	}
	if rejections[0].Kind != nostr.KindStatusClosed || tagValue(rejections[0].Tags, "status") != "rejected" || tagValue(rejections[0].Tags, "e") != ev.ID.Hex() {
		t.Fatalf("unexpected rejection event: %+v", rejections[0])
	}
	if !strings.Contains(rejections[0].Content, "apply patch content failed") {
		t.Fatalf("rejection content missing reason: %s", rejections[0].Content)
	}
	worktrees := reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "worktree", "list", "--porcelain")
	if got := strings.Count(worktrees, "worktree "); got != 1 {
		t.Fatalf("dangling worktrees after failed patch: count=%d output=%s", got, worktrees)
	}
}

func TestReflectorRejectsUnverifiedEvent(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	priv := nostr.Generate().Hex()
	ev := signedEvent(t, priv, nostr.KindIssue, nostr.Tags{{"a", coord}, {"subject", "tampered"}}, "before")
	ev.Content = "after"
	if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err == nil {
		t.Fatal("expected invalid signature error")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.issues) != 0 {
		t.Fatalf("unverified event created %d issues", len(fake.issues))
	}
}

func TestIssueStatusInvalidAuthorityIsNotUnauthorized(t *testing.T) {
	st, mapping, _ := newReflectorTestStore(t)
	mapping.AnnouncementEventJSON = "{"
	r := &Reflector{store: st}
	ok, err := r.issueStatusAuthorized(t.Context(), mapping, &nostr.Event{}, "missing-root", "")
	if ok || !errors.Is(err, nostrauthz.ErrAuthorityUnavailable) || errors.Is(err, nostrauthz.ErrUnauthorized) {
		t.Fatalf("authorization = %v, %v; want unavailable, not unauthorized", ok, err)
	}
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Fatalf("authorization error = %v; want wrapped JSON syntax error", err)
	}
}

func newReflectorTestStore(t *testing.T) (*store.SQLiteStore, store.Mapping, string) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ownerPriv := nostr.Generate().Hex()
	ownerPub, err := derivePubHex(ownerPriv)
	if err != nil {
		t.Fatalf("owner pubkey: %v", err)
	}
	mapping := store.Mapping{
		Npub:          "npub1owner",
		RepoID:        "repo1",
		Pubkey:        ownerPub,
		Owner:         "org1",
		RepoName:      "repo1",
		GiteaRepoID:   42,
		CloneURL:      "https://git.example/org1/repo1.git",
		SourceEvent:   "seed",
		HookInstalled: true,
	}
	if err := st.UpsertMapping(ctx, mapping); err != nil {
		t.Fatalf("seed mapping: %v", err)
	}
	announcement := signedEvent(t, ownerPriv, nostr.KindRepositoryAnnouncement, nostr.Tags{
		{"d", mapping.RepoID},
	}, "")
	rawAnnouncement, err := json.Marshal(announcement)
	if err != nil {
		t.Fatalf("marshal owner announcement: %v", err)
	}
	if err := st.SetAnnouncementEvent(ctx, mapping.Npub, mapping.RepoID, string(rawAnnouncement), announcement.ID.Hex()); err != nil {
		t.Fatalf("cache owner announcement: %v", err)
	}
	mapping.AnnouncementEventJSON = string(rawAnnouncement)
	mapping.AnnouncementEventID = announcement.ID.Hex()
	coord := "30617:" + ownerPub + ":" + mapping.RepoID
	return st, mapping, coord
}

type reflectorGitRepo struct {
	repositoriesDir string
	repoPath        string
	workDir         string
	base            string
	tip             string
}

func setupReflectorGitRepo(t *testing.T) reflectorGitRepo {
	t.Helper()
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work")
	repositoriesDir := filepath.Join(tmp, "git", "repositories")
	repoPath := filepath.Join(repositoriesDir, "org1", "repo1.git")
	reflectorGit(t, tmp, "init", "-b", "main", work)
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("root\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	reflectorGit(t, work, "add", "README.md")
	reflectorGit(t, work, "commit", "-m", "root")
	base := strings.TrimSpace(reflectorGitOutput(t, work, "rev-parse", "HEAD"))
	if err := os.MkdirAll(filepath.Dir(repoPath), 0o755); err != nil {
		t.Fatalf("mkdir repo parent: %v", err)
	}
	reflectorGit(t, tmp, "clone", "--bare", work, repoPath)

	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("root\nfeature\n"), 0o644); err != nil {
		t.Fatalf("write feature README: %v", err)
	}
	reflectorGit(t, work, "add", "README.md")
	reflectorGit(t, work, "commit", "-m", "feature")
	tip := strings.TrimSpace(reflectorGitOutput(t, work, "rev-parse", "HEAD"))
	return reflectorGitRepo{repositoriesDir: repositoriesDir, repoPath: repoPath, workDir: work, base: base, tip: tip}
}

func reflectorGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	_ = reflectorGitOutput(t, dir, args...)
}

func reflectorGitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s failed in %s: %v\n%s", strings.Join(args, " "), dir, err, string(out))
	}
	return string(out)
}

func signedEvent(t *testing.T, priv string, kind nostr.Kind, tags nostr.Tags, content string) *nostr.Event {
	t.Helper()
	pub, err := derivePubHex(priv)
	if err != nil {
		t.Fatalf("pubkey: %v", err)
	}
	ev := &nostr.Event{
		PubKey:    nostr.MustPubKeyFromHex(pub),
		Kind:      nostr.Kind(kind),
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      tags,
		Content:   content,
	}
	if err := ev.Sign(mustSK(priv)); err != nil {
		t.Fatalf("sign event: %v", err)
	}
	return ev
}

// A pull request's tip comes by a push to refs/nostr/<id>, usually just
// after the event. A tip the bridge cannot fetch yet is not a rejection, and
// whoever decides pull requests is told of the event either way.
func TestReflectorPullRequestWithUnfetchableTipIsSeenNotRejected(t *testing.T) {
	ctx := context.Background()
	st, _, coord := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	ts := httptest.NewServer(fake)
	defer ts.Close()

	r := New(st, gitea.NewClient(ts.URL, "tok"), repo.repositoriesDir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.validateGitCloneURL = func(context.Context, string) error { return errors.New("resolved to unsafe address") }
	rejectionPub := &reflectorFakePublisher{}
	r.SetPatchRejectionPublisher(rejectionPub)
	var seen []string
	r.SetPullRequestSeen(func(_ store.Mapping, ev nostr.Event, tip string) { seen = append(seen, ev.ID.Hex()+" "+tip) })

	tip := strings.Repeat("1f", 20)
	ev := signedEvent(t, nostr.Generate().Hex(), nostr.KindGitPullRequest, nostr.Tags{
		{"a", coord}, {"subject", "A change"}, {"c", tip}, {"clone", "https://git.example/acme/widget.git"},
	}, "why")
	if err := r.HandleEvent(ctx, ev, "wss://relay.test"); err != nil {
		t.Fatal(err)
	}
	if got := rejectionPub.published(); len(got) != 0 {
		t.Fatalf("published a rejection for a pull request whose tip had not arrived: %+v", got)
	}
	if len(seen) != 1 || seen[0] != ev.ID.Hex()+" "+tip {
		t.Fatalf("pull request not reported: %v", seen)
	}
}
