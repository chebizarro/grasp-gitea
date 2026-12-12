// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package reflector

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/echofp"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func patchFixture(t *testing.T, dir, path, content string) (string, string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	reflectorGit(t, dir, "add", path)
	reflectorGit(t, dir, "commit", "-m", path)
	return reflectorGitOutput(t, dir, "format-patch", "-1", "--stdout"), strings.TrimSpace(reflectorGitOutput(t, dir, "rev-parse", "HEAD"))
}

func proposalEvents(t *testing.T, repo reflectorGitRepo, addr, signer string) []*nostr.Event {
	t.Helper()
	patches := make([]*nostr.Event, 3)
	for i := range patches {
		content, sha := patchFixture(t, repo.workDir, "README.md", fmt.Sprintf("root\nfeature\nseries step %d\n", i+1))
		tags := nostr.Tags{{"a", addr}, {"commit", sha}}
		if i == 0 {
			tags = append(tags, nostr.Tag{"t", "root"}, nostr.Tag{"parent-commit", strings.Repeat("a", 40)})
		} else {
			tags = append(tags, nostr.Tag{"e", patches[0].ID.Hex(), "", "root"}, nostr.Tag{"e", patches[i-1].ID.Hex(), "", "reply"})
		}
		patches[i] = signedEvent(t, signer, nostr.KindPatch, tags, content)
	}
	return patches
}

func proposalMode(t *testing.T, parity bool, st *store.SQLiteStore, repo reflectorGitRepo, url string, m store.Mapping) (*Reflector, func(*nostr.Event) error) {
	t.Helper()
	r := New(st, gitea.NewClient(url, "tok"), repo.repositoriesDir, nil)
	if !parity {
		return r, func(ev *nostr.Event) error { return r.HandleEvent(context.Background(), ev, "") }
	}
	r.SetParityGitGate(func(_ context.Context, _ nostr.Event, current store.Mapping, apply func(func() error) error) (bool, error) {
		if current.GiteaRepoID != m.GiteaRepoID {
			t.Fatalf("wrong gated mapping: %+v", current)
		}
		err := apply(func() error { return nil })
		return err == nil, err
	})
	return r, func(ev *nostr.Event) error {
		return r.HandleAcceptedEvent(context.Background(), ev, "", nostrauthz.RepositoryCoordinate{OwnerPubkey: m.Pubkey, RepoID: m.RepoID})
	}
}

func checkProposalHead(t *testing.T, st *store.SQLiteStore, repo reflectorGitRepo, addr string, root, last *nostr.Event, want string) store.ProposalState {
	t.Helper()
	p, err := st.GetProposal(context.Background(), addr, root.ID.Hex())
	if err != nil || p.LatestID != last.ID.Hex() || p.PRNumber != 1 || p.PendingID != "" {
		t.Fatalf("unexpected proposal %+v, %v", p, err)
	}
	for _, ref := range []string{"refs/heads/" + p.Branch, "refs/pull/1/head"} {
		if got := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-parse", ref)); got != p.HeadSHA {
			t.Fatalf("%s at %s, want %s", ref, got, p.HeadSHA)
		}
	}
	if got := reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "show", p.HeadSHA+":README.md"); got != want {
		t.Fatalf("wrong applied tree: %q, want %q", got, want)
	}
	return p
}

func TestProposalSeriesReplayAndRestart(t *testing.T) {
	for _, parity := range []bool{false, true} {
		for _, outOfOrder := range []bool{false, true} {
			t.Run(fmt.Sprintf("parity=%v/outOfOrder=%v", parity, outOfOrder), func(t *testing.T) {
				ctx := context.Background()
				_, m, addr := newReflectorTestStore(t)
				dbPath := filepath.Join(t.TempDir(), "proposals.db")
				open := func() *store.SQLiteStore {
					st, err := store.Open(dbPath)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = st.Close() })
					return st
				}
				st := open()
				if err := st.UpsertMapping(ctx, m); err != nil {
					t.Fatal(err)
				}
				repo := setupReflectorGitRepo(t)
				// Put the first source commit into the base, so every patch here extends
				// the original fixture's feature change rather than expecting it absent.
				reflectorGit(t, "", "--git-dir", repo.repoPath, "fetch", repo.workDir, repo.tip+":refs/heads/main")
				actor := nostr.Generate().Hex()
				patches := proposalEvents(t, repo, addr, actor)
				fake := newReflectorFakeGitea()
				server := httptest.NewServer(fake)
				defer server.Close()
				_, deliver := proposalMode(t, parity, st, repo, server.URL, m)
				send := func(ev *nostr.Event) {
					t.Helper()
					if err := deliver(ev); err != nil {
						t.Fatal(err)
					}
				}
				if outOfOrder {
					send(patches[2])
					send(patches[1])
					row, err := st.GetProposalPatch(ctx, addr, patches[2].ID.Hex())
					if err != nil || row.RootID != "" || row.ParentID != patches[1].ID.Hex() {
						t.Fatalf("waiting patch %+v: %v", row, err)
					}
					if len(fake.pulls) != 0 {
						t.Fatal("a reply opened a PR before its root")
					}
				} else {
					send(patches[0])
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				st = open()
				_, deliver = proposalMode(t, parity, st, repo, server.URL, m)
				if outOfOrder {
					send(patches[0])
				} else {
					send(patches[1])
					send(patches[2])
				}
				want := "root\nfeature\nseries step 3\n"
				before := checkProposalHead(t, st, repo, addr, patches[0], patches[2], want)
				if before.HeadSHA == tagValue(patches[2].Tags, "commit") {
					t.Fatal("fixture did not exercise SHA divergence")
				}
				if got := strings.TrimSpace(reflectorGitOutput(t, "", "--git-dir", repo.repoPath, "rev-list", "--count", repo.tip+".."+before.HeadSHA)); got != "3" {
					t.Fatalf("applied %s commits", got)
				}
				send(patches[2])
				send(patches[0])
				send(patches[1])
				after := checkProposalHead(t, st, repo, addr, patches[0], patches[2], want)
				if before != after || len(fake.pulls) != 1 {
					t.Fatalf("replay changed proposal: %+v -> %+v; PRs: %d", before, after, len(fake.pulls))
				}
				echo, err := st.GetReflectedEvent(ctx, patches[2].ID.Hex())
				if err != nil || echo.EchoFingerprint != echofp.PRUpdate(before.HeadSHA) {
					t.Fatalf("missing update echo: %+v, %v", echo, err)
				}

				// Revision patches apply to main, replacing the old series rather
				// than appending to its tip.
				reflectorGit(t, repo.workDir, "reset", "--hard", repo.tip)
				content, _ := patchFixture(t, repo.workDir, "README.md", "root\nfeature\nreplacement\n")
				foreign := nostr.Generate().Hex()
				revisionTags := nostr.Tags{{"a", addr}, {"t", "root-revision"}, {"e", patches[0].ID.Hex(), "", "reply"}}
				foreignPatch := signedEvent(t, foreign, nostr.KindPatch, nostr.Tags{{"a", addr}, {"e", patches[2].ID.Hex(), "", "reply"}}, content)
				foreignRevision := signedEvent(t, foreign, nostr.KindPatch, revisionTags, content)
				send(foreignPatch)
				send(foreignRevision)
				send(signedEvent(t, foreign, nostr.KindGitPullRequestUpdate, nostr.Tags{{"a", addr}, {"e", patches[0].ID.Hex(), "", "root"}, {"c", repo.tip}, {"clone", repo.workDir}}, ""))
				checkProposalHead(t, st, repo, addr, patches[0], patches[2], want)
				for _, ev := range []*nostr.Event{foreignPatch, foreignRevision} {
					row, err := st.GetProposalPatch(ctx, addr, ev.ID.Hex())
					if err != nil || row.RootID != "-" {
						t.Fatalf("foreign patch not discarded: %+v %v", row, err)
					}
				}
				revision := signedEvent(t, actor, nostr.KindPatch, revisionTags, content)
				send(revision)
				revised := checkProposalHead(t, st, repo, addr, patches[0], revision, "root\nfeature\nreplacement\n")
				if before.PRNumber != revised.PRNumber || before.Branch != revised.Branch || len(fake.pulls) != 1 {
					t.Fatal("revision created a different PR")
				}
				send(patches[2])
				send(revision)
				checkProposalHead(t, st, repo, addr, patches[0], revision, "root\nfeature\nreplacement\n")
			})
		}
	}
}

func TestProposalStagingFailureAndOperatorRetry(t *testing.T) {
	for _, parity := range []bool{false, true} {
		t.Run(fmt.Sprintf("parity=%v", parity), func(t *testing.T) {
			ctx := context.Background()
			st, m, addr := newReflectorTestStore(t)
			repo := setupReflectorGitRepo(t)
			fake := newReflectorFakeGitea()
			fail := true
			sawStaging := false
			var ev *nostr.Event
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/pulls") {
					if fail {
						sawStaging = bareRefExists(req.Context(), repo.repoPath, "refs/grasp/proposals/"+ev.ID.Hex())
						http.Error(w, "unavailable", http.StatusServiceUnavailable)
						return
					}
				}
				fake.ServeHTTP(w, req)
			}))
			defer server.Close()
			r, deliver := proposalMode(t, parity, st, repo, server.URL, m)
			content := reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout")
			ev = signedEvent(t, nostr.Generate().Hex(), nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root"}}, content)
			// Old installations can have marked a failed single-event patch processed.
			if err := st.MarkEventProcessed(ctx, ev.ID.Hex(), ev.PubKey.Hex(), int(ev.Kind)); err != nil {
				t.Fatal(err)
			}
			if err := deliver(ev); err == nil || !sawStaging {
				t.Fatalf("did not fail after staging: err=%v staged=%v", err, sawStaging)
			}
			p, err := st.GetProposal(ctx, addr, ev.ID.Hex())
			if err != nil || p.PRNumber != 0 || p.PendingID != ev.ID.Hex() || p.PendingSHA == "" {
				t.Fatalf("failed state %+v: %v", p, err)
			}
			for _, ref := range []string{"refs/grasp/proposals/" + ev.ID.Hex(), "refs/nostr/" + ev.ID.Hex(), "refs/heads/" + p.Branch} {
				if bareRefExists(ctx, repo.repoPath, ref) {
					t.Fatalf("orphan ref %s", ref)
				}
			}
			fail = false
			result, err := r.RetryProposal(ctx, ev, "operator", nil)
			if err != nil || result.Status != "applied" || result.PRNumber != 1 || result.HeadSHA != p.PendingSHA {
				t.Fatalf("retry %+v: %v", result, err)
			}
			if _, err := r.RetryProposal(ctx, ev, "operator", nil); err != nil || len(fake.pulls) != 1 {
				t.Fatalf("successful retry replay: %v, %d PRs", err, len(fake.pulls))
			}
			ref, err := st.GetReflectedEvent(ctx, ev.ID.Hex())
			if err != nil || ref.GiteaIndex != 1 {
				t.Fatalf("missing reflection %+v: %v", ref, err)
			}
		})
	}
}

func TestProposalCreateResponseLostRecoversExactPull(t *testing.T) {
	ctx := context.Background()
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	var first struct{ Head, Base, Title, Body string }
	var posts int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.Method + " " + req.URL.Path {
		case "POST /api/v1/repos/org1/repo1/pulls":
			posts++
			if posts == 1 {
				if err := json.NewDecoder(req.Body).Decode(&first); err != nil {
					t.Error(err)
				}
				http.Error(w, "response lost", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"message": "pull request already exists for these targets [id: 4, issue_id: 1, head_repo_id: 42, base_repo_id: 42]"})
		case "GET /api/v1/repos/org1/repo1/pulls/1":
			_ = json.NewEncoder(w).Encode(map[string]any{"number": 1, "body": first.Body, "head": map[string]any{"repo_id": 42, "label": first.Head}, "base": map[string]any{"repo_id": 42, "ref": first.Base}})
		default:
			http.NotFound(w, req)
		}
	}))
	defer server.Close()
	_, deliver := proposalMode(t, false, st, repo, server.URL, m)
	ev := signedEvent(t, nostr.Generate().Hex(), nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root"}}, reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout"))
	if err := deliver(ev); err == nil {
		t.Fatal("expected ambiguous create failure")
	}
	if err := deliver(ev); err != nil {
		t.Fatal(err)
	}
	p, err := st.GetProposal(ctx, addr, ev.ID.Hex())
	if err != nil || p.PRNumber != 1 || posts != 2 {
		t.Fatalf("failed to recover exact PR: %+v %v (posts=%d)", p, err, posts)
	}
}

func TestProposalCoverLetterWaitsForFirstPatch(t *testing.T) {
	ctx := context.Background()
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	server := httptest.NewServer(fake)
	defer server.Close()
	_, deliver := proposalMode(t, false, st, repo, server.URL, m)
	signer := nostr.Generate().Hex()
	cover := signedEvent(t, signer, nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root"}}, "From "+repo.tip+" Mon Sep 17 00:00:00 2001\nSubject: [PATCH 0/1] My series\n\nOverview\n")
	patch := signedEvent(t, signer, nostr.KindPatch, nostr.Tags{{"a", addr}, {"e", cover.ID.Hex(), "", "reply"}}, reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout"))
	if err := deliver(cover); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetReflectedEvent(ctx, cover.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cover prematurely created pull: %v", err)
	}
	if err := deliver(patch); err != nil {
		t.Fatal(err)
	}
	if ref, err := st.GetThreadRootByEventID(ctx, cover.ID.Hex()); err != nil || ref.GiteaIndex != 1 {
		t.Fatalf("missing cover root: %+v %v", ref, err)
	}
}

func TestProposalParityRecheckCleansStaging(t *testing.T) {
	ctx := context.Background()
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	server := httptest.NewServer(fake)
	defer server.Close()
	r, deliver := proposalMode(t, true, st, repo, server.URL, m)
	ev := signedEvent(t, nostr.Generate().Hex(), nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root"}}, reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout"))
	stage := "refs/grasp/proposals/" + ev.ID.Hex()
	fence := errors.New("placement changed")
	stale := true
	r.SetParityGitGate(func(_ context.Context, _ nostr.Event, _ store.Mapping, apply func(func() error) error) (bool, error) {
		err := apply(func() error {
			if stale && bareRefExists(ctx, repo.repoPath, stage) {
				return fence
			}
			return nil
		})
		return err == nil, err
	})
	if err := deliver(ev); !errors.Is(err, fence) {
		t.Fatalf("lost placement recheck: %v", err)
	}
	if bareRefExists(ctx, repo.repoPath, stage) || len(fake.pulls) != 0 {
		t.Fatal("fenced operation left a staging ref or PR")
	}
	stale = false
	if err := deliver(ev); err != nil {
		t.Fatal(err)
	}
	if len(fake.pulls) != 1 {
		t.Fatal("fenced proposal did not recover")
	}
}

func TestProposalRevisionAndReplyArriveBeforeOriginal(t *testing.T) {
	ctx := context.Background()
	st, m, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	fake := newReflectorFakeGitea()
	server := httptest.NewServer(fake)
	defer server.Close()
	_, deliver := proposalMode(t, true, st, repo, server.URL, m)
	signer := nostr.Generate().Hex()
	root := signedEvent(t, signer, nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root"}}, reflectorGitOutput(t, repo.workDir, "format-patch", "-1", "--stdout"))
	reflectorGit(t, repo.workDir, "reset", "--hard", repo.base)
	revised, _ := patchFixture(t, repo.workDir, "README.md", "root\nrevision\n")
	revision := signedEvent(t, signer, nostr.KindPatch, nostr.Tags{{"a", addr}, {"t", "root-revision"}, {"e", root.ID.Hex(), "", "reply"}}, revised)
	revisedReply, _ := patchFixture(t, repo.workDir, "README.md", "root\nrevision\nrevision reply\n")
	reply := signedEvent(t, signer, nostr.KindPatch, nostr.Tags{{"a", addr}, {"e", root.ID.Hex(), "", "root"}, {"e", revision.ID.Hex(), "", "reply"}}, revisedReply)
	for _, ev := range []*nostr.Event{reply, revision, root} {
		if err := deliver(ev); err != nil {
			t.Fatal(err)
		}
	}
	p := checkProposalHead(t, st, repo, addr, root, reply, "root\nrevision\nrevision reply\n")
	if p.RevisionID != revision.ID.Hex() || len(fake.pulls) != 1 {
		t.Fatalf("wrong PR after out-of-order revision: %+v", p)
	}
	if _, err := st.GetProposalPatch(ctx, addr, revision.ID.Hex()); err != nil {
		t.Fatal(err)
	}
}
