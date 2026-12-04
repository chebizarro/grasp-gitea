//go:build full

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestGRASP05EmbeddedStartupWiresGiteaArchiveTransition(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	repoDir := filepath.Join(dir, "org", "repo.git")
	if err := os.MkdirAll(filepath.Dir(repoDir), 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	work := filepath.Join(dir, "work")
	git("init", "-b", "main", work)
	git("-C", work, "-c", "user.email=fixture@example.invalid", "-c", "user.name=Fixture", "commit", "--allow-empty", "-m", "ready")
	git("clone", "--bare", work, repoDir)
	var archived, refuseArchive atomic.Bool
	refuseArchive.Store(true)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/repos/org/repo" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9, "name": "repo", "archived": archived.Load()})
		case http.MethodPatch:
			var opts struct {
				Archived bool `json:"archived"`
			}
			if err := json.NewDecoder(r.Body).Decode(&opts); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if refuseArchive.Load() {
				http.Error(w, "native archive unavailable", 503)
				return
			}
			archived.Store(opts.Archived)
			w.WriteHeader(204)
		default:
			w.WriteHeader(405)
		}
	}))
	defer backend.Close()
	cfg := config.Config{DBPath: filepath.Join(dir, "ledger.sqlite"), EmbeddedRelayDB: filepath.Join(dir, "lmdb"), EmbeddedRelay: true, GiteaRepositoriesDir: dir, GiteaURL: backend.URL, FullProxyEnabled: true, ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASP05Enabled: true, GRASPArchiveReadOnly: true, GRASPArchiveWhitelist: []string{"repo"}, GRASPArchiveMaxRepos: 2, GRASPArchiveMaxBytes: 8 << 20}}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ev := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", "repo"}, {"clone", "https://remote.invalid/repo.git"}}}
	if err := ev.Sign([32]byte{31: 8}); err != nil {
		t.Fatal(err)
	}
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(ev.PubKey), Pubkey: ev.PubKey.Hex(), RepoID: "repo", Owner: "org", RepoName: "repo", GiteaRepoID: 9, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	policies := policy.New(cfg)
	provision := provisioner.New(cfg, db, db, nil, gitea.NewClient(backend.URL, "fixture"), nil, nil, logger)
	if err := provision.ConfigureArchiveBudget(ctx); err != nil {
		t.Fatal(err)
	}
	_, _, stop, admission, err := startEmbeddedRelay(ctx, cfg, policies, logger, provision, &profileRegistry{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stop(shutdown); err != nil {
			t.Error(err)
		}
	}()
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Sync}); ok || err == nil {
		t.Fatalf("archive admitted without native flag: %v %v", ok, err)
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatalf("unavailable repository prevented admission recovery: %v", err)
	}
	if _, visible, err := admission.Visible(ctx, ev); err != nil || visible {
		t.Fatalf("deferred archive visible: %v %v", visible, err)
	}
	refuseArchive.Store(false)
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := admission.Visible(ctx, ev); err != nil || !visible {
		t.Fatalf("archive not finalized by wired native transition: %v %v", visible, err)
	}
	if !archived.Load() {
		t.Fatal("embedded startup did not wire the Gitea archive boundary")
	}
}
