//go:build full

package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fiatjaf.com/nostr/khatru"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestArchiveBootRefreshContinuesPastIncompleteMapping(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, m := range []store.Mapping{{Npub: "npub-owner", Pubkey: "owner", RepoID: "a", Owner: "owner", RepoName: "absent", GiteaRepoID: 1}, {Npub: "npub-owner", Pubkey: "owner", RepoID: "z", Owner: "owner", RepoName: "healthy", GiteaRepoID: 2, HookInstalled: true}} {
		if err := db.UpsertMapping(t.Context(), m); err != nil {
			t.Fatal(err)
		}
	}
	gitDir := filepath.Join(dir, "owner", "healthy.git")
	if out, err := exec.Command("git", "init", "--bare", gitDir).CombinedOutput(); err != nil {
		t.Fatalf("init: %v %s", err, out)
	}
	i := hooks.NewInstaller(dir, "/bin/true", "ws://relay.example")
	i.SetArchiveAccess(true)
	if err := refreshArchiveHooks(t.Context(), true, db, i); !errors.Is(err, errArchiveHooksIncomplete) {
		t.Fatalf("expected nonfatal report for incomplete mapping, got %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(gitDir, "hooks", "pre-receive"))
	if err != nil || !strings.Contains(string(raw), "GRASP_HOOK_ARCHIVE_ACCESS=1") {
		t.Fatalf("healthy repository was not refreshed: %v", err)
	}
}

func TestParityNIP11ProfilesAreIndependentlyEnabledAndReady(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for mask := 0; mask < 512; mask++ {
		cfg := config.Config{ArchiveMode: mask&32 != 0, ParityConfig: config.ParityConfig{GRASP02Enabled: mask&8 != 0, GRASP05Enabled: mask&16 != 0, GRASP03Enabled: mask&64 != 0}}
		r := &profileRegistry{}
		if cfg.GRASP02Enabled {
			prov := provisioner.New(cfg, db, db, nil, nil, nil, nil, nil)
			a := repoadmission.New(db, nil, nil, nil)
			_ = newParityHydrator(cfg, proactivesync.New(dir, db, nil), a, db, prov, r)
		}
		r.relayReady(mask&1 != 0, mask&2 != 0)
		r.git.Store(mask&4 != 0)
		r.mailbox.Store(mask&128 != 0)
		// An unwired archive must not be advertised even with its flag on.
		if mask&256 == 0 {
			r.archive.Store(false)
		}
		w := httptest.NewRecorder()
		writeGRASPNIP11(w, khatru.NewRelay(), cfg, nil, r)
		var doc struct {
			Profiles []string `json:"supported_grasps"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		want := []string{"GRASP-01"}
		if mask&15 == 15 {
			want = append(want, "GRASP-02")
			if mask&(64|128) == (64 | 128) {
				want = append(want, "GRASP-03")
			}
			if mask&(16|256) == (16 | 256) {
				want = append(want, "GRASP-05")
			}
		}
		if !slices.Equal(doc.Profiles, want) {
			t.Fatalf("configuration/readiness mask %d advertised %v, want %v", mask, doc.Profiles, want)
		}
	}
}
