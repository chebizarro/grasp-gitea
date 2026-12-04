//go:build full

package proactivesync

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestLifecyclePendingCloneReturnsNotFound(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	backend := &lmdb.LMDBBackend{Path: filepath.Join(dir, "relay")}
	if err := backend.Init(); err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	life, err := repolifecycle.New("wss://relay.example", false, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	bare := filepath.Join(dir, "listed.git")
	fixtureGit(t, dir, "init", "--bare", bare)
	tree := fixtureGit(t, bare, "mktree")
	base := fixtureGit(t, bare, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree, "-m", "base")
	fixtureGit(t, bare, "update-ref", "refs/heads/main", base)
	policy := func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		ev := in.Event
		if ev.Kind != nostr.KindRepositoryAnnouncement {
			return repoadmission.Decision{}, nil
		}
		c := nostrauthz.RepositoryCoordinate{OwnerPubkey: ev.PubKey.Hex(), RepoID: ev.Tags.GetD()}
		d := repoadmission.Decision{Coordinate: c, Disposition: "listed"}
		if c.RepoID == "listed" {
			d.RepoPath = bare
		}
		return d, nil
	}
	admission := repoadmission.New(db, backend, policy, nil, repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stage")), repoadmission.WithLifecycle(life, time.Hour), repoadmission.WithLifecycleArchive(func(ctx context.Context, r store.LifecycleHeldRecord) error {
		return repolifecycle.WriteArchive(ctx, dir, r.ArchivePath, bare)
	}))
	syncer := New(dir, nil, nil)
	h := NewHydrator(syncer, admission, db, time.Hour)
	httpServer := api.New(config.Config{}, nil, nil, db, syncer.logger)
	httpServer.SetPendingGit(h.ServePendingGit)
	status := func(owner nostr.PubKey, id string, want int) {
		t.Helper()
		resp := httptest.NewRecorder()
		httpServer.Handler().ServeHTTP(resp, httptest.NewRequest(http.MethodGet, "/"+nip19.EncodeNpub(owner)+"/"+id+".git/info/refs?service=git-upload-pack", nil))
		if resp.Code != want {
			t.Fatalf("%s: HTTP %d, want %d (%s)", id, resp.Code, want, resp.Body)
		}
	}
	now := time.Now().Add(-time.Minute)
	for _, tc := range []struct {
		id     string
		listed bool
	}{{"pending", false}, {"listed", true}} {
		ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now, nostr.Tag{"d", tc.id}, nostr.Tag{"relays", "wss://relay.example"}, nostr.Tag{"clone", "https://git.example/" + tc.id + ".git"})
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ann}); err != nil || ok != tc.listed {
			t.Fatalf("initial %s: %v %v", tc.id, ok, err)
		}
		if !tc.listed {
			status(ann.PubKey, tc.id, http.StatusOK)
		}
		del := hydrationEvent(t, repolifecycle.KindDeletion, now.Add(time.Second), nostr.Tag{"e", ann.ID.Hex()})
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: del}); !ok || err != nil {
			t.Fatalf("delete %s: %v %v", tc.id, ok, err)
		}
		c := nostrauthz.RepositoryCoordinate{OwnerPubkey: ann.PubKey.Hex(), RepoID: tc.id}
		if tc.listed {
			if parked, err := db.IsCoordinateParked(ctx, c.String()); !parked || err != nil {
				t.Fatalf("parked %s: %v %v", tc.id, parked, err)
			}
		}
		status(ann.PubKey, tc.id, http.StatusNotFound)
	}
}
