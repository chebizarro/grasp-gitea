//go:build full

package proactivesync

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestGRASP05ServiceOnlyArchiveDoesNotHydrateFromUnapprovedClone(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	fixtureGit(t, dir, "init", "-b", "main", source)
	fixtureGit(t, source, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "unapproved object")
	fixtureGit(t, dir, "clone", "--bare", source, "fallback.git")
	var approvedHits, fallbackHits atomic.Int64
	approved := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { approvedHits.Add(1); http.NotFound(w, r) }))
	defer approved.Close()
	git := &cgi.Handler{Path: filepath.Join(fixtureGit(t, dir, "--exec-path"), "git-http-backend"), Dir: dir, Env: []string{"GIT_PROJECT_ROOT=" + dir, "GIT_HTTP_EXPORT_ALL=1"}, InheritEnv: []string{"PATH"}}
	fallback := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fallbackHits.Add(1); git.ServeHTTP(w, r) }))
	defer fallback.Close()
	db, err := store.Open(filepath.Join(dir, "ledger.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	now := time.Now()
	clock := func() time.Time { return now }
	key := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now)
	approvedClone := strings.Replace(approved.URL, "127.0.0.1", "localhost", 1) + "/" + nip19.EncodeNpub(key.PubKey) + "/repo.git"
	ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", approvedClone, fallback.URL + "/fallback.git"})
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true, GRASP05Enabled: true, GRASPArchiveServices: []string{"localhost"}}, Ledger: db, RepositoriesDir: dir}
	admission := repoadmission.New(db, lm, rules.Evaluate, nil, repoadmission.WithClock(clock), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stages")))
	h := NewHydrator(New(dir, nil, nil), admission, db, time.Hour)
	h.now = clock
	h.git.budget.now = clock
	transport := approved.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "127.0.0.1" // Fixture certificate is for the loopback address.
	defer transport.CloseIdleConnections()
	h.git.client = &http.Client{Transport: transport}
	provisioned := false
	h.SetAnnouncementProvisioner(func(context.Context, *nostr.Event, string) error { provisioned = true; return nil })
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ann, Origin: repoadmission.Sync}); ok || err != nil {
		t.Fatalf("archive hold: %v %v", ok, err)
	}
	jobs, err := db.HydrationQueue(ctx, 1)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("queue: %+v %v", jobs, err)
	}
	now = now.Add(time.Second)
	h.process(ctx, jobs[0])
	if provisioned || fallbackHits.Load() != 0 || approvedHits.Load() == 0 {
		t.Fatalf("unproved source bypass: provisioned=%v approved requests=%d fallback requests=%d", provisioned, approvedHits.Load(), fallbackHits.Load())
	}
}
