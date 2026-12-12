//go:build full

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestLifecycleSignedParkingDeniesNativeAndIndirectDownloads(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	var hits atomic.Int64
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1); w.WriteHeader(200) }))
	defer forge.Close()
	ledger, err := store.Open(filepath.Join(dir, "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "relay")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	key := nostr.SecretKey{31: 1}
	pk := key.Public()
	npub := nip19.EncodeNpub(pk)
	c := nostrauthz.RepositoryCoordinate{OwnerPubkey: pk.Hex(), RepoID: "repo"}
	seedGitHTTPProxyMapping(t, ctx, ledger, store.Mapping{Npub: npub, Pubkey: pk.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "physical", GiteaRepoID: 101, CloneURL: forge.URL})
	life, err := repolifecycle.New("wss://relay.example", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	admission := repoadmission.New(ledger, raw, func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		if in.Event.Kind == 30617 {
			return repoadmission.Decision{Coordinate: c, Disposition: "listed"}, nil
		}
		return repoadmission.Decision{}, nil
	}, nil, repoadmission.WithLifecycle(life, 90*24*time.Hour), repoadmission.WithLifecycleArchive(func(context.Context, store.LifecycleHeldRecord) error { return nil }))
	publish := func(event nostr.Event) {
		t.Helper()
		if err := event.Sign(key); err != nil {
			t.Fatal(err)
		}
		if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: event}); err != nil || !accepted {
			t.Fatalf("publish kind %d: %v %v", event.Kind, accepted, err)
		}
	}
	cfg := config.Config{GiteaURL: forge.URL, FullProxyEnabled: true, ParityConfig: config.ParityConfig{GRASPLifecycleEnabled: true}}
	srv := newGitProxyTestServer(t, cfg, ledger, publicRepo(101))
	request := func(method, path string, want int) {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != want {
			t.Errorf("%s %s: %d != %d", method, path, rec.Code, want)
		}
	}
	publish(nostr.Event{Kind: 30617, CreatedAt: 1, Tags: nostr.Tags{{"d", "repo"}}})
	request("GET", "/tenant/physical/raw/branch/main/file", 200)
	// Even a visible repository path does not prove which repository owns a
	// legacy attachment UUID. Reject both aliases before touching the forge.
	request("GET", "/tenant/physical/attachments/0123", 404)
	request("GET", "/tenant/physical/releases/attachments/0123", 404)
	request("GET", "/tenant/physical/releases/download/v1/file", 200)
	publish(nostr.Event{Kind: 5, CreatedAt: 2, Tags: nostr.Tags{{"a", c.String()}}})
	for _, path := range []string{"/" + npub + "/repo.git/info/refs?service=git-upload-pack", "/tenant/physical.git/info/refs?service=git-upload-pack", "/tenant/physical.wiki.git/info/refs?service=git-upload-pack", "/tenant/physical.git/info/lfs/objects/oid", "/tenant/physical", "/tenant/physical/raw/branch/main/file", "/tenant/physical/archive/main.zip", "/tenant/physical/releases/download/v1/file", "/api/v1/repositories/101", "/api/v1/repos/tenant/physical/actions/artifacts/3/zip/raw", "/attachments/0123", "/repo-avatars/hash", "/-/actions/artifacts/3/4/sig/raw", "/api/actions_pipeline/_apis/pipelines/workflows/1/artifacts/2/download", "/api/packages/tenant/generic/name/version/file"} {
		request("GET", path, 404)
	}
	if hits.Load() != 2 {
		t.Fatalf("unbound or parked request reached Gitea: %d total hits", hits.Load())
	}
}
