package provisioner

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestPrivateArchiveCreationAndTransitionKeepBothFlags(t *testing.T) {
	var exists, private, archived atomic.Bool
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/orgs/org/repos":
			var spec struct{ Private bool }
			_ = json.NewDecoder(r.Body).Decode(&spec)
			private.Store(spec.Private)
			exists.Store(true)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/org/repo":
			if !exists.Load() {
				w.WriteHeader(404)
				return
			}
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/repos/org/repo":
			var fields map[string]bool
			_ = json.NewDecoder(r.Body).Decode(&fields)
			if p, ok := fields["private"]; ok {
				private.Store(p)
			}
			if a, ok := fields["archived"]; ok {
				archived.Store(a)
			}
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/repos/org/repo/collaborators/git-backend":
			w.WriteHeader(204)
			return
		default:
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "name": "repo", "private": private.Load(), "archived": archived.Load()})
	}))
	defer forge.Close()
	cfg := config.Config{DBPath: filepath.Join(t.TempDir(), "archive.sqlite"), GitBackendUser: "git-backend", GitBackendPassword: "test", ParityConfig: config.ParityConfig{GRASP05Enabled: true, GRASPArchiveReadOnly: true, GRASP08Enabled: true}}
	db, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := t.Context()
	p := New(cfg, db, db, nil, gitea.NewClient(forge.URL, "admin-test"), nil, nil, nil)
	pk := nostr.Generate().Public()
	coord := "30617:" + pk.Hex() + ":repo"
	repo, err := p.createParityRepository(ctx, "org", "repo", coord)
	if err != nil || !repo.Private {
		t.Fatalf("initial archive creation was not private: %+v %v", repo, err)
	}
	if err := db.UpsertMapping(ctx, store.Mapping{Owner: "org", RepoName: "repo", RepoID: "repo", Npub: nip19.EncodeNpub(pk), Pubkey: pk.Hex(), GiteaRepoID: 7, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyArchiveTransition(ctx, store.AdmissionRecord{Coordinate: coord, Disposition: "archive"}); err != nil {
		t.Fatal(err)
	}
	if !private.Load() || !archived.Load() {
		t.Fatal("private archive did not retain both flags")
	}
}
