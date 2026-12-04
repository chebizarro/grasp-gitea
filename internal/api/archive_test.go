package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestArchiveHookRequiresMappedPhysicalRepository(t *testing.T) {
	db := openGitHTTPProxyTestStore(t)
	key := [32]byte{31: 9}
	event := nostr.Event{Kind: 30617}
	if err := event.Sign(key); err != nil {
		t.Fatal(err)
	}
	pubkey, npub := event.PubKey.Hex(), nip19.EncodeNpub(event.PubKey)
	cfg := config.Config{AdminAPIToken: "fixture", ParityConfig: config.ParityConfig{GRASP05Enabled: true}}
	path := func(owner, repo string) string {
		return "/repository-state/push-access?" + url.Values{"pubkey": {pubkey}, "repo_id": {"signed"}, "owner": {owner}, "repo": {repo}}.Encode()
	}
	check := func(cfg config.Config, owner, repo string, status int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, path(owner, repo), nil)
		r.Header.Set("Authorization", "Bearer fixture")
		New(cfg, nil, nil, db, nil).Handler().ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s/%s status %d want %d: %s", owner, repo, w.Code, status, w.Body.String())
		}
	}
	check(cfg, "owner", "physical", 403)
	seedGitHTTPProxyMapping(t, t.Context(), db, store.Mapping{Npub: npub, Pubkey: pubkey, RepoID: "signed", Owner: "owner", RepoName: "physical", GiteaRepoID: 4})
	check(cfg, "other", "physical", 403)
	check(cfg, "owner", "signed", 403)
	check(cfg, "owner", "physical", 204) // Known legacy mapping, no lifecycle row.
	cfg.GRASP05Enabled = false
	check(cfg, "owner", "physical", 404)
}
