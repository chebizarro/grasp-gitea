//go:build full

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestParityHookBindsHeldAndAcceptedMaintainerStateToOwnerCoordinate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	const id = "shared"
	const token = "hook-test-token"
	const heldRef = "refs/heads/held-push"
	const activeRef = "refs/heads/active-push"
	dir := t.TempDir()
	git := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	ledger, err := store.Open(filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	source := filepath.Join(dir, "source")
	git(t, "init", "-q", source)
	commit := func(message string) string {
		git(t, "-C", source, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-qm", message)
		return git(t, "-C", source, "rev-parse", "HEAD")
	}
	commit("hosted repository seed")
	owners := [2]nostr.SecretKey{{31: 1}, {31: 2}}
	maintainer := nostr.SecretKey{31: 3}
	var mappings [2]store.Mapping
	var coords [2]string
	var paths [2]string
	for i, org := range []string{"tenant-a", "tenant-b"} {
		pk := owners[i].Public()
		mappings[i] = store.Mapping{Npub: nip19.EncodeNpub(pk), Pubkey: pk.Hex(), RepoID: id, Owner: org, RepoName: id, GiteaRepoID: int64(i + 1), HookInstalled: true}
		coords[i] = (nostrauthz.RepositoryCoordinate{OwnerPubkey: pk.Hex(), RepoID: id}).String()
		paths[i] = filepath.Join(dir, org, id+".git")
		git(t, "clone", "-q", "--bare", source, paths[i])
		if err := ledger.UpsertMapping(ctx, mappings[i]); err != nil {
			t.Fatal(err)
		}
	}

	var admission *repoadmission.Service
	lookup := func(ctx context.Context, id string) ([]nostr.Event, error) {
		var anns []nostr.Event
		for ev := range admission.PolicyQuery(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Tags: nostr.TagMap{"d": {id}}}, 500) {
			anns = append(anns, ev)
		}
		return anns, nil
	}
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}, RepositoriesDir: dir, Ledger: ledger,
		ResolveState: makeStateEventResolver(ledger, lookup, "", true), Listed: func(nostr.Event) bool { return true }}
	admission = repoadmission.New(ledger, raw, rules.Evaluate, nil, repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stage")))
	relay := khatru.NewRelay()
	wireEmbeddedAdmission(ctx, relay, admission, "ws://test.example")
	var relayRequests atomic.Int64
	legacy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		relayRequests.Add(1)
		relay.ServeHTTP(w, r)
	}))
	defer legacy.Close()
	relayURL := "ws" + strings.TrimPrefix(legacy.URL, "http")
	add := func(key nostr.SecretKey, kind nostr.Kind, held bool, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: nostr.Now(), Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		if skip, err := relay.AddEvent(ctx, ev); err != nil || skip != held {
			t.Fatalf("add kind %d: skip broadcast=%v, want %v, err=%v", kind, skip, held, err)
		}
		return ev
	}
	for i, owner := range owners {
		add(owner, nostr.KindRepositoryAnnouncement, false, nostr.Tag{"d", id}, nostr.Tag{"maintainers", maintainer.Public().Hex()},
			nostr.Tag{"clone", "https://bridge.example/" + mappings[i].Npub + "/" + id + ".git"}, nostr.Tag{"relays", "wss://bridge.example"})
	}
	anns, err := lookup(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, coord := range coords {
		if ok, err := nostrauthz.NewResolver(anns).IsAuthorized(maintainer.Public().Hex(), coord); err != nil || !ok {
			t.Fatalf("fixture maintainer lacks authority at %s: %v, %v", coord, ok, err)
		}
	}
	oid := commit("signed update not yet present at either placement")
	state := add(maintainer, nostr.KindRepositoryState, true,
		nostr.Tag{"d", id}, nostr.Tag{"a", coords[0]}, nostr.Tag{heldRef, oid}, nostr.Tag{activeRef, oid})

	server := api.New(config.Config{AdminAPIToken: token}, nil, nil, ledger, nil)
	server.SetStateProposal(admission.GitPushState)
	proof := httptest.NewServer(server.GitHookHandler())
	defer proof.Close()
	tokenPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", tokenPath)
	t.Setenv("GRASP_HOOK_STATE_URL", proof.URL)
	t.Setenv("GRASP_GIT_HOOK_SOCKET", "")
	hookPath := filepath.Join(dir, "grasp-pre-receive")
	build := exec.CommandContext(ctx, "go", "build", "-o", hookPath, "../grasp-pre-receive")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hook: %v %s", err, out)
	}
	installer := hooks.NewInstaller(dir, hookPath, relayURL)
	installer.SetHeldPRLookup(true)
	for _, m := range mappings {
		if err := installer.InstallAt(m.Owner, m.RepoName, m.Npub, id); err != nil {
			t.Fatal(err)
		}
	}
	pushBoth := func(t *testing.T, phase, ref string) {
		t.Helper()
		row, err := ledger.Admission(ctx, state.ID.Hex())
		if err != nil || row.Coordinate != coords[0] || row.Phase != phase {
			t.Fatalf("state not %s at A: %+v, %v", phase, row, err)
		}
		before := relayRequests.Load()
		out, err := exec.CommandContext(ctx, "git", "-C", source, "push", paths[1], oid+":"+ref).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "no authorized repository state at this coordinate") {
			t.Fatalf("B did not reject A's %s state: %v %s", phase, err, out)
		}
		if got := git(t, "--git-dir", paths[1], "for-each-ref", "--format=%(refname)", ref); got != "" {
			t.Fatalf("B installed rejected ref %s", got)
		}
		git(t, "-C", source, "push", paths[0], oid+":"+ref)
		if got := git(t, "--git-dir", paths[0], "rev-parse", ref); got != oid {
			t.Fatalf("A installed %s, want %s", got, oid)
		}
		if got := relayRequests.Load() - before; got != 0 {
			t.Fatalf("parity hook consulted signer/identifier relay fallback %d time(s)", got)
		}
	}
	t.Run("held", func(t *testing.T) { pushBoth(t, "held", heldRef) })
	if err := admission.PromoteGitDemand(ctx, state.ID.Hex()); err != nil {
		t.Fatal(err)
	}
	t.Run("accepted", func(t *testing.T) {
		// Positive control: the old relay selector would use A's accepted
		// state for B, even though actual parity pushes must not.
		selected, parsed, _, err := nostrstate.FetchLatestRepositoryStateForRepo(ctx, relayURL, mappings[1].Pubkey, id)
		if err != nil || selected.ID != state.ID || parsed.Branches[strings.TrimPrefix(activeRef, "refs/heads/")] != oid {
			t.Fatalf("legacy selection does not expose the cross-coordinate case: %v, %v, %v", selected, parsed, err)
		}
		pushBoth(t, "active", activeRef)
	})
}
