package provisioner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// seedExistingRepo puts a repository into the fake Gitea as if an operator
// had created it by hand, with its bare repository on disk.
func seedExistingRepo(t *testing.T, state *testGiteaServer, reposDir string, repo testRepo) {
	t.Helper()
	state.mu.Lock()
	state.orgs[repo.Org] = true
	state.repos[repo.Org+"/"+repo.Name] = repo
	state.mu.Unlock()
	if err := os.MkdirAll(filepath.Join(reposDir, repo.Org, repo.Name+".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestAdoptExistingLinksRepositoryAndInstallsHook(t *testing.T) {
	svc, st, state, reposDir := newTestService(t)
	ctx := context.Background()
	seedExistingRepo(t, state, reposDir, testRepo{ID: 77, Org: "cascadia", Name: "cascadia-go"})

	ev := makeSignedAnnouncementEvent(t, "cascadia-go", "https://git.example.com/cascadia/cascadia-go.git")
	npub := nip19.EncodeNpub(ev.PubKey)

	hook := filepath.Join(reposDir, "cascadia", "cascadia-go.git", "hooks", "pre-receive")
	for attempt := 1; attempt <= 3; attempt++ {
		switch attempt {
		case 2: // a complete adoption is returned unchanged: nothing is reinstalled
			if err := os.Remove(hook); err != nil {
				t.Fatal(err)
			}
		case 3: // an adoption that stopped before the hook is finished
			if err := st.SetHookInstalled(ctx, npub, "cascadia-go", false); err != nil {
				t.Fatal(err)
			}
		}
		got, err := svc.AdoptExisting(ctx, npub, "cascadia-go", "cascadia", "cascadia-go")
		if err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		if _, statErr := os.Stat(hook); (statErr == nil) != (attempt != 2) {
			t.Fatalf("attempt %d: hook present = %v", attempt, statErr == nil)
		}
		if got.GiteaRepoID != 77 || got.Owner != "cascadia" || got.RepoName != "cascadia-go" || got.Pubkey != ev.PubKey.Hex() ||
			!got.HookInstalled || got.SourceEvent != adoptSourceEvent || got.CloneURL != "https://git.example.com/cascadia/cascadia-go.git" {
			t.Fatalf("attempt %d: mapping = %+v", attempt, got)
		}
	}
	if _, err := os.Stat(filepath.Join(reposDir, "cascadia", "cascadia-go.git", "hooks", "pre-receive")); err != nil {
		t.Fatalf("hook not installed: %v", err)
	}
	state.mu.Lock()
	repos := len(state.repos)
	state.mu.Unlock()
	if repos != 1 {
		t.Fatalf("adoption created a repository: %d in Gitea", repos)
	}

	// The owner's announcement now takes the linked path and reuses the repository.
	if err := svc.HandleAnnouncementEvent(ctx, ev, "ws://test-relay"); err != nil {
		t.Fatalf("announcement after adoption: %v", err)
	}
	after, err := st.GetMapping(ctx, npub, "cascadia-go")
	state.mu.Lock()
	repos = len(state.repos)
	state.mu.Unlock()
	if err != nil || after.GiteaRepoID != 77 || after.Owner != "cascadia" || !after.HookInstalled || repos != 1 {
		t.Fatalf("after announcement: %+v, %v, %d repositories", after, err, repos)
	}
}

func TestAdoptExistingRefusals(t *testing.T) {
	svc, st, state, reposDir := newTestService(t)
	ctx := context.Background()
	npub := nip19.EncodeNpub((nostr.SecretKey{31: 1}).Public())
	other := (nostr.SecretKey{31: 2}).Public()
	seedExistingRepo(t, state, reposDir, testRepo{ID: 10, Org: "cascadia", Name: "public"})
	seedExistingRepo(t, state, reposDir, testRepo{ID: 11, Org: "cascadia", Name: "private", Private: true})
	seedExistingRepo(t, state, reposDir, testRepo{ID: 12, Org: "cascadia", Name: "mirror", Mirror: true})
	seedExistingRepo(t, state, reposDir, testRepo{ID: 13, Org: "cascadia", Name: "archived", Archived: true})
	seedExistingRepo(t, state, reposDir, testRepo{ID: 14, Org: "cascadia", Name: "taken"})
	seedExistingRepo(t, state, reposDir, testRepo{ID: 15, Org: "cascadia", Name: "second"})
	if err := st.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(other), Pubkey: other.Hex(), RepoID: "theirs",
		Owner: "cascadia", RepoName: "taken", GiteaRepoID: 14, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, npub, repoID, owner, repo, want string }{
		{"bad npub", "npub1nope", "public", "cascadia", "public", "valid npub"},
		{"slash in name", npub, "public", "cascadia", "a/b", "repo must be"},
		{"dot segment", npub, "public", "..", "public", "owner must be"},
		{"escape in repo id", npub, "pub%2Flic", "cascadia", "public", "repo_id must be"},
		{"missing repository", npub, "absent", "cascadia", "absent", "look up Gitea repository"},
		{"private repository", npub, "private", "cascadia", "private", "not public"},
		{"mirror", npub, "mirror", "cascadia", "mirror", "archived or a mirror"},
		{"archived", npub, "archived", "cascadia", "archived", "archived or a mirror"},
		{"repository linked to another coordinate", npub, "taken", "cascadia", "taken", "already linked to"},
	} {
		if _, err := svc.AdoptExisting(ctx, tc.npub, tc.repoID, tc.owner, tc.repo); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", tc.name, err, tc.want)
		}
	}

	// One coordinate cannot be pointed at a second repository.
	if _, err := svc.AdoptExisting(ctx, npub, "public", "cascadia", "public"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AdoptExisting(ctx, npub, "public", "cascadia", "second"); err == nil || !strings.Contains(err.Error(), "already linked to Gitea repository cascadia/public") {
		t.Fatalf("relinking a coordinate: %v", err)
	}
	// Nothing refused above may have left a mapping or a hook behind.
	mappings, err := st.ListMappings(ctx)
	if err != nil || len(mappings) != 2 {
		t.Fatalf("mappings after refusals: %d, %v", len(mappings), err)
	}
	for _, name := range []string{"private", "mirror", "archived", "second"} {
		if _, err := os.Stat(filepath.Join(reposDir, "cascadia", name+".git", "hooks", "pre-receive")); !os.IsNotExist(err) {
			t.Errorf("%s: hook installed for a refused adoption", name)
		}
	}
}

func TestAdoptExistingGivesOneRepositoryToOneCoordinate(t *testing.T) {
	svc, st, state, reposDir := newTestService(t)
	ctx := context.Background()
	seedExistingRepo(t, state, reposDir, testRepo{ID: 42, Org: "cascadia", Name: "contested"})

	const claimants = 8
	errs := make(chan error, claimants)
	for i := 0; i < claimants; i++ {
		npub := nip19.EncodeNpub((nostr.SecretKey{31: byte(i + 1)}).Public())
		go func() {
			_, err := svc.AdoptExisting(ctx, npub, "contested", "cascadia", "contested")
			errs <- err
		}()
	}
	won := 0
	for i := 0; i < claimants; i++ {
		if err := <-errs; err == nil {
			won++
		} else if !strings.Contains(err.Error(), "already linked to") {
			t.Errorf("unexpected refusal: %v", err)
		}
	}
	mappings, err := st.ListMappings(ctx)
	if err != nil || won != 1 || len(mappings) != 1 || mappings[0].GiteaRepoID != 42 || !mappings[0].HookInstalled {
		t.Fatalf("winners=%d mappings=%+v err=%v", won, mappings, err)
	}
}

// An announcement that reaches the bridge before the operator's adoption makes
// it provision a repository of its own for the coordinate. The adoption must
// still be possible, and must cost nothing: the link moves, both repositories
// stay.
func TestAdoptExistingMovesALinkTheBridgeProvisionedItself(t *testing.T) {
	svc, st, state, reposDir := newTestService(t)
	ctx := context.Background()
	ev := makeSignedAnnouncementEvent(t, "cascadia-relay", "https://git.example.com/cascadia/cascadia-relay.git")
	npub := nip19.EncodeNpub(ev.PubKey)
	if err := svc.HandleAnnouncementEvent(ctx, ev, "ws://test-relay"); err != nil {
		t.Fatalf("announcement before adoption: %v", err)
	}
	provisioned, err := st.GetMapping(ctx, npub, "cascadia-relay")
	if err != nil || provisioned.Owner == "cascadia" {
		t.Fatalf("the announcement should have provisioned a repository of its own: %+v, %v", provisioned, err)
	}
	seedExistingRepo(t, state, reposDir, testRepo{ID: 23, Org: "cascadia", Name: "cascadia-relay"})

	if _, err := svc.AdoptExisting(ctx, npub, "cascadia-relay", "cascadia", "cascadia-relay"); err == nil || !strings.Contains(err.Error(), "already linked to Gitea repository") {
		t.Fatalf("an adoption that does not ask to move the link: %v", err)
	}
	got, err := svc.AdoptExistingMovingLink(ctx, npub, "cascadia-relay", "cascadia", "cascadia-relay")
	if err != nil {
		t.Fatal(err)
	}
	if got.GiteaRepoID != 23 || got.Owner != "cascadia" || got.RepoName != "cascadia-relay" || !got.HookInstalled || got.SourceEvent != adoptSourceEvent {
		t.Fatalf("mapping after the move = %+v", got)
	}
	if _, err := os.Stat(filepath.Join(reposDir, "cascadia", "cascadia-relay.git", "hooks", "pre-receive")); err != nil {
		t.Fatalf("hook not installed in the adopted repository: %v", err)
	}
	state.mu.Lock()
	_, kept := state.repos[provisioned.Owner+"/"+provisioned.RepoName]
	state.mu.Unlock()
	if !kept {
		t.Fatal("the provisioned repository was removed")
	}
	if _, err := os.Stat(filepath.Join(reposDir, provisioned.Owner, provisioned.RepoName+".git")); err != nil {
		t.Fatalf("the provisioned repository's files were removed: %v", err)
	}
	if mappings, err := st.ListMappings(ctx); err != nil || len(mappings) != 1 {
		t.Fatalf("mappings after the move: %d, %v", len(mappings), err)
	}

	// The owner's next announcement reuses the adopted repository.
	if err := svc.HandleAnnouncementEvent(ctx, ev, "ws://test-relay"); err != nil {
		t.Fatalf("announcement after the move: %v", err)
	}
	if after, err := st.GetMapping(ctx, npub, "cascadia-relay"); err != nil || after.GiteaRepoID != 23 || !after.HookInstalled {
		t.Fatalf("after the next announcement: %+v, %v", after, err)
	}

	// A link an operator adopted stays where the operator put it.
	seedExistingRepo(t, state, reposDir, testRepo{ID: 24, Org: "cascadia", Name: "elsewhere"})
	if _, err := svc.AdoptExistingMovingLink(ctx, npub, "cascadia-relay", "cascadia", "elsewhere"); err == nil || !strings.Contains(err.Error(), "an adopted link is not moved") {
		t.Fatalf("moving an adopted link: %v", err)
	}
}
