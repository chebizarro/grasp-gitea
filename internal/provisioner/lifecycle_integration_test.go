// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package provisioner

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/metrics"
	"github.com/sharegap/grasp-gitea/internal/nip05resolve"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
	tenantservice "github.com/sharegap/grasp-gitea/internal/tenant"
)

// testGiteaServer creates a mock Gitea API that tracks orgs, repos, and archive state.
type testGiteaServer struct {
	mu                 sync.Mutex
	orgs               map[string]bool
	orgIDs             map[string]int64
	repos              map[string]testRepo
	collaborators      map[string]string
	nextID             int64
	reposDir           string
	transferResponseID int64
	afterRename        func()
}

type testRepo struct {
	ID       int64
	Name     string
	Org      string
	Archived bool
}

func newTestGiteaServer(t *testing.T, reposDir string) (*httptest.Server, *testGiteaServer) {
	t.Helper()
	state := &testGiteaServer{
		orgs:          map[string]bool{},
		orgIDs:        map[string]int64{},
		repos:         map[string]testRepo{},
		collaborators: map[string]string{},
		nextID:        1,
		reposDir:      reposDir,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.mu.Lock()
		defer state.mu.Unlock()

		path := r.URL.Path
		switch {
		// GET managed reader team used by tenant placement validation.
		case r.Method == http.MethodGet && path == "/api/v1/teams/88":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 88, "name": tenantservice.ReaderTeamName,
				"description": "grasp-tenant-provisioning:placement", "permission": "none",
				"includes_all_repositories": true, "can_create_org_repo": false,
				"units_map":    map[string]string{"repo.code": "read"},
				"organization": map[string]any{"id": 77, "username": "grasp-t-placement"},
			})

		// GET org
		case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/orgs/") && !strings.Contains(path[len("/api/v1/orgs/"):], "/"):
			org := strings.TrimPrefix(path, "/api/v1/orgs/")
			if !state.orgs[org] {
				http.NotFound(w, r)
				return
			}
			description := ""
			visibility := "public"
			if org == "grasp-t-placement" {
				description = "grasp-tenant-provisioning:placement"
				visibility = "private"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": state.orgIDs[org], "username": org, "description": description, "visibility": visibility})

		// POST org
		case r.Method == http.MethodPost && path == "/api/v1/orgs":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			org, _ := body["username"].(string)
			state.orgs[org] = true
			if state.orgIDs[org] == 0 {
				state.orgIDs[org] = 1000 + int64(len(state.orgIDs))
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": state.orgIDs[org], "username": org})

		// PUT collaborator
		case r.Method == http.MethodPut && strings.Contains(path, "/collaborators/"):
			parts := strings.Split(strings.TrimPrefix(path, "/api/v1/repos/"), "/")
			if len(parts) != 4 || parts[2] != "collaborators" {
				http.NotFound(w, r)
				return
			}
			var body struct {
				Permission string `json:"permission"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			state.collaborators[parts[0]+"/"+parts[1]] = parts[3] + ":" + body.Permission
			w.WriteHeader(http.StatusNoContent)

		// GET collaborator permission
		case r.Method == http.MethodGet && strings.HasSuffix(path, "/permission") && strings.Contains(path, "/collaborators/"):
			parts := strings.Split(strings.TrimPrefix(path, "/api/v1/repos/"), "/")
			if len(parts) != 5 || parts[2] != "collaborators" || parts[4] != "permission" {
				http.NotFound(w, r)
				return
			}
			entry := state.collaborators[parts[0]+"/"+parts[1]]
			fields := strings.SplitN(entry, ":", 2)
			if len(fields) != 2 || fields[0] != parts[3] {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"permission": fields[1]})

		// Transfer repository ownership.
		case r.Method == http.MethodPost && strings.HasSuffix(path, "/transfer") && strings.HasPrefix(path, "/api/v1/repos/"):
			parts := strings.Split(strings.TrimPrefix(strings.TrimSuffix(path, "/transfer"), "/api/v1/repos/"), "/")
			if len(parts) != 2 {
				http.NotFound(w, r)
				return
			}
			var body struct {
				NewOwner string `json:"new_owner"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			oldKey, newKey := parts[0]+"/"+parts[1], body.NewOwner+"/"+parts[1]
			repo, ok := state.repos[oldKey]
			if !ok || state.repos[newKey].ID != 0 {
				http.Error(w, "cannot transfer", http.StatusConflict)
				return
			}
			delete(state.repos, oldKey)
			repo.Org = body.NewOwner
			state.repos[newKey] = repo
			_ = os.MkdirAll(filepath.Join(state.reposDir, body.NewOwner), 0o755)
			_ = os.Rename(filepath.Join(state.reposDir, parts[0], parts[1]+".git"), filepath.Join(state.reposDir, body.NewOwner, parts[1]+".git"))
			responseID := repo.ID
			if state.transferResponseID != 0 {
				responseID = state.transferResponseID
				state.transferResponseID = 0
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": responseID, "name": repo.Name, "owner": map[string]any{"username": repo.Org}})

		// GET repo
		case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v1/repos/"):
			parts := strings.Split(strings.TrimPrefix(path, "/api/v1/repos/"), "/")
			if len(parts) != 2 {
				http.NotFound(w, r)
				return
			}
			key := parts[0] + "/" + parts[1]
			repo, ok := state.repos[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": repo.ID, "name": repo.Name, "archived": repo.Archived,
				"owner": map[string]any{"username": repo.Org},
			})

		// POST repo (create)
		case r.Method == http.MethodPost && strings.HasPrefix(path, "/api/v1/orgs/") && strings.HasSuffix(path, "/repos"):
			org := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/orgs/"), "/repos")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			name, _ := body["name"].(string)
			key := org + "/" + name
			state.repos[key] = testRepo{ID: state.nextID, Name: name, Org: org}
			state.nextID++
			repoPath := filepath.Join(state.reposDir, org, name+".git", "hooks")
			_ = os.MkdirAll(repoPath, 0o755)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": state.repos[key].ID, "name": name,
				"owner": map[string]any{"username": org},
			})

		// PATCH repo (archive)
		case r.Method == http.MethodPatch && strings.HasPrefix(path, "/api/v1/repos/"):
			parts := strings.Split(strings.TrimPrefix(path, "/api/v1/repos/"), "/")
			if len(parts) != 2 {
				http.NotFound(w, r)
				return
			}
			key := parts[0] + "/" + parts[1]
			repo, ok := state.repos[key]
			if !ok {
				http.NotFound(w, r)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if archived, ok := body["archived"].(bool); ok {
				repo.Archived = archived
				state.repos[key] = repo
			}
			if name, ok := body["name"].(string); ok && name != "" && name != repo.Name {
				newKey := parts[0] + "/" + name
				if state.repos[newKey].ID != 0 {
					http.Error(w, "name conflict", http.StatusConflict)
					return
				}
				delete(state.repos, key)
				_ = os.Rename(filepath.Join(state.reposDir, parts[0], repo.Name+".git"), filepath.Join(state.reposDir, parts[0], name+".git"))
				if state.afterRename != nil {
					state.afterRename()
				}
				repo.Name = name
				state.repos[newKey] = repo
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": repo.ID, "name": repo.Name, "archived": repo.Archived,
				"owner": map[string]any{"username": repo.Org},
			})

		default:
			http.NotFound(w, r)
		}
	}))

	return srv, state
}

// newTestService creates a provisioner service with test infrastructure.
func newTestService(t *testing.T) (*Service, *store.SQLiteStore, *testGiteaServer, string) {
	t.Helper()
	tempDir := t.TempDir()
	reposDir := filepath.Join(tempDir, "git", "repositories")
	if err := os.MkdirAll(reposDir, 0o755); err != nil {
		t.Fatalf("mkdir repos: %v", err)
	}

	srv, state := newTestGiteaServer(t, reposDir)
	t.Cleanup(srv.Close)

	st, err := store.Open(filepath.Join(tempDir, "mappings.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	cfg := config.Config{
		ClonePrefix:  "https://git.example.com",
		HookRelayURL: "ws://localhost:3334",
	}
	giteaClient := gitea.NewClient(srv.URL, "test-token")
	hookInstaller := hooks.NewInstaller(reposDir, "/usr/local/bin/grasp-pre-receive", "ws://localhost:3334")
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	nip05Resolver := nip05resolve.NewResolver(0) // disable cache for test isolation

	tenantSvc := tenantservice.New(st, giteaClient, true, logger)
	svc := New(cfg, st, st, tenantSvc, giteaClient, hookInstaller, nip05Resolver, logger)
	return svc, st, state, reposDir
}

// testSecretKey is a fixed test-only secret key for generating signed events.
// This is NOT a real key and must never be used outside tests.
const testSecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// makeSignedAnnouncementEvent creates a properly signed kind:30617 event.
func makeSignedAnnouncementEvent(t *testing.T, repoID, cloneURL string) *nostr.Event {
	t.Helper()
	return makeSignedAnnouncementEventWithRelays(t, repoID, cloneURL, []string{"ws://localhost:3334"})
}

func makeSignedAnnouncementEventWithRelays(t *testing.T, repoID, cloneURL string, relayURLs []string) *nostr.Event {
	t.Helper()
	tags := nostr.Tags{
		{"d", repoID},
	}
	if cloneURL != "" {
		tags = append(tags, nostr.Tag{"clone", cloneURL})
	}
	if len(relayURLs) > 0 {
		relaysTag := nostr.Tag{"relays"}
		relaysTag = append(relaysTag, relayURLs...)
		tags = append(tags, relaysTag)
	}
	ev := &nostr.Event{
		Kind:      relay.KindRepositoryAnnouncement,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      tags,
		Content:   "",
	}
	if err := ev.Sign(mustSK(testSecretKey)); err != nil {
		t.Fatalf("sign event: %v", err)
	}
	return ev
}

func TestAnnouncementProvisionsNewRepo(t *testing.T) {
	svc, st, state, reposDir := newTestService(t)
	ctx := context.Background()

	// Reset metrics for clean assertions.
	_ = metrics.Snapshot()

	ev := makeSignedAnnouncementEvent(t, "myrepo", "https://git.example.com/whatever/myrepo.git")

	err := svc.HandleAnnouncementEvent(ctx, ev, "ws://test-relay")
	if err != nil {
		t.Fatalf("HandleAnnouncementEvent: %v", err)
	}

	// Verify mapping exists in store (check via listing since npub is derived).
	mappingsCheck, _ := st.ListMappings(ctx)
	if len(mappingsCheck) == 0 {
		t.Fatal("expected at least 1 mapping after provisioning")
	}

	// Verify event is marked as processed (deduplication).
	processed, err := st.EventProcessed(ctx, ev.ID.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if !processed {
		t.Error("expected event to be marked as processed")
	}

	// Verify repo was created in mock Gitea.
	state.mu.Lock()
	repoCount := len(state.repos)
	state.mu.Unlock()
	if repoCount != 1 {
		t.Errorf("expected 1 repo in Gitea, got %d", repoCount)
	}

	// Verify hook file exists on disk.
	mappings, _ := st.ListMappings(ctx)
	if len(mappings) > 0 {
		hookPath := filepath.Join(reposDir, mappings[0].Owner, "myrepo.git", "hooks", "pre-receive")
		if _, err := os.Stat(hookPath); os.IsNotExist(err) {
			t.Errorf("expected hook at %s", hookPath)
		}
		if !mappings[0].HookInstalled {
			t.Error("expected hook_installed=true in mapping")
		}
	}
}

func TestAnnouncementRejectsMissingServiceRelay(t *testing.T) {
	svc, st, state, _ := newTestService(t)
	ctx := context.Background()

	ev := makeSignedAnnouncementEventWithRelays(t, "missing-relay", "https://git.example.com/whatever/missing-relay.git", []string{"ws://other-relay:3334"})
	err := svc.HandleAnnouncementEvent(ctx, ev, "ws://relay")
	if err == nil {
		t.Fatal("expected rejection when announcement relays tag omits this service")
	}
	if !strings.Contains(err.Error(), "relays tags") {
		t.Errorf("expected relays tag error, got: %v", err)
	}

	mappings, mapErr := st.ListMappings(ctx)
	if mapErr != nil {
		t.Fatal(mapErr)
	}
	if len(mappings) != 0 {
		t.Fatalf("expected no mapping for rejected announcement, got %d", len(mappings))
	}

	state.mu.Lock()
	repoCount := len(state.repos)
	state.mu.Unlock()
	if repoCount != 0 {
		t.Errorf("expected no repo to be provisioned, got %d", repoCount)
	}
}

func TestAnnouncementArchiveModeStillRequiresServiceRelay(t *testing.T) {
	svc, st, state, _ := newTestService(t)
	svc.cfg.ArchiveMode = true
	ctx := context.Background()

	ev := makeSignedAnnouncementEventWithRelays(t, "archive-relay-strict", "https://git.example.com/whatever/archive-relay-strict.git", nil)
	err := svc.HandleAnnouncementEvent(ctx, ev, "ws://relay")
	if err == nil {
		t.Fatal("expected archive mode announcement without the service relay to be rejected")
	}
	if !strings.Contains(err.Error(), "relays tags") {
		t.Fatalf("expected relays tag error, got: %v", err)
	}

	mappings, mapErr := st.ListMappings(ctx)
	if mapErr != nil {
		t.Fatal(mapErr)
	}
	if len(mappings) != 0 {
		t.Fatalf("expected no mapping for rejected archive-mode announcement, got %d", len(mappings))
	}

	state.mu.Lock()
	repoCount := len(state.repos)
	state.mu.Unlock()
	if repoCount != 0 {
		t.Fatalf("expected no repository for rejected archive-mode announcement, got %d", repoCount)
	}
}

func TestDuplicateEventIsIgnored(t *testing.T) {
	svc, st, state, _ := newTestService(t)
	ctx := context.Background()

	ev := makeSignedAnnouncementEvent(t, "myrepo", "https://git.example.com/whatever/myrepo.git")

	// First call provisions.
	if err := svc.HandleAnnouncementEvent(ctx, ev, "ws://relay"); err != nil {
		t.Fatal(err)
	}

	state.mu.Lock()
	repoCountBefore := len(state.repos)
	state.mu.Unlock()

	// Second call with same event ID should be a no-op.
	if err := svc.HandleAnnouncementEvent(ctx, ev, "ws://relay"); err != nil {
		t.Fatal(err)
	}

	state.mu.Lock()
	repoCountAfter := len(state.repos)
	state.mu.Unlock()

	if repoCountAfter != repoCountBefore {
		t.Errorf("expected no new repos on duplicate event, before=%d after=%d", repoCountBefore, repoCountAfter)
	}

	// Verify store still has exactly 1 mapping.
	mappings, _ := st.ListMappings(ctx)
	if len(mappings) != 1 {
		t.Errorf("expected 1 mapping after duplicate event, got %d", len(mappings))
	}
}

func TestAnnouncementWithMultipleHistoricalOwnersUsesResolvedOwner(t *testing.T) {
	svc, st, state, _ := newTestService(t)
	ctx := context.Background()

	ev1 := makeSignedAnnouncementEvent(t, "repo-one", "https://git.example.com/whatever/repo-one.git")
	ev2 := makeSignedAnnouncementEvent(t, "repo-two", "https://git.example.com/whatever/repo-two.git")
	pubkey := ev1.PubKey.Hex()
	npub := nip19.EncodeNpub(ev1.PubKey)
	resolvedOwner := pubkey[:39]

	if err := st.UpsertMapping(ctx, store.Mapping{
		Npub:          npub,
		RepoID:        "old-resolved",
		Pubkey:        pubkey,
		Owner:         resolvedOwner,
		RepoName:      "old-resolved",
		GiteaRepoID:   100,
		CloneURL:      "https://git.example.com/" + resolvedOwner + "/old-resolved.git",
		SourceEvent:   "seed-resolved",
		HookInstalled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMapping(ctx, store.Mapping{
		Npub:          npub,
		RepoID:        "old-other",
		Pubkey:        pubkey,
		Owner:         "other-owner",
		RepoName:      "old-other",
		GiteaRepoID:   101,
		CloneURL:      "https://git.example.com/other-owner/old-other.git",
		SourceEvent:   "seed-other",
		HookInstalled: true,
	}); err != nil {
		t.Fatal(err)
	}

	if err := svc.HandleAnnouncementEvent(ctx, ev1, "ws://relay"); err != nil {
		t.Fatalf("first announcement with multiple historical owners: %v", err)
	}
	if err := svc.HandleAnnouncementEvent(ctx, ev2, "ws://relay"); err != nil {
		t.Fatalf("second announcement with multiple historical owners: %v", err)
	}

	got, err := st.GetMapping(ctx, npub, "repo-two")
	if err != nil {
		t.Fatal(err)
	}
	if got.Owner != resolvedOwner {
		t.Fatalf("expected resolved owner %q, got %q", resolvedOwner, got.Owner)
	}

	state.mu.Lock()
	_, created := state.repos[resolvedOwner+"/repo-two"]
	state.mu.Unlock()
	if !created {
		t.Fatalf("expected repo under resolved owner %s", resolvedOwner)
	}
}

// An identity linked to several namespaces, none of which is its currently
// resolved one, stays ambiguous: provisioning must refuse, not guess.
func TestAnnouncementWithUnresolvableHistoricalOwnersIsRejected(t *testing.T) {
	svc, st, _, _ := newTestService(t)
	ctx := context.Background()

	ev := makeSignedAnnouncementEvent(t, "repo-new", "https://git.example.com/whatever/repo-new.git")
	pubkey := ev.PubKey.Hex()
	npub := nip19.EncodeNpub(ev.PubKey)
	for i, owner := range []string{"first-owner", "second-owner"} {
		if err := st.UpsertMapping(ctx, store.Mapping{
			Npub: npub, RepoID: "old-" + owner, Pubkey: pubkey, Owner: owner, RepoName: "old-" + owner,
			GiteaRepoID: int64(200 + i), CloneURL: "https://git.example.com/" + owner + "/old.git",
			SourceEvent: "seed-" + owner, HookInstalled: true,
		}); err != nil {
			t.Fatal(err)
		}
	}

	err := svc.HandleAnnouncementEvent(ctx, ev, "ws://relay")
	if err == nil || !strings.Contains(err.Error(), "conflicting organization links") {
		t.Fatalf("expected conflicting organization links error, got %v", err)
	}
	if _, getErr := st.GetMapping(ctx, npub, "repo-new"); getErr == nil {
		t.Fatal("repository was provisioned despite ambiguous ownership")
	}
}

func TestAnnouncementArchiveModeRejectsRemovedServiceClone(t *testing.T) {
	t.Run("legacy_flag_unset", func(t *testing.T) { testRemovedServiceClone(t, false) })
	t.Run("legacy_flag_set", func(t *testing.T) { testRemovedServiceClone(t, true) })
}

func testRemovedServiceClone(t *testing.T, legacyArchive bool) {
	t.Helper()
	svc, st, state, _ := newTestService(t)
	svc.cfg.GRASP05Enabled = false
	svc.cfg.ArchiveMode = legacyArchive
	ctx := context.Background()

	// First: provision with both required service tags.
	ev1 := makeSignedAnnouncementEvent(t, "archiveme", "https://git.example.com/whatever/archiveme.git")
	if err := svc.HandleAnnouncementEvent(ctx, ev1, "ws://relay"); err != nil {
		t.Fatal(err)
	}

	mappings, _ := st.ListMappings(ctx)
	if len(mappings) != 1 {
		t.Fatalf("expected 1 mapping, got %d", len(mappings))
	}
	orgName := mappings[0].Owner

	// A later announcement without the service clone is not accepted, even in
	// archive mode; strict repository admission must always require both tags.
	ev2 := makeSignedAnnouncementEvent(t, "archiveme", "")
	err := svc.HandleAnnouncementEvent(ctx, ev2, "ws://relay")
	if err == nil {
		t.Fatal("expected archive mode announcement without the service clone to be rejected")
	}
	if !strings.Contains(err.Error(), "clone tags") {
		t.Fatalf("expected clone tag error, got: %v", err)
	}

	state.mu.Lock()
	repo := state.repos[orgName+"/archiveme"]
	state.mu.Unlock()
	if repo.Archived {
		t.Error("rejected announcement must not archive the repository")
	}
}

func TestReconcileHooksReinstallsIncomplete(t *testing.T) {
	svc, st, _, reposDir := newTestService(t)
	ctx := context.Background()

	orgName := "testorg"
	repoID := "reconcile-test"

	// Pre-create the repo directory so the hook installer has somewhere to write.
	repoPath := filepath.Join(reposDir, orgName, repoID+".git", "hooks")
	if err := os.MkdirAll(repoPath, 0o755); err != nil {
		t.Fatal(err)
	}

	// Insert a mapping with hook_installed=false, simulating interrupted provisioning.
	m := store.Mapping{
		Npub:          "npub1testreconcile",
		RepoID:        repoID,
		Pubkey:        "pk-reconcile",
		Owner:         orgName,
		RepoName:      repoID,
		GiteaRepoID:   1,
		CloneURL:      fmt.Sprintf("https://git.example.com/%s/%s.git", orgName, repoID),
		SourceEvent:   "ev-reconcile",
		HookInstalled: false,
	}
	if err := st.UpsertMapping(ctx, m); err != nil {
		t.Fatal(err)
	}

	// Verify it's in the unhooked list.
	unhooked, _ := st.ListUnhookedMappings(ctx)
	if len(unhooked) != 1 {
		t.Fatalf("expected 1 unhooked mapping, got %d", len(unhooked))
	}

	// Run reconciliation.
	if err := svc.ReconcileHooks(ctx); err != nil {
		t.Fatalf("ReconcileHooks: %v", err)
	}

	// Verify hook is now installed on disk.
	hookPath := filepath.Join(reposDir, orgName, repoID+".git", "hooks", "pre-receive")
	content, err := os.ReadFile(hookPath)
	if err != nil {
		t.Fatalf("expected hook file at %s: %v", hookPath, err)
	}
	if !strings.Contains(string(content), "GRASP_REPO_ID='"+repoID+"'") {
		t.Errorf("hook content missing repo id: %s", string(content))
	}

	// Verify mapping is now marked as hook_installed=true.
	got, err := st.GetMapping(ctx, "npub1testreconcile", repoID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HookInstalled {
		t.Error("expected hook_installed=true after reconciliation")
	}

	// Verify no more unhooked mappings.
	unhooked, _ = st.ListUnhookedMappings(ctx)
	if len(unhooked) != 0 {
		t.Errorf("expected 0 unhooked mappings, got %d", len(unhooked))
	}
}

func TestNilAndWrongKindEventsRejected(t *testing.T) {
	svc, _, _, _ := newTestService(t)
	ctx := context.Background()

	// Nil event.
	if err := svc.HandleAnnouncementEvent(ctx, nil, "ws://relay"); err == nil {
		t.Error("expected error for nil event")
	}

	// Wrong kind (30618 instead of 30617).
	wrongKind := &nostr.Event{
		Kind: relay.KindRepositoryState,
		Tags: nostr.Tags{{"d", "repo"}},
	}
	if err := svc.HandleAnnouncementEvent(ctx, wrongKind, "ws://relay"); err != nil {
		t.Errorf("non-30617 event should be silently ignored, got: %v", err)
	}
}

func TestAllowlistBlocksUnauthorized(t *testing.T) {
	tempDir := t.TempDir()
	reposDir := filepath.Join(tempDir, "git", "repositories")
	_ = os.MkdirAll(reposDir, 0o755)

	srv, _ := newTestGiteaServer(t, reposDir)
	defer srv.Close()

	st, err := store.Open(filepath.Join(tempDir, "mappings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Config{
		ClonePrefix:     "https://git.example.com",
		HookRelayURL:    "ws://localhost:3334",
		PubkeyAllowlist: map[string]struct{}{"allowed-pubkey": {}},
	}
	giteaClient := gitea.NewClient(srv.URL, "test-token")
	hookInstaller := hooks.NewInstaller(reposDir, "/usr/local/bin/grasp-pre-receive", "ws://localhost:3334")
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	nip05Resolver := nip05resolve.NewResolver(0)

	svc := New(cfg, st, st, nil, giteaClient, hookInstaller, nip05Resolver, logger)

	ev := makeSignedAnnouncementEvent(t, "blockedrepo", "https://git.example.com/whatever/blockedrepo.git")

	err = svc.HandleAnnouncementEvent(context.Background(), ev, "ws://relay")
	if err == nil {
		t.Fatal("expected error for non-allowlisted pubkey")
	}
	if !strings.Contains(err.Error(), "not allowlisted") {
		t.Errorf("expected allowlist error, got: %v", err)
	}
}

func TestRateLimitBlocksExcessive(t *testing.T) {
	tempDir := t.TempDir()
	reposDir := filepath.Join(tempDir, "git", "repositories")
	_ = os.MkdirAll(reposDir, 0o755)

	srv, _ := newTestGiteaServer(t, reposDir)
	defer srv.Close()

	st, err := store.Open(filepath.Join(tempDir, "mappings.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	cfg := config.Config{
		ClonePrefix:        "https://git.example.com",
		HookRelayURL:       "ws://localhost:3334",
		ProvisionRateLimit: 1, // allow only 1 provision per hour
	}
	giteaClient := gitea.NewClient(srv.URL, "test-token")
	hookInstaller := hooks.NewInstaller(reposDir, "/usr/local/bin/grasp-pre-receive", "ws://localhost:3334")
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelWarn}))
	nip05Resolver := nip05resolve.NewResolver(0)

	svc := New(cfg, st, st, nil, giteaClient, hookInstaller, nip05Resolver, logger)

	// First provision should succeed.
	ev1 := makeSignedAnnouncementEvent(t, "repo1", "https://git.example.com/whatever/repo1.git")
	if err := svc.HandleAnnouncementEvent(context.Background(), ev1, "ws://relay"); err != nil {
		t.Fatalf("first provision should succeed: %v", err)
	}

	// Second provision should be rate-limited.
	ev2 := makeSignedAnnouncementEvent(t, "repo2", "https://git.example.com/whatever/repo2.git")
	err = svc.HandleAnnouncementEvent(context.Background(), ev2, "ws://relay")
	if err == nil {
		t.Fatal("expected error for rate-limited pubkey")
	}
	if !strings.Contains(err.Error(), "rate limit") {
		t.Errorf("expected rate limit error, got: %v", err)
	}
}
