package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"fiatjaf.com/nostr/nip34"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/auth"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestHeldPRTipCheck(t *testing.T) {
	token := t.TempDir() + "/token"
	if err := os.WriteFile(token, []byte("hook-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", token)
	owner, id, tip := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 40)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/repository-state/held-pr-tip" || r.Header.Get("Authorization") != "Bearer "+auth.HeldPRHookToken("hook-token") || q.Get("pubkey") != owner || q.Get("repo_id") != "demo" {
			http.Error(w, "wrong request", http.StatusUnauthorized)
			return
		}
		switch q.Get("id") {
		case id:
			_ = json.NewEncoder(w).Encode(map[string]string{"commit": tip})
		case strings.Repeat("e", 64):
			_ = json.NewEncoder(w).Encode(map[string]string{"commit": ""})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	t.Setenv("GRASP_HOOK_STATE_URL", server.URL)
	if err := checkHeldPRTip(t.Context(), owner, "demo", id, tip); err != nil {
		t.Fatalf("matching signed tip refused: %v", err)
	}
	if err := checkHeldPRTip(t.Context(), owner, "demo", id, strings.Repeat("d", 40)); err == nil || !strings.Contains(err.Error(), "declared tip") {
		t.Fatalf("mismatched held tip: %v", err)
	}
	if err := checkHeldPRTip(t.Context(), owner, "demo", strings.Repeat("e", 64), tip); err != nil {
		t.Fatalf("unclaimed PR ref refused: %v", err)
	}
	if err := checkHeldPRTip(t.Context(), owner, "demo", strings.Repeat("f", 64), tip); err == nil {
		t.Fatal("missing hook route treated as an authenticated no-match")
	}
}

func TestGitHookAuthorityUsesPrivateSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "g-ha-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := dir + "/s"
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+auth.HeldPRHookToken("secret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"commit":""}`))
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	token := dir + "/token"
	if err := os.WriteFile(token, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", token)
	t.Setenv("GRASP_GIT_HOOK_SOCKET", socket)
	t.Setenv("GRASP_HOOK_STATE_URL", "http://127.0.0.1:1")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := checkHeldPRTip(ctx, strings.Repeat("a", 64), "demo", strings.Repeat("b", 64), strings.Repeat("c", 40)); err != nil {
		t.Fatal(err)
	}
}

func TestFetchProposedRepositoryState(t *testing.T) {
	key := nostr.Generate()
	event := nostr.Event{
		Kind:      nostr.KindRepositoryState,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags: nostr.Tags{
			{"d", "demo"},
			{"refs/heads/main", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			{"HEAD", "ref: refs/heads/main"},
		},
	}
	if err := event.Sign(key); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer hook-token" {
			t.Fatalf("authorization = %q", got)
		}
		if r.URL.Query().Get("pubkey") != key.Public().Hex() || r.URL.Query().Get("repo_id") != "demo" {
			t.Fatalf("unexpected query: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"event": event})
	}))
	defer server.Close()
	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("hook-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_HOOK_ADMIN_URL", server.URL)
	t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", tokenFile)
	state, err := fetchProposedRepositoryState(t.Context(), key.Public().Hex(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	if state.Branches["main"] != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("unexpected state: %#v", state)
	}
}

func TestProposedStateHookValidatesCoordinateAndFullID(t *testing.T) {
	owner, signer := nostr.Generate(), nostr.Generate()
	tokenFile := t.TempDir() + "/token"
	if err := os.WriteFile(tokenFile, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", tokenFile)
	t.Setenv("GRASP_HOOK_HELD_PR_LOOKUP", "1")
	t.Setenv("GRASP_GIT_HOOK_SOCKET", "")
	for _, tc := range []struct {
		name, coordinate, oid string
		want                  bool
	}{
		{"authorized", "30617:" + owner.Public().Hex() + ":repo", strings.Repeat("a", 40), true},
		{"wrong identifier", "30617:" + owner.Public().Hex() + ":another", strings.Repeat("a", 40), false},
		{"wrong owner with same identifier", "30617:" + signer.Public().Hex() + ":repo", strings.Repeat("a", 40), false},
		{"owner-only legacy", "", strings.Repeat("a", 40), false},
		{"inert", "30617:" + owner.Public().Hex() + ":repo", "abc123", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := nostr.Event{Kind: nostr.KindRepositoryState, Tags: nostr.Tags{{"d", "repo"}, {"refs/heads/main", tc.oid}}}
			if err := ev.Sign(signer); err != nil {
				t.Fatal(err)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"event": ev, "coordinate": tc.coordinate})
			}))
			defer server.Close()
			t.Setenv("GRASP_HOOK_STATE_URL", server.URL)
			state, err := fetchProposedRepositoryState(t.Context(), owner.Public().Hex(), "repo")
			if tc.want && (err != nil || state.Branches["main"] != tc.oid) || !tc.want && err == nil {
				t.Fatalf("wanted authorization %v, got %v %v", tc.want, state, err)
			}
		})
	}
}

func TestDecodedPubkeyHexAcceptsTypedNIP19Result(t *testing.T) {
	key := nostr.Generate().Public()
	got, ok := decodedPubkeyHex(key)
	if !ok || got != key.Hex() {
		t.Fatalf("typed pubkey decode failed: got=%q ok=%v", got, ok)
	}
	if _, ok := decodedPubkeyHex(nostr.PubKey{}); ok {
		t.Fatal("zero typed pubkey accepted")
	}
}

func TestValidateRefAgainstState(t *testing.T) {
	state := &nip34.RepositoryState{
		Branches: map[string]string{"main": "abc123"},
		Tags:     map[string]string{"v1.0.0": "def456"},
	}

	if ok, _ := validateRefAgainstState("refs/heads/main", "abc123", state); !ok {
		t.Fatalf("expected branch ref to pass")
	}

	if ok, _ := validateRefAgainstState("refs/tags/v1.0.0", "def456", state); !ok {
		t.Fatalf("expected tag ref to pass")
	}

	if ok, _ := validateRefAgainstState("refs/heads/main", "zzz999", state); ok {
		t.Fatalf("expected mismatched sha to fail")
	}

	if ok, _ := validateRefAgainstState("refs/heads/dev", "abc123", state); ok {
		t.Fatalf("expected unknown branch to fail")
	}
}

func TestInstalledNativePullHookUsesOnlyDedicatedSocketAndChecksPlacement(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	binary := filepath.Join(root, "grasp-pre-receive")
	if output, err := exec.CommandContext(ctx, "go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build hook: %v %s", err, output)
	}
	token := filepath.Join(root, "token")
	if err := os.WriteFile(token, []byte("hook-token"), 0600); err != nil {
		t.Fatal(err)
	}
	sockets, err := os.MkdirTemp("/tmp", "grasp-hook-test.")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockets)
	socket := filepath.Join(sockets, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	db, err := store.Open(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pk := nostr.Generate().Public()
	npub := nip19.EncodeNpub(pk)
	mapping := store.Mapping{Npub: npub, Pubkey: pk.Hex(), RepoID: "test", Owner: "owner", RepoName: "physical", GiteaRepoID: 42, HookInstalled: true}
	if err := db.UpsertMapping(ctx, mapping); err != nil {
		t.Fatal(err)
	}
	srv := api.New(config.Config{AdminAPIToken: "hook-token"}, nil, nil, db, nil)
	srv.SetStateProposal(func(context.Context, nostrauthz.RepositoryCoordinate) (*nostr.Event, error) { return nil, nil })
	httpServer := &http.Server{Handler: srv.GitHookHandler()}
	done := make(chan struct{})
	go func() { defer close(done); _ = httpServer.Serve(listener) }()
	defer func() { _ = httpServer.Close(); <-done }()
	src := filepath.Join(root, "src")
	dst := filepath.Join(root, "owner", "physical.git")
	git := func(args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root, "GIT_CONFIG_NOSYSTEM=1", "GRASP_GIT_HOOK_SOCKET=" + socket, "GRASP_HOOK_ADMIN_URL=http://127.0.0.1:1", "GRASP_HOOK_ADMIN_TOKEN_FILE=" + token, "GITEA_INTERNAL_PUSH=true", "SSH_ORIGINAL_COMMAND=gitea-internal"}
		return cmd.CombinedOutput()
	}
	must := func(args ...string) {
		t.Helper()
		if output, err := git(args...); err != nil {
			t.Fatalf("git %v: %v %s", args, err, output)
		}
	}
	must("init", src)
	must("-C", src, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "fixture")
	must("init", "--bare", dst)
	installer := hooks.NewInstaller(root, binary, "ws://127.0.0.1:1")
	if err := installer.InstallAt("owner", "physical", npub, "test"); err != nil {
		t.Fatal(err)
	}
	if o, e := git("-C", src, "push", dst, "HEAD:refs/pull/1/head"); e == nil || !strings.Contains(string(o), "pre-receive hook declined") {
		t.Fatalf("legacy hook: %v %s", e, o)
	}
	installer.SetHeldPRLookup(true)
	if err := installer.InstallAt("owner", "physical", npub, "test"); err != nil {
		t.Fatal(err)
	}
	must("-C", src, "push", dst, "HEAD:refs/pull/1/head")
	if err := db.SetHookInstalled(ctx, npub, "test", false); err != nil {
		t.Fatal(err)
	}
	if o, e := git("-C", src, "push", dst, "HEAD:refs/pull/2/head"); e == nil || !strings.Contains(string(o), "not writable") {
		t.Fatalf("denied placement: %v %s", e, o)
	}
}

func TestNativePullHeadRequiresGiteaInternalSingleCommitUpdate(t *testing.T) {
	good := pushUpdate{refName: "refs/pull/1/head", newSHA: strings.Repeat("a", 40)}
	if !nativePullHeadUpdate(true, "true", "gitea-internal", []pushUpdate{good}) {
		t.Fatal("Gitea-generated native pull head was denied")
	}
	if nativePullHeadUpdate(true, "", "gitea-internal", []pushUpdate{good}) || nativePullHeadUpdate(true, "true", "git-receive-pack", []pushUpdate{good}) ||
		nativePullHeadUpdate(true, "true", "gitea-internal", []pushUpdate{good, good}) {
		t.Fatal("accepted untrusted or mixed update")
	}
	if nativePullHeadUpdate(false, "true", "gitea-internal", []pushUpdate{good}) {
		t.Fatal("parity-off hook accepted an internal PR head")
	}
	if err := evaluatePushUpdates([]pushUpdate{good}, &nip34.RepositoryState{}, nil); err == nil {
		t.Fatal("client was allowed to push Gitea's internal ref")
	}
	for _, ref := range []string{"refs/heads/main", "refs/pull/1/merge", "refs/pull/01/head", "refs/pull/0/head", "refs/pull/x/head"} {
		if nativePullHeadUpdate(true, "true", "gitea-internal", []pushUpdate{{refName: ref, newSHA: good.newSHA}}) {
			t.Fatalf("accepted unsupported ref %s", ref)
		}
	}
	if nativePullHeadUpdate(true, "true", "gitea-internal", []pushUpdate{{refName: good.refName, newSHA: zeroSHA}}) {
		t.Fatal("allowed deletion")
	}
}

func TestEvaluatePushRefNostrAndPRPolicy(t *testing.T) {
	state := &nip34.RepositoryState{
		Branches: map[string]string{"main": "abc123"},
	}

	if ok, _ := evaluatePushRef("refs/nostr/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "abc123", state, nil); !ok {
		t.Fatalf("expected valid refs/nostr event id to pass")
	}

	if ok, _ := evaluatePushRef("refs/nostr/not-a-valid-id", "abc123", state, nil); ok {
		t.Fatalf("expected invalid refs/nostr event id to fail")
	}

	if ok, _ := evaluatePushRef("refs/heads/pr/feature", "abc123", state, nil); ok {
		t.Fatalf("expected refs/heads/pr/* to fail")
	}
}

func TestRefDeletionSemantics(t *testing.T) {
	state := &nip34.RepositoryState{
		Branches: map[string]string{"main": "abc123"},
		Tags:     map[string]string{"v1.0.0": "def456"},
	}

	// Deletion accepted when state omits the ref.
	if ok, _ := validateRefAgainstState("refs/heads/old-feature", zeroSHA, state); !ok {
		t.Fatalf("expected deletion of omitted branch to pass")
	}
	if ok, _ := validateRefAgainstState("refs/tags/v0.9.0", zeroSHA, state); !ok {
		t.Fatalf("expected deletion of omitted tag to pass")
	}

	// Deletion rejected while state still declares the ref.
	if ok, reason := validateRefAgainstState("refs/heads/main", zeroSHA, state); ok {
		t.Fatalf("expected deletion of declared branch to fail")
	} else if reason == "" {
		t.Fatalf("expected a rejection reason")
	}
	if ok, _ := validateRefAgainstState("refs/tags/v1.0.0", zeroSHA, state); ok {
		t.Fatalf("expected deletion of declared tag to fail")
	}
}

func TestAtomicMixedPushWithAdditionsUpdatesAndDeletions(t *testing.T) {
	state := &nip34.RepositoryState{
		Branches: map[string]string{"main": "abc123", "feature": "fff000"},
		Tags:     map[string]string{"v1.1.0": "def456"},
	}

	// All updates authorized: update main, create feature, delete omitted refs.
	good := []pushUpdate{
		{refName: "refs/heads/main", newSHA: "abc123"},
		{refName: "refs/heads/feature", newSHA: "fff000"},
		{refName: "refs/heads/dead-branch", newSHA: zeroSHA},
		{refName: "refs/tags/v1.1.0", newSHA: "def456"},
		{refName: "refs/tags/v1.0.0", newSHA: zeroSHA},
	}
	if err := evaluatePushUpdates(good, state, nil); err != nil {
		t.Fatalf("expected mixed push to pass, got %v", err)
	}

	// One unauthorized deletion poisons the whole push.
	bad := append(good, pushUpdate{refName: "refs/heads/feature", newSHA: zeroSHA})
	if err := evaluatePushUpdates(bad, state, nil); err == nil {
		t.Fatalf("expected mixed push with declared-branch deletion to fail")
	}
}

func TestNostrRefRelayLookupIsKindAgnostic(t *testing.T) {
	eventID := nostr.MustIDFromHex(strings.Repeat("ab", 32))
	filter := nostrRefEventFilter(eventID)
	if len(filter.IDs) != 1 || filter.IDs[0] != eventID {
		t.Fatalf("unexpected event filter IDs: %#v", filter.IDs)
	}
	if len(filter.Kinds) != 0 {
		t.Fatalf("refs/nostr conflict lookup must not restrict event kinds: %#v", filter.Kinds)
	}
}

func TestNostrRefConflictRejectedDuringPreReceive(t *testing.T) {
	eventID := strings.Repeat("ab", 32)
	otherID := strings.Repeat("cd", 32)
	tip := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	// Checker simulating a relay event that declares a different tip for eventID.
	checker := func(id string, sha string) error {
		if id == eventID {
			return fmt.Errorf("push rejected: refs/nostr/%s conflicts with the relay event's declared tip", id)
		}
		return nil
	}

	// Conflicting push rejected in pre-receive.
	if ok, reason := evaluatePushRef("refs/nostr/"+eventID, tip, nil, checker); ok {
		t.Fatalf("expected conflicting refs/nostr push to be rejected")
	} else if !strings.Contains(reason, "conflicts") {
		t.Fatalf("expected conflict reason, got %q", reason)
	}

	// Valid ID without a conflicting relay event accepted.
	if ok, reason := evaluatePushRef("refs/nostr/"+otherID, tip, nil, checker); !ok {
		t.Fatalf("expected non-conflicting refs/nostr push to pass, got %q", reason)
	}

	// Deletion of a refs/nostr ref bypasses the tip check.
	called := false
	spy := func(string, string) error { called = true; return nil }
	if ok, _ := evaluatePushRef("refs/nostr/"+eventID, zeroSHA, nil, spy); !ok {
		t.Fatalf("expected refs/nostr deletion to pass")
	}
	if called {
		t.Fatalf("expected deletion to skip relay tip check")
	}
}
