//go:build full

package proactivesync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func fixtureGit(t *testing.T, cwd string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = cwd
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func hydrationEvent(t *testing.T, kind nostr.Kind, ts time.Time, tags ...nostr.Tag) nostr.Event {
	t.Helper()
	ev := nostr.Event{Kind: kind, CreatedAt: nostr.Timestamp(ts.Unix()), Tags: tags}
	if err := ev.Sign([32]byte{31: 17}); err != nil {
		t.Fatal(err)
	}
	return ev
}

type stalledReceive struct{ reading, release chan struct{} }

func (b stalledReceive) Read([]byte) (int, error) {
	close(b.reading)
	<-b.release
	return 0, io.ErrUnexpectedEOF
}

type unexpectedPackReader struct{ t *testing.T }

func (r unexpectedPackReader) Read([]byte) (int, error) {
	r.t.Error("denied receive read a pack byte")
	return 0, io.EOF
}

func TestGRASP02PendingFirstPush(t *testing.T) {
	t.Run("visible on successful receive", func(t *testing.T) { testPendingFirstPush(t, false) })
	t.Run("durable recovery after provision failure", func(t *testing.T) { testPendingFirstPush(t, true) })
}

func testPendingFirstPush(t *testing.T, failProvision bool) {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	var now atomic.Int64
	now.Store(time.Unix(1000, 0).UnixMilli())
	clock := func() time.Time { return time.UnixMilli(now.Load()) }
	var relayReads, giteaAttempts atomic.Int64
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { relayReads.Add(1); http.NotFound(w, r) }))
	defer peer.Close()
	peerURL := "wss" + strings.TrimPrefix(peer.URL, "https")
	apiServer := api.New(config.Config{}, nil, nil, db, New(dir, nil, nil).logger)
	server := httptest.NewServer(apiServer.Handler())
	defer server.Close()
	author := hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock()).PubKey
	mapping := store.Mapping{Npub: nip19.EncodeNpub(author), Pubkey: author.Hex(), RepoID: "repo", Owner: author.Hex()[:39], RepoName: "repo", GiteaRepoID: 3, HookInstalled: true}
	clone := server.URL + "/" + mapping.Npub + "/repo.git"
	ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"relays", peerURL}, nostr.Tag{"clone", clone, peer.URL + "/repo.git"})
	var admission *repoadmission.Service
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}, RepositoriesDir: dir, Ledger: db, Listed: func(nostr.Event) bool { return true }, ResolveState: func(ctx context.Context, _ *nostr.Event) (store.Mapping, error) {
		// This is the production resolver outcome if an unrelated owner with
		// the same identifier already has a hosted, resolvable announcement.
		if _, visible, err := admission.Visible(ctx, ann); err != nil {
			return store.Mapping{}, err
		} else if !visible {
			return store.Mapping{}, nostrauthz.ErrUnauthorized
		}
		return db.GetMapping(ctx, mapping.Npub, mapping.RepoID)
	}}
	admission = repoadmission.New(db, lm, rules.Evaluate, nil, repoadmission.WithClock(clock), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stage")))
	h := NewHydrator(New(dir, nil, nil), admission, db, time.Hour)
	h.now = clock
	path := filepath.Join(dir, mapping.Owner, "repo.git")
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/orgs":
			if giteaAttempts.Add(1) == 1 && failProvision {
				http.Error(w, "fixture failure", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{}`))
		case "/api/v1/orgs/" + mapping.Owner + "/repos":
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if err := exec.CommandContext(r.Context(), "git", "init", "--bare", path).Run(); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 3, "name": "repo", "owner": map[string]string{"login": mapping.Owner}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer forge.Close()
	cfg := config.Config{GraspPublicURL: server.URL, GraspRelayURL: peerURL, RelayURLs: []string{peerURL}, GiteaRepositoriesDir: dir}
	provision := provisioner.New(cfg, db, db, nil, gitea.NewClient(forge.URL, "fixture"), nil, nil, h.sync.logger)
	h.SetAnnouncementProvisioner(provision.HandleParityAnnouncement)
	apiServer.SetPendingGit(h.ServePendingGit)
	apiServer.SetPendingGitLanding(h.PendingLanding)
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: ann}); accepted || err != nil {
		t.Fatalf("expected announcement hold: %v %v", accepted, err)
	}
	local := filepath.Join(dir, "local")
	fixtureGit(t, dir, "clone", clone, local)
	if got := fixtureGit(t, local, "for-each-ref"); got != "" {
		t.Fatalf("pending clone contained refs: %s", got)
	}
	if _, err := os.Stat(admission.HydrationStage(ann.ID)); !os.IsNotExist(err) {
		t.Fatalf("pending clone created staging: %v", err)
	}
	if got := fixtureGit(t, local, "branch", "--show-current"); got != "main" {
		t.Fatalf("pending protocol v2 clone HEAD: %s", got)
	}
	for ev := range admission.Query(ctx, nostr.Filter{IDs: []nostr.ID{ann.ID}}, 1) {
		t.Fatalf("held announcement was returned by REQ: %s", ev.ID)
	}
	if n, err := admission.Count(ctx, nostr.Filter{IDs: []nostr.ID{ann.ID}}); n != 0 || err != nil {
		t.Fatalf("held announcement became visible: %d %v", n, err)
	}
	for _, tc := range []struct {
		url  string
		want int
	}{
		{clone, 200},
		{clone + "/info/refs?service=git-receive-pack", 200},
		{server.URL + "/" + mapping.Npub + "/unknown.git/info/refs?service=git-upload-pack", 404},
	} {
		resp, err := server.Client().Get(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s: HTTP %d, want %d", tc.url, resp.StatusCode, tc.want)
		}
	}
	commit := func(message string) string {
		fixtureGit(t, local, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", message)
		return fixtureGit(t, local, "rev-parse", "HEAD")
	}
	wrong, oid := commit("wrong initial target"), commit("signed initial target")
	unsigned := exec.CommandContext(ctx, "git", "push", clone, "HEAD:refs/heads/main")
	unsigned.Dir = local
	if out, err := unsigned.CombinedOutput(); err == nil || !strings.Contains(string(out), "[remote rejected]") || !strings.Contains(string(out), "signed repository state") {
		t.Fatalf("unsigned pending push did not give a Git ref rejection: %v %s", err, out)
	}
	if _, err := os.Stat(admission.HydrationStage(ann.ID)); !os.IsNotExist(err) {
		t.Fatalf("unsigned pending push created staging: %v", err)
	}
	t.Run("unsigned preamble never spools", func(t *testing.T) {
		t.Setenv("TMPDIR", filepath.Join(dir, "no-such-spool-directory"))
		command := strings.Repeat("0", 40) + " " + oid + " refs/heads/main\x00report-status"
		preamble := strings.NewReader(fmt.Sprintf("%04x%s0000", 4+len(command), command))
		pack := unexpectedPackReader{t}
		r := httptest.NewRequest(http.MethodPost, clone+"/git-receive-pack", io.MultiReader(preamble, pack))
		r.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		w := httptest.NewRecorder()
		if !h.ServePendingGit(w, r, mapping.Npub, "repo", "git-receive-pack") || w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ng refs/heads/main") {
			t.Fatalf("unsigned receive did not reject from memory: %d %s", w.Code, w.Body.String())
		}
	})
	partial := hydrationEvent(t, nostr.KindRepositoryState, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", oid}, nostr.Tag{"refs/heads/missing", strings.Repeat("a", 40)})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: partial}); ok || err != nil {
		t.Fatalf("partial state should be held: %v %v", ok, err)
	}
	pushPartial := exec.CommandContext(ctx, "git", "push", clone, "HEAD:refs/heads/main")
	pushPartial.Dir = local
	if out, err := pushPartial.CombinedOutput(); err == nil || !strings.Contains(string(out), "[remote rejected]") {
		t.Fatalf("receiver acknowledged an incomplete state: %v %s", err, out)
	}
	if got := fixtureGit(t, local, "ls-remote", clone); got != "" {
		t.Fatalf("partial receive published ref(s): %s", got)
	}
	now.Add(time.Second.Milliseconds())
	const signedHead = "refs/heads/release" // not the default branch advertised by the pending repo
	state := hydrationEvent(t, nostr.KindRepositoryState, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"HEAD", signedHead}, nostr.Tag{signedHead, oid})
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: state}); accepted || err != nil {
		t.Fatalf("expected state hold: %v %v", accepted, err)
	}
	if _, _, ok, err := admission.PendingGitOffer(ctx, nostrauthz.RepositoryCoordinate{OwnerPubkey: author.Hex(), RepoID: "repo"}); !ok || err != nil {
		t.Fatalf("no staged receive offer: %v %v", ok, err)
	}
	resp, err := server.Client().Get(clone + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("held upload-pack HTTP %d", resp.StatusCode)
	}
	t.Run("PendingReadsDoNotConsumePushSlots", func(t *testing.T) {
		for range cap(h.pendingReadSlots) {
			h.pendingReadSlots <- struct{}{}
		}
		defer func() {
			for range cap(h.pendingReadSlots) {
				<-h.pendingReadSlots
			}
		}()
		for _, tc := range []struct {
			service string
			status  int
		}{{"upload", 503}, {"receive", 200}} {
			resp, err := server.Client().Get(clone + "/info/refs?service=git-" + tc.service + "-pack")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("%s: HTTP %d, want %d", tc.service, resp.StatusCode, tc.status)
			}
		}
	})
	t.Run("BodyDoesNotHoldExecutionSlot", func(t *testing.T) {
		stalled := stalledReceive{make(chan struct{}), make(chan struct{})}
		request := httptest.NewRequest(http.MethodPost, clone+"/git-receive-pack", stalled)
		request.Header.Set("Content-Type", "application/x-git-receive-pack-request")
		request.RemoteAddr = "192.0.2.8:3456"
		done := make(chan struct{})
		response := httptest.NewRecorder()
		go func() {
			defer close(done)
			h.ServePendingGit(response, request, mapping.Npub, "repo", "git-receive-pack")
		}()
		defer func() {
			close(stalled.release)
			<-done
			if response.Code != 400 {
				t.Errorf("interrupted body HTTP %d", response.Code)
			}
		}()
		select {
		case <-stalled.reading:
		case <-done:
			t.Fatal("fixture never read body")
		case <-time.After(5 * time.Second):
			t.Fatal("staging body never opened")
		}
		if held := len(h.receiveSlots); held != 0 {
			t.Fatalf("slow body held %d Git execution slots", held)
		}
		for _, attempt := range []struct {
			remote string
			want   int
		}{{"192.0.2.8:2345", 429}, {"192.0.2.9:2345", 200}} {
			req := httptest.NewRequest(http.MethodGet, clone+"/info/refs?service=git-receive-pack", nil)
			req.RemoteAddr = attempt.remote
			rec := httptest.NewRecorder()
			h.ServePendingGit(rec, req, mapping.Npub, "repo", "info/refs")
			if rec.Code != attempt.want {
				t.Fatalf("%s: %d want %d", attempt.remote, rec.Code, attempt.want)
			}
		}
	})
	bad := exec.CommandContext(ctx, "git", "push", clone, wrong+":"+signedHead)
	bad.Dir = local
	if out, err := bad.CombinedOutput(); err == nil || !strings.Contains(string(out), "does not match the held signed repository state") {
		t.Fatalf("wrong push: %v %s", err, out)
	}
	if _, err := os.Stat(admission.HydrationStage(ann.ID)); !os.IsNotExist(err) {
		t.Fatalf("failed upload left a staged repo: %v", err)
	}
	now.Add((3 * time.Minute).Milliseconds())
	if due, e := db.HydrationQueue(ctx, 1); e != nil || len(due) != 1 {
		t.Fatalf("due announcement: %v %v", due, e)
	} else {
		h.process(ctx, due[0])
	}
	if relayReads.Load() != 0 || giteaAttempts.Load() != 0 {
		t.Fatal("unsafe loopback clone or premature provisioning")
	}
	wantAttempts := int64(1)
	if failProvision {
		wantAttempts++
		push := exec.CommandContext(ctx, "git", "push", clone, "HEAD:"+signedHead)
		push.Dir = local
		if out, err := push.CombinedOutput(); err == nil || !strings.Contains(string(out), "409") {
			t.Fatalf("push acknowledged before successful provisioning: %v %s", err, out)
		}
		if got := fixtureGit(t, local, "ls-remote", clone); got != "" {
			t.Fatalf("pending view leaked staged refs: %s", got)
		}
		for range 2 { // install and admit the announcement, then its state
			rows, err := db.HydrationQueue(ctx, 1)
			if err != nil || len(rows) != 1 {
				t.Fatalf("missing durable recovery job: %v %v", rows, err)
			}
			when, attempts := h.process(ctx, rows[0])
			if err := db.FinishHydration(ctx, rows[0], when, attempts); err != nil {
				t.Fatal(err)
			}
		}
	} else {
		fixtureGit(t, local, "push", clone, "HEAD:"+signedHead)
	}
	// No hydration worker is running. A successful push must have already
	// admitted both events and installed the advertised branch and HEAD.
	if _, visible, err := admission.Visible(ctx, ann); err != nil || !visible {
		t.Fatalf("initial push didn't admit announcement: %v %v", visible, err)
	}
	if _, visible, err := admission.Visible(ctx, state); err != nil || !visible {
		t.Fatalf("initial push didn't admit state: %v %v", visible, err)
	}
	if _, err := os.Stat(admission.HydrationStage(ann.ID)); !os.IsNotExist(err) {
		t.Fatalf("placeholder not removed: %v", err)
	}
	if failProvision {
		if err := h.sync.ApplyGitFeed(ctx, admission, repoadmission.FeedItem{Event: state, Coordinate: nostrauthz.RepositoryCoordinate{OwnerPubkey: author.Hex(), RepoID: "repo"}, Visible: true}); err != nil {
			t.Fatal(err)
		}
	}
	if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", signedHead); got != oid {
		t.Fatalf("pushed tip = %s", got)
	}
	if got := fixtureGit(t, dir, "--git-dir", path, "symbolic-ref", "HEAD"); got != signedHead {
		t.Fatalf("pushed bare HEAD = %s, want %s", got, signedHead)
	}
	final := filepath.Join(dir, "verified-clone")
	fixtureGit(t, dir, "clone", "file://"+path, final)
	if got := fixtureGit(t, final, "rev-parse", "HEAD"); got != oid {
		t.Fatalf("verified clone tip: %s", got)
	}
	if relayReads.Load() != 0 || giteaAttempts.Load() != wantAttempts {
		t.Fatalf("pending push did not use local provisioning: relay=%d provision=%d", relayReads.Load(), giteaAttempts.Load())
	}
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: author.Hex(), RepoID: "repo"}
	if !failProvision {
		t.Run("same bare HEAD state through installed hook and hydration replay", func(t *testing.T) {
			const token = "test-hook-token"
			hookAPI := api.New(config.Config{AdminAPIToken: token}, nil, nil, db, h.sync.logger)
			var proofs atomic.Int64
			hookAPI.SetStateProposal(func(ctx context.Context, c nostrauthz.RepositoryCoordinate) (*nostr.Event, error) {
				ev, err := admission.GitPushState(ctx, c)
				if err == nil && c == coord && ev != nil && ev.ID == state.ID {
					proofs.Add(1)
				}
				return ev, err
			})
			proof := httptest.NewServer(hookAPI.GitHookHandler())
			defer proof.Close()
			tokenPath := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokenPath, []byte(token), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GRASP_HOOK_ADMIN_TOKEN_FILE", tokenPath)
			t.Setenv("GRASP_HOOK_STATE_URL", proof.URL)
			t.Setenv("GRASP_GIT_HOOK_SOCKET", "")
			hookPath := filepath.Join(t.TempDir(), "grasp-pre-receive")
			buildCtx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if out, err := exec.CommandContext(buildCtx, "go", "build", "-o", hookPath, "../../cmd/grasp-pre-receive").CombinedOutput(); err != nil {
				t.Fatalf("build hook: %v: %s", err, out)
			}
			installer := hooks.NewInstaller(dir, hookPath, "ws"+strings.TrimPrefix(server.URL, "http"))
			installer.SetHeldPRLookup(true)
			if err := installer.InstallAt(mapping.Owner, mapping.RepoName, mapping.Npub, mapping.RepoID); err != nil {
				t.Fatal(err)
			}
			// Remove the installed ref so this push must actually run the hook.
			fixtureGit(t, path, "update-ref", "-d", signedHead)
			fixtureGit(t, local, "push", path, oid+":"+signedHead)
			if got := proofs.Load(); got != 1 {
				t.Fatalf("hosted hook used the original signed state %d times, want 1", got)
			}
			// Simulate an unapplied placement and replay the queued hydration
			// job. The original bare-HEAD event must restore both parts.
			fixtureGit(t, path, "symbolic-ref", "HEAD", "refs/heads/main")
			fixtureGit(t, path, "update-ref", "-d", signedHead)
			jobs, err := db.HydrationQueue(t.Context(), 1)
			if err != nil || len(jobs) != 1 || jobs[0].Coordinate != coord.String() {
				t.Fatalf("missing hydration job for bare HEAD: %+v, %v", jobs, err)
			}
			h.process(t.Context(), jobs[0])
			if got := fixtureGit(t, path, "symbolic-ref", "HEAD"); got != signedHead {
				t.Fatalf("hydrated bare HEAD = %s, want %s", got, signedHead)
			}
			if got := fixtureGit(t, path, "rev-parse", signedHead); got != oid {
				t.Fatalf("hydrated tip = %s, want %s", got, oid)
			}
		})
	}
	prOID := commit("signed PR arriving after the event")
	pr := hydrationEvent(t, nostr.KindGitPullRequest, clock(), nostr.Tag{"a", coord.String()}, nostr.Tag{"c", prOID})
	ref := "refs/nostr/" + pr.ID.Hex()
	fixtureGit(t, path, "update-ref", ref, oid)
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: pr}); accepted || err != nil {
		t.Fatalf("PR expected a hidden hold: %v %v", accepted, err)
	}
	if tip, err := admission.HeldPRTip(ctx, coord, pr.ID); err != nil || tip != prOID {
		t.Fatalf("PR hook did not get the held signed tip: %q %v", tip, err)
	}
	other := nostrauthz.RepositoryCoordinate{OwnerPubkey: coord.OwnerPubkey, RepoID: "other"}
	if tip, err := admission.HeldPRTip(ctx, other, pr.ID); err != nil || tip != "" {
		t.Fatalf("PR hook leaked a tip across coordinates: %q %v", tip, err)
	}
	if got := fixtureGit(t, path, "for-each-ref", "--format=%(objectname)", ref); got != "" {
		t.Fatalf("mismatched provisional PR ref remains: %s", got)
	}
	if got := fixtureGit(t, path, "rev-parse", signedHead); got != oid {
		t.Fatalf("mismatch cleanup changed the hosted branch: %s", got)
	}
	mapping, err = db.GetMapping(ctx, mapping.Npub, mapping.RepoID)
	if err != nil {
		t.Fatal(err)
	}
	// Model the ref transaction winning a race after event admission.
	fixtureGit(t, path, "update-ref", ref, oid)
	if err := h.CompleteMappedReceive(ctx, mapping, ref); err == nil || !strings.Contains(err.Error(), "conflicts with its signed tip") {
		t.Fatalf("late mismatched ref acknowledged: %v", err)
	}
	if got := fixtureGit(t, path, "for-each-ref", "--format=%(objectname)", ref); got != "" {
		t.Fatalf("late mismatched PR ref remains: %s", got)
	}
	fixtureGit(t, path, "fetch", local, prOID)
	if err := h.CompleteMappedReceive(ctx, mapping, ref); err != nil {
		t.Fatal(err)
	}
	if _, visible, err := admission.Visible(ctx, pr); err != nil || !visible {
		t.Fatalf("completed mapped receive did not release PR: %v %v", visible, err)
	}
	// Native Git committed a wrong tip but its receive request was canceled
	// before completion. Durable Git feed replay, not the request, repairs it.
	fixtureGit(t, path, "update-ref", ref, oid, prOID)
	interrupted, cancel := context.WithCancel(ctx)
	cancel()
	if err := h.CompleteMappedReceive(interrupted, mapping, ref); err == nil {
		t.Fatal("canceled receive unexpectedly completed")
	}
	if err := h.sync.ApplyGitFeed(ctx, admission, repoadmission.FeedItem{Event: pr, Coordinate: coord, Visible: true}); err != nil {
		t.Fatal(err)
	}
	if got := fixtureGit(t, path, "rev-parse", ref); got != prOID {
		t.Fatalf("released PR ref at %s, want %s", got, prOID)
	}
	now.Add(time.Second.Milliseconds())
	develop := hydrationEvent(t, nostr.KindRepositoryState, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"HEAD", "refs/heads/develop"}, nostr.Tag{"refs/heads/develop", oid})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: develop}); err != nil || !ok {
		t.Fatalf("bare HEAD state not admitted: %v %v", ok, err)
	}
	if err := h.sync.ApplyGitFeed(ctx, admission, repoadmission.FeedItem{Event: develop, Coordinate: coord, Visible: true}); err != nil {
		t.Fatal(err)
	}
	if got := fixtureGit(t, path, "symbolic-ref", "HEAD"); got != "refs/heads/develop" {
		t.Fatalf("bare signed HEAD was not applied: %s", got)
	}
}

func TestHydrationReadinessFollowsRealInstallVolume(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	a := repoadmission.New(db, lm, nil, nil, repoadmission.WithHydrationStaging(filepath.Join(dir, "staging")))
	repoRoot := filepath.Join(dir, "git")
	if err := os.Mkdir(repoRoot, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, dir, "init", "--bare", filepath.Join(repoRoot, "repo.git"))
	// A provisioned mapping must also have a writable installation database.
	if err := db.UpsertMapping(ctx, store.Mapping{Npub: "owner", Pubkey: strings.Repeat("a", 64), RepoID: "repo", Owner: "org", RepoName: "repo", GiteaRepoID: 1, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	h := NewHydrator(New(repoRoot, nil, nil), a, db, time.Hour)
	h.SetAnnouncementProvisioner(func(context.Context, *nostr.Event, string) error { return nil })
	var now atomic.Int64
	h.now = func() time.Time { return time.UnixMilli(now.Load()) }
	alarms := make(chan chan time.Time, 16)
	h.timer = func(time.Duration) (<-chan time.Time, func()) {
		c := make(chan time.Time, 1)
		alarms <- c
		return c, func() {}
	}
	updates := make(chan bool, 8)
	h.SetReady(func(ok bool) { updates <- ok })
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	defer func() { cancel(); <-done }()
	ready := func(want bool) {
		t.Helper()
		select {
		case got := <-updates:
			if got != want {
				t.Fatalf("readiness=%v want %v", got, want)
			}
		case <-ctx.Done():
			t.Fatal("readiness did not change")
		}
	}
	tick := func() {
		t.Helper()
		select {
		case alarm := <-alarms:
			now.Add(hydrationHealthInterval.Milliseconds())
			alarm <- h.now()
		case <-ctx.Done():
			t.Fatal("no probe timer")
		}
	}
	ready(false)
	path := filepath.Join(repoRoot, "org", "repo.git")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, dir, "init", "--bare", path)
	tick()
	ready(true)
	if err := os.Rename(filepath.Join(path, "objects"), filepath.Join(path, "broken")); err != nil {
		t.Fatal(err)
	}
	tick()
	tick()
	ready(false)
	// A mapping may outlive its physical Git view when lifecycle unserves
	// it. Missing objects at a non-served coordinate are not a service fault.
	coord := "30617:" + strings.Repeat("a", 64) + ":repo"
	if err := db.WriteAdmission(ctx, store.AdmissionRecord{ID: strings.Repeat("b", 64), Kind: 30617, Coordinate: coord, Phase: "held", Disposition: "listed", Raw: []byte(`{}`), Parents: `[]`}, &store.PurgatoryEvent{Pubkey: strings.Repeat("a", 64), DTag: "repo", AcceptedAt: h.now()}, nil, h.now()); err != nil {
		t.Fatal(err)
	}
	tick()
	ready(true)
}

func TestDiscoveryDoesNotSeedHostedRelayCoverage(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coord := "30617:" + strings.Repeat("a", 64) + ":repo"
	row := store.AdmissionRecord{ID: strings.Repeat("b", 64), Kind: 30617, Coordinate: coord, Phase: "intent", Disposition: "maintainer", Raw: []byte(`{}`), Parents: `[]`}
	if err := db.WriteAdmission(ctx, row, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.FinishAdmission(ctx, row, false); err != nil {
		t.Fatal(err)
	}
	p := subscriptionPlanner{admission: repoadmission.New(db, nil, nil, nil)}
	base := map[string]acceptedTarget{"discovery": {coordinate: coord}, "normal": {coordinate: "30617:" + strings.Repeat("c", 64) + ":repo"}}
	mailbox := map[string]acceptedTarget{"discovery": {coordinate: coord}}
	if err := p.excludeDiscoveryOnly(ctx, base, mailbox); err != nil {
		t.Fatal(err)
	}
	if len(base) != 1 || base["normal"].coordinate == "" || len(mailbox) != 0 {
		t.Fatalf("discovery remained in hosted coverage: %v %v", base, mailbox)
	}
}

func TestHeldPlannerClosesAtFinalExpiry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	requested := make(chan struct{}, 1)
	closed := make(chan struct{}, 1)
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			w.Header().Set("Content-Type", "application/nostr+json")
			_, _ = w.Write([]byte(`{"supported_nips":[]}`))
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		defer func() { closed <- struct{}{} }()
		for {
			_, raw, err := c.Read(ctx)
			if err != nil {
				return
			}
			var frame []json.RawMessage
			if json.Unmarshal(raw, &frame) != nil || len(frame) < 2 || string(frame[0]) != `"REQ"` {
				continue
			}
			select {
			case requested <- struct{}{}:
			default:
			}
			eose, _ := json.Marshal([]json.RawMessage{json.RawMessage(`"EOSE"`), frame[1]})
			if c.Write(ctx, websocket.MessageText, eose) != nil {
				return
			}
		}
	}))
	defer ws.Close()
	endpoint := "ws" + strings.TrimPrefix(ws.URL, "http")
	client, err := relay.NewClientForEndpoint(endpoint, ws.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err := lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	start := time.Unix(1000, 0)
	var ms atomic.Int64
	ms.Store(start.UnixMilli())
	now := func() time.Time { return time.UnixMilli(ms.Load()) }
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}, Ledger: db, Listed: func(nostr.Event) bool { return true }}
	admission := repoadmission.New(db, lm, rules.Evaluate, nil, repoadmission.WithClock(now), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(dir))
	event := hydrationEvent(t, nostr.KindRepositoryAnnouncement, start, nostr.Tag{"d", "repo"}, nostr.Tag{"relays", endpoint})
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: event}); ok || err != nil {
		t.Fatalf("hold: %v %v", ok, err)
	}
	elapsed := make(chan time.Time, 1)
	planned := make(chan time.Duration, 2)
	p := &subscriptionPlanner{client: client, admission: admission, store: db, logger: New(dir, nil, nil).logger, clock: plannerClock{now, realWait}, dialing: make(chan struct{}, 8), history: make(chan struct{}, 8), spacing: make(chan struct{}, 1), accepted: make(map[nostr.ID]bool), expiryTimer: func(d time.Duration) (<-chan time.Time, func()) { planned <- d; return elapsed, func() {} }}
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, nil) }()
	defer func() { cancel(); <-done }()
	select {
	case <-requested:
	case <-ctx.Done():
		t.Fatal("held state subscription never opened")
	}
	select {
	case delay := <-planned:
		if delay != 24*time.Hour+30*time.Minute {
			t.Fatalf("expiry delay %s", delay)
		}
	case <-ctx.Done():
		t.Fatal("no final expiry timer")
	}
	ms.Store(start.Add(24*time.Hour + 30*time.Minute).UnixMilli())
	elapsed <- now()
	select {
	case <-closed:
	case <-ctx.Done():
		t.Fatal("held peer still open after final expiry")
	}
}

func TestGRASP02HistoryLiveHydration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.Mkdir(source, 0700); err != nil {
		t.Fatal(err)
	}
	fixtureGit(t, source, "init", "-b", "main")
	commit := func(label string) string {
		fixtureGit(t, source, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", label)
		return fixtureGit(t, source, "rev-parse", "HEAD")
	}
	oid1, oid2 := commit("history"), commit("live")
	fixtureGit(t, dir, "clone", "--bare", source, "peer.git")
	fixtureGit(t, dir, "--git-dir", filepath.Join(dir, "peer.git"), "update-ref", "refs/heads/history", oid1)
	gitPeer := httptest.NewTLSServer(&cgi.Handler{Path: filepath.Join(fixtureGit(t, dir, "--exec-path"), "git-http-backend"), Dir: dir, Env: []string{"GIT_PROJECT_ROOT=" + dir, "GIT_HTTP_EXPORT_ALL=1"}, InheritEnv: []string{"PATH"}})
	defer gitPeer.Close()
	gitURL := gitPeer.URL + "/peer.git"
	var retained atomic.Pointer[nostr.Event]
	var requests atomic.Int64
	scoped := make(chan nostr.Filter, 64)
	peer := khatru.NewRelay()
	peer.Info.AddSupportedNIP("45")
	peer.Count = func(_ context.Context, f nostr.Filter) (uint32, error) {
		if e := retained.Load(); e != nil && f.Matches(*e) {
			return 1, nil
		}
		return 0, nil
	}
	peer.OnRequest = func(_ context.Context, f nostr.Filter) (bool, string) {
		requests.Add(1)
		select {
		case scoped <- f:
		default:
		}
		return false, ""
	}
	peer.QueryStored = func(_ context.Context, f nostr.Filter) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if e := retained.Load(); e != nil && !f.LimitZero && f.Matches(*e) {
				yield(*e)
			}
		}
	}
	ws := httptest.NewServer(peer)
	defer ws.Close()
	endpoint := "ws" + strings.TrimPrefix(ws.URL, "http")
	client, err := relay.NewClientForEndpoint(endpoint, ws.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	var simulated atomic.Int64
	start := time.Now().Truncate(time.Second)
	simulated.Store(start.UnixMilli())
	clock := func() time.Time { return time.UnixMilli(simulated.Load()) }
	ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, start, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", gitURL}, nostr.Tag{"relays", endpoint})
	coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: ann.PubKey.Hex(), RepoID: "repo"}
	state := hydrationEvent(t, nostr.KindRepositoryState, start.Add(31*time.Minute), nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", oid1}, nostr.Tag{"HEAD", "ref: refs/heads/main"})
	retained.Store(&state)
	mapping := store.Mapping{Npub: nip19.EncodeNpub(ann.PubKey), Pubkey: ann.PubKey.Hex(), RepoID: "repo", Owner: "owner", RepoName: "repo", GiteaRepoID: 1, HookInstalled: true}
	path := filepath.Join(dir, "owner", "repo.git")
	open := func() (*store.SQLiteStore, *lmdb.LMDBBackend, *repoadmission.Service) {
		db, err := store.Open(filepath.Join(dir, "ledger.sqlite"))
		if err != nil {
			t.Fatal(err)
		}
		lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
		if err := lm.Init(); err != nil {
			t.Fatal(err)
		}
		var admission *repoadmission.Service
		rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}, RepositoriesDir: dir, Ledger: db, Listed: func(nostr.Event) bool { return true }, Query: func(c context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] { return admission.Query(c, f, n) }, ResolveState: func(c context.Context, _ *nostr.Event) (store.Mapping, error) {
			if _, ok, err := admission.Visible(c, ann); err != nil {
				return store.Mapping{}, err
			} else if !ok {
				return store.Mapping{}, nostrauthz.ErrAuthorityUnavailable
			}
			return db.GetMapping(c, mapping.Npub, mapping.RepoID)
		}}
		admission = repoadmission.New(db, lm, rules.Evaluate, nil, repoadmission.WithClock(clock), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "stages")))
		return db, lm, admission
	}
	db, lm, admission := open()
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: ann, Origin: repoadmission.Sync}); err != nil || accepted {
		t.Fatalf("announcement hold: accepted=%v err=%v", accepted, err)
	}
	simulated.Store(start.Add(30 * time.Minute).UnixMilli())
	if work, err := db.HydrationQueue(ctx, 1); err != nil || len(work) != 1 {
		t.Fatalf("durable hold work: %v %v", work, err)
	}
	lm.Close()
	db.Close()
	db, lm, admission = open()
	defer lm.Close()
	defer db.Close()
	service := New(dir, nil, nil)
	h := NewHydrator(service, admission, db, time.Hour)
	h.now = clock
	h.git.budget.now = clock
	h.git.client = gitPeer.Client()
	h.SetAnnouncementProvisioner(func(c context.Context, _ *nostr.Event, _ string) error {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		cmd := exec.CommandContext(c, "git", "init", "--bare", path)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Logf("init: %s", out)
			return err
		}
		return db.UpsertMapping(c, mapping)
	})
	// Drive the soft expiry before the late state is delivered.
	job, err := db.HydrationQueue(ctx, 1)
	if err != nil || len(job) != 1 {
		t.Fatalf("restored hydration job: %v %v", job, err)
	}
	next, _ := h.process(ctx, job[0])
	if !next.Equal(start.Add(30*time.Minute + 24*time.Hour)) {
		t.Fatalf("soft expiry until %s", next)
	}
	if _, ok, _ := admission.Visible(ctx, ann); ok {
		t.Fatal("held announcement leaked")
	}
	simulated.Store(start.Add(31 * time.Minute).UnixMilli())
	run, cancelRun := context.WithCancel(ctx)
	plannerDone := make(chan error, 1)
	coverageWake := make(chan struct{}, 1)
	go func() {
		plannerDone <- service.RunSubscriptionsWithPolicy(run, client, admission, db, nil, func(bool, bool) {
			select {
			case coverageWake <- struct{}{}:
			default:
			}
		})
	}()
	defer func() { cancelRun(); <-plannerDone }()
	receive := func() nostr.Filter {
		t.Helper()
		select {
		case f := <-scoped:
			return f
		case <-ctx.Done():
			t.Fatal("no planner REQ")
			return nostr.Filter{}
		}
	}
	first := receive()
	if len(first.Kinds) != 1 || first.Kinds[0] != nostr.KindRepositoryState || len(first.Authors) != 1 || first.Authors[0] != ann.PubKey || len(first.Tags["d"]) != 1 || first.Tags["d"][0] != "repo" {
		t.Fatalf("scope not state-only: %s", first.String())
	}
	awaitPhase := func(id nostr.ID, phase string) {
		t.Helper()
		for {
			wake := admission.SyncPrerequisiteChanges()
			if a, e := db.Admission(ctx, id.Hex()); e == nil && a.Phase == phase {
				return
			}
			select {
			case <-wake:
			case <-ctx.Done():
				t.Fatalf("event %s never entered %s", id, phase)
			}
		}
	}
	awaitPhase(state.ID, "held")
	simulated.Store(clock().Add(time.Second).UnixMilli())
	for range 2 {
		work, e := db.HydrationQueue(ctx, 1)
		if e != nil || len(work) != 1 {
			t.Fatalf("due hydration: %v %v", work, e)
		}
		when, attempts := h.process(ctx, work[0])
		if e := db.FinishHydration(ctx, work[0], when, attempts); e != nil {
			t.Fatal(e)
		}
	}
	awaitPhase(ann.ID, "active")
	awaitPhase(state.ID, "active")
	// Drive the same accepted-feed handoff as the bridge before replaying
	// the admitted ref view. The worker never applies a held state directly.
	consumeCtx, stopConsume := context.WithCancel(ctx)
	fed := make(chan nostr.ID, 16)
	consumeDone := make(chan struct{})
	go func() {
		defer close(consumeDone)
		admission.RunConsumer(consumeCtx, "fixture-git", service.logger, func(c context.Context, item repoadmission.FeedItem) error {
			if err := h.Accept(c, item); err != nil {
				return err
			}
			select {
			case fed <- item.Event.ID:
			case <-c.Done():
			}
			return nil
		})
	}()
	defer func() { stopConsume(); <-consumeDone }()
	awaitFeed := func(id nostr.ID) {
		t.Helper()
		for {
			select {
			case got := <-fed:
				if got == id {
					return
				}
			case <-ctx.Done():
				t.Fatalf("no Git feed item for %s", id)
			}
		}
	}
	applyQueued := func() {
		t.Helper()
		work, e := db.HydrationQueue(ctx, 1)
		if e != nil || len(work) != 1 {
			t.Fatalf("no Git feed work: %v %v", work, e)
		}
		when, attempts := h.process(ctx, work[0])
		if e := db.FinishHydration(ctx, work[0], when, attempts); e != nil {
			t.Fatal(e)
		}
	}
	awaitFeed(state.ID)
	applyQueued()
	if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", "refs/heads/main"); got != oid1 {
		t.Fatalf("history state ref = %s", got)
	}
	// Wait for the opened collaboration scope, then send a live PR whose
	// commit exists on the peer but was not needed by the initial state.
	for {
		f := receive()
		if !f.LimitZero && len(f.Tags["a"]) > 0 {
			break
		}
	}
	expiry := clock().Add(3 * time.Hour)
	pr := hydrationEvent(t, nostr.KindGitPullRequest, clock(), nostr.Tag{"a", coordinate.String()}, nostr.Tag{"c", oid2}, nostr.Tag{"clone", gitURL}, nostr.Tag{"expiration", strconv.FormatInt(expiry.Unix(), 10)})
	peer.BroadcastEvent(pr)
	awaitPhase(pr.ID, "held")
	simulated.Store(clock().Add(time.Second).UnixMilli())
	work, e := db.HydrationQueue(ctx, 1)
	if e != nil || len(work) != 1 {
		t.Fatalf("PR work: %v %v", work, e)
	}
	when, attempts := h.process(ctx, work[0])
	if e := db.FinishHydration(ctx, work[0], when, attempts); e != nil {
		t.Fatal(e)
	}
	awaitPhase(pr.ID, "active")
	awaitFeed(pr.ID)
	applyQueued()
	if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", "refs/nostr/"+pr.ID.Hex()); got != oid2 {
		t.Fatalf("PR ref = %s", got)
	}
	newest := hydrationEvent(t, nostr.KindRepositoryState, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", oid2}, nostr.Tag{"refs/heads/pr", oid2})
	if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: newest}); err != nil || !accepted {
		t.Fatalf("git-first state: accepted=%v err=%v", accepted, err)
	}
	awaitFeed(newest.ID)
	applyQueued()
	if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", "refs/heads/main"); got != oid2 {
		t.Fatalf("git-first state ref = %s", got)
	}
	// Leave the real planner connected. Wait for proof of the PR-expanded
	// topology so any timed or duplicate REQ during Git repair is observable.
	normalized, _ := relay.NormalizeEndpoint(endpoint)
	expected := planSubscriptions(map[string]acceptedTarget{ann.ID.Hex(): {ann, coordinate.String()}, pr.ID.Hex(): {pr, coordinate.String()}}, nil)[normalized]
	for {
		covered := len(expected) > 0
		for hash := range expected {
			f, e := db.LoadRelayFrontier(ctx, normalized, hash)
			covered = covered && e == nil && f.HistoryComplete
		}
		if covered {
			break
		}
		select {
		case <-coverageWake:
		case <-ctx.Done():
			t.Fatal("PR-expanded live/retained scopes never became ready")
		}
	}
	reflected := []string{"refs/heads/grasp-reflected/" + pr.ID.Hex(), "refs/heads/old-custom-pr-head"}
	if _, e := db.RecordReflectedEvent(ctx, store.ReflectedEvent{NostrEventID: pr.ID.Hex(), GiteaRepoID: mapping.GiteaRepoID, GiteaIndex: 2, HeadBranch: "old-custom-pr-head", Kind: int(nostr.KindGitPullRequest)}); e != nil {
		t.Fatal(e)
	}
	for _, ref := range reflected {
		fixtureGit(t, dir, "--git-dir", path, "update-ref", ref, oid1)
	}
	if requests.Load() == 0 {
		t.Fatal("fixture never queried relay")
	}
	t.Run("HourlyGitOnlyDrivenClock", func(t *testing.T) {
		before := requests.Load()
		var legacyReads atomic.Int64
		service.queryRelay = func(context.Context, string, nostr.Filter) ([]*nostr.Event, error) {
			legacyReads.Add(1)
			return nil, nil
		}
		type alarm struct {
			delay time.Duration
			fire  chan time.Time
			idle  bool
		}
		select {
		case <-h.wake:
		default:
		}
		alarms := make(chan alarm, 16)
		h.timer = func(delay time.Duration) (<-chan time.Time, func()) {
			fire := make(chan time.Time, 1)
			jobs, e := db.HydrationQueue(ctx, 1)
			alarms <- alarm{delay, fire, e == nil && len(jobs) == 0}
			return fire, func() {}
		}
		worker, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- h.Run(worker) }()
		defer func() { stop(); <-done }()
		idle := func() alarm {
			t.Helper()
			for {
				select {
				case a := <-alarms:
					if a.idle {
						return a
					}
				case <-ctx.Done():
					t.Fatal("hydration did not reach idle")
				}
			}
		}
		a := idle()
		if a.delay != time.Hour {
			t.Fatalf("timer=%s", a.delay)
		}
		fixtureGit(t, dir, "--git-dir", path, "update-ref", "-d", "refs/heads/main")
		simulated.Store(clock().Add(time.Hour).UnixMilli())
		a.fire <- clock()
		_ = idle()
		if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", "refs/heads/main"); got != oid2 {
			t.Fatalf("hourly repair ref = %s", got)
		}
		if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", "refs/heads/pr"); got != oid2 {
			t.Fatalf("signed branch pr not applied: %s", got)
		}
		for _, ref := range reflected {
			if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", ref); got != oid1 {
				t.Fatalf("repair lost reflected head %s", ref)
			}
		}
		if requests.Load() != before || legacyReads.Load() != 0 {
			t.Fatalf("Git timer caused relay acquisition: before=%d after=%d legacy=%d", before, requests.Load(), legacyReads.Load())
		}
	})
	t.Run("PRRefRetention", func(t *testing.T) {
		// A compacted expired non-PR journal row is not a match and must
		// not abort this repository's scan before the real PR is inspected.
		id := strings.Repeat("b", 64)
		if err := db.WriteAdmission(ctx, store.AdmissionRecord{ID: id, Coordinate: coordinate.String(), Kind: int(nostr.KindRepositoryAnnouncement), Created: 1, Raw: []byte(`{}`), Phase: "held", Received: clock().UnixMilli()}, &store.PurgatoryEvent{AcceptedAt: clock()}, nil); err != nil {
			t.Fatal(err)
		}
		if err := db.ExpireHydrationHold(ctx, id, clock()); err != nil {
			t.Fatal(err)
		}
		unmatched := "refs/nostr/" + id
		fixtureGit(t, dir, "--git-dir", path, "update-ref", unmatched, oid1)
		sweep := func() {
			t.Helper()
			if err := admission.ReapParityRefs(ctx, dir); err != nil {
				t.Fatal(err)
			}
		}
		sweep()
		simulated.Store(clock().Add(21 * time.Minute).UnixMilli())
		sweep()
		if err := exec.Command("git", "--git-dir", path, "show-ref", "--verify", unmatched).Run(); err == nil {
			t.Fatal("unmatched push was not reaped")
		}
		prRef := "refs/nostr/" + pr.ID.Hex()
		if got := fixtureGit(t, dir, "--git-dir", path, "rev-parse", prRef); got != oid2 {
			t.Fatal("live PR reaped")
		}
		simulated.Store(expiry.UnixMilli())
		sweep()
		if err := exec.Command("git", "--git-dir", path, "show-ref", "--verify", prRef).Run(); err == nil {
			t.Fatal("expired PR kept Git ref")
		}
	})
}
