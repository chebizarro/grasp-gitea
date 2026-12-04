//go:build full

package proactivesync

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestGRASP05ArchiveAdmission(t *testing.T) {
	t.Run("disposition_precedence", testArchiveDisposition)
	t.Run("hydrate_serve_guard_replace_and_blacklist", testArchiveHydration)
}

func testArchiveDisposition(t *testing.T) {
	now := time.Now()
	identity := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now)
	npub := nip19.EncodeNpub(identity.PubKey)
	ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://MiRrOr.Example.:443/" + npub + "/repo.git"})
	root := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: ann.CreatedAt, Tags: nostr.Tags{{"d", "repo"}, {"maintainers", ann.PubKey.Hex()}}}
	if err := root.Sign([32]byte{31: 18}); err != nil {
		t.Fatal(err)
	}
	self := hydrationEvent(t, nostr.KindRepositoryAnnouncement, now.Add(-time.Second), nostr.Tag{"d", "repo"}, nostr.Tag{"maintainers", ann.PubKey.Hex()})
	for _, tc := range []struct {
		name                                 string
		lists                                config.ArchiveLists
		all, listed, maintainer, priorListed bool
		want                                 string
	}{
		{name: "npub", lists: config.ArchiveLists{Whitelist: []string{npub}}, want: "archive"},
		{name: "coordinate", lists: config.ArchiveLists{Whitelist: []string{npub + "/repo"}}, want: "archive"},
		{name: "identifier", lists: config.ArchiveLists{Whitelist: []string{"repo"}}, want: "archive"},
		{name: "archive_all", all: true, want: "archive"},
		{name: "service_hostname", lists: config.ArchiveLists{Services: []string{"mirror.example"}}, want: "archive"},
		{name: "not_a_domain_suffix", lists: config.ArchiveLists{Services: []string{"example"}}},
		{name: "other_coordinate", lists: config.ArchiveLists{Whitelist: []string{npub + "/other"}}},
		{name: "listed_before_maintainer_and_archive", all: true, listed: true, maintainer: true, want: "listed"},
		{name: "maintainer_before_archive", all: true, maintainer: true, want: "maintainer"},
		{name: "no_match_or_self_upgrade"},
		{name: "delisting_cannot_inherit_writes", all: true, maintainer: true, priorListed: true, want: "archive"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "ledger.sqlite"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			pc := config.ParityConfig{GRASP02Enabled: true, GRASP05Enabled: true, GRASPArchiveAll: tc.all}
			lists := tc.lists
			rules := repoadmission.Rules{Config: pc, Ledger: db, ArchiveLists: func() config.ArchiveLists { return lists }, Listed: func(ev nostr.Event) bool {
				return ev.ID == ann.ID && tc.listed || ev.ID == root.ID && tc.maintainer || ev.ID == self.ID && tc.priorListed
			}, Query: func(context.Context, nostr.Filter, int) iter.Seq[nostr.Event] {
				return slices.Values([]nostr.Event{self, root})
			}}
			eval := func(want string, blacklisted bool) {
				t.Helper()
				d, err := rules.Evaluate(t.Context(), repoadmission.Input{Event: ann, Origin: repoadmission.Sync})
				if want == "" {
					if !errors.Is(err, repoadmission.ErrRejected) || blacklisted && !strings.Contains(err.Error(), "blacklisted") {
						t.Fatalf("expected rejection (blacklisted=%v), got %+v %v", blacklisted, d, err)
					}
				} else if err != nil || d.Disposition != want {
					t.Fatalf("disposition %q err %v; want %q", d.Disposition, err, want)
				}
			}
			eval(tc.want, false)
			for _, entry := range []string{npub, npub + "/repo", "repo"} {
				lists.Blacklist = []string{entry}
				// Matching explicit repo whitelist must not override the blacklist.
				rules.Config.GRASPRepoWhitelist = []string{"repo"}
				eval("", true)
			}
		})
	}
	t.Run("npub_rule_is_not_an_identifier_rule", func(t *testing.T) {
		lookalike := root
		lookalike.Tags = nostr.Tags{{"d", npub}}
		if err := lookalike.Sign([32]byte{31: 18}); err != nil {
			t.Fatal(err)
		}
		lists := config.ArchiveLists{Whitelist: []string{npub}, Blacklist: []string{npub}}
		rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true, GRASP05Enabled: true}, ArchiveLists: func() config.ArchiveLists { return lists }}
		if _, err := rules.Evaluate(t.Context(), repoadmission.Input{Event: lookalike}); !errors.Is(err, repoadmission.ErrRejected) || strings.Contains(err.Error(), "blacklisted") {
			t.Fatalf("owner selector matched another owner's identifier: %v", err)
		}
		c := nostrauthz.RepositoryCoordinate{OwnerPubkey: lookalike.PubKey.Hex(), RepoID: npub}
		if repoadmission.ArchiveBlacklist(rules.ArchiveLists)(c.String()) {
			t.Fatal("live owner blacklist matched another owner's identifier")
		}
		rules.Config.GRASP05Enabled = false
		rules.Config.GRASPRepoBlacklist = lists.Blacklist
		if _, err := rules.Evaluate(t.Context(), repoadmission.Input{Event: lookalike}); err == nil || !strings.Contains(err.Error(), "blacklisted") {
			t.Fatalf("W5-off blacklist matcher changed: %v", err)
		}
	})
}

func testArchiveHydration(t *testing.T) {
	const identifier = "Repo"
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	fixtureGit(t, dir, "init", "-b", "main", source)
	fixtureGit(t, source, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "archive me")
	oid := fixtureGit(t, source, "rev-parse", "HEAD")
	fixtureGit(t, dir, "clone", "--bare", source, "peer.git")
	serveGit := func(root string) *cgi.Handler {
		return &cgi.Handler{Path: filepath.Join(fixtureGit(t, dir, "--exec-path"), "git-http-backend"), Dir: root, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}, InheritEnv: []string{"PATH"}}
	}
	var gitRequests atomic.Int64
	upstream := serveGit(dir)
	peer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gitRequests.Add(1); upstream.ServeHTTP(w, r) }))
	defer peer.Close()
	db, err := store.Open(filepath.Join(dir, "ledger.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "lmdb")}
	if err = lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	start := time.Now().Truncate(time.Second)
	var simulated atomic.Int64
	simulated.Store(start.UnixMilli())
	clock := func() time.Time { return time.UnixMilli(simulated.Load()) }
	gitURL := peer.URL + "/peer.git"
	subscribed, disconnected := make(chan struct{}, 1), make(chan struct{}, 1)
	connected := make(chan struct{}, 1)
	var retained atomic.Pointer[nostr.Event]
	signal := func(ch chan struct{}) {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	relayPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.Header().Set("Content-Type", "application/nostr+json")
			_, _ = w.Write([]byte(`{"supported_nips":[]}`))
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		signal(connected)
		defer signal(disconnected)
		for {
			_, raw, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var frame []json.RawMessage
			if err = json.Unmarshal(raw, &frame); err != nil || len(frame) < 3 || string(frame[0]) != `"REQ"` {
				continue
			}
			var f nostr.Filter
			if err = json.Unmarshal(frame[2], &f); err == nil && slices.Contains(f.Kinds, nostr.KindRepositoryState) && slices.Contains(f.Tags["d"], identifier) {
				if slices.Contains(f.Kinds, nostr.KindRepositoryAnnouncement) {
					signal(subscribed)
				}
				if ev := retained.Load(); ev != nil && !f.LimitZero && f.Matches(*ev) {
					data, err := json.Marshal(ev)
					if err != nil {
						return
					}
					// Overlapping retained deliveries must not duplicate demand.
					for range 2 {
						if err = conn.Write(ctx, websocket.MessageText, []byte(`["EVENT",`+string(frame[1])+`,`+string(data)+`]`)); err != nil {
							return
						}
					}
				}
			}
			if err = conn.Write(ctx, websocket.MessageText, []byte(`["EOSE",`+string(frame[1])+`]`)); err != nil {
				return
			}
		}
	}))
	defer relayPeer.Close()
	remoteRelay := "ws" + strings.TrimPrefix(relayPeer.URL, "http")
	ann := hydrationEvent(t, nostr.KindRepositoryAnnouncement, start, nostr.Tag{"d", identifier}, nostr.Tag{"clone", gitURL}, nostr.Tag{"relays", remoteRelay})
	state := hydrationEvent(t, nostr.KindRepositoryState, start, nostr.Tag{"d", identifier}, nostr.Tag{"refs/heads/main", oid}, nostr.Tag{"HEAD", "ref: refs/heads/main"})
	npub, owner := nip19.EncodeNpub(ann.PubKey), ann.PubKey.Hex()[:39]
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: ann.PubKey.Hex(), RepoID: identifier}
	repoPath := filepath.Join(dir, owner, "repo.git")
	backendGit := serveGit(dir)
	var nativeWrites, unmappedWriteStatus atomic.Int64
	var created, archived, failArchive atomic.Bool
	failArchive.Store(true)
	var bridgeHandler http.Handler
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case (r.Method == http.MethodPost && r.URL.Path == "/api/v1/orgs") || (r.Method == http.MethodGet && r.URL.Path == "/api/v1/orgs/"+owner):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/orgs/"+owner+"/repos":
			if err := os.MkdirAll(filepath.Dir(repoPath), 0700); err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			if out, err := exec.CommandContext(r.Context(), "git", "init", "--bare", repoPath).CombinedOutput(); err != nil {
				http.Error(w, string(out), 500)
				return
			}
			created.Store(true)
			// The backend now has a repository but hasn't returned its ID to the
			// provisioner. A Git/API mutation must not reach it in this window.
			rec := httptest.NewRecorder()
			bridgeHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/v1/repos/"+owner+"/repo/contents/file", nil))
			unmappedWriteStatus.Store(int64(rec.Code))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":11,"name":"repo"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/"+owner+"/repo":
			if !created.Load() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 11, "name": identifier, "archived": archived.Load()})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/repos/"+owner+"/repo":
			var patch struct {
				Archived bool `json:"archived"`
			}
			if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			if patch.Archived && failArchive.Load() {
				http.Error(w, "archive rejected by fixture", 503)
				return
			}
			archived.Store(patch.Archived)
			w.WriteHeader(204)
		case r.URL.Path == "/api/v1/repos/"+owner+"/repo/contents/file":
			if archived.Load() {
				http.Error(w, "Gitea archived", 423)
				return
			}
			nativeWrites.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			backendGit.ServeHTTP(w, r)
		}
	}))
	defer forge.Close()
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASP05Enabled: true, GRASPArchiveReadOnly: true, GRASPArchiveWhitelist: []string{identifier}, GRASPArchiveMaxRepos: 3, GRASPArchiveMaxBytes: 8 << 20}, GiteaRepositoriesDir: dir, GiteaURL: forge.URL, ClonePrefix: forge.URL, GraspRelayURL: "wss://local.test", FullProxyEnabled: true, AdminAPIToken: "fixture", DBPath: filepath.Join(dir, "ledger.sqlite")}
	service := New(dir, nil, nil)
	apiServer := api.New(cfg, nil, nil, db, service.logger)
	bridge := httptest.NewServer(apiServer.Handler())
	defer bridge.Close()
	cfg.GraspPublicURL = bridge.URL
	proxy, err := giteaproxy.New(giteaproxy.Config{GiteaURL: forge.URL, PublicURL: bridge.URL, FullProxy: true, GitBackendUser: "fixture", GitBackendPassword: "fixture"}, nil, gitea.NewClient(forge.URL, "fixture"), nil, service.logger)
	if err != nil {
		t.Fatal(err)
	}
	apiServer.SetGiteaProxy(proxy)
	bridgeHandler = apiServer.Handler()
	cfg.ProfileSyncInterval, cfg.ProfileSyncWorkers, cfg.EmbeddedRelay = time.Minute, 1, true
	policyFile := filepath.Join(dir, "policy.json")
	policies, err := policy.Open(policyFile, cfg)
	if err != nil {
		t.Fatal(err)
	}
	lists := func() config.ArchiveLists { return policies.Current().Archive }
	db.ConfigureArchiveAccess(repoadmission.ArchiveBlacklist(lists), true)
	hookPath := filepath.Join(dir, "grasp-pre-receive")
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", hookPath, "../../cmd/grasp-pre-receive").CombinedOutput(); err != nil {
		t.Fatalf("build hook: %v %s", err, out)
	}
	installer := hooks.NewInstaller(dir, hookPath, cfg.GraspRelayURL)
	installer.SetArchiveAccess(true)
	provision := provisioner.New(cfg, db, db, nil, gitea.NewClient(forge.URL, "fixture"), installer, nil, service.logger)
	if err := provision.ConfigureArchiveBudget(ctx); err != nil {
		t.Fatal(err)
	}
	var admission *repoadmission.Service
	rules := repoadmission.Rules{Config: cfg.ParityConfig, Ledger: db, ArchiveLists: lists, RepositoriesDir: dir, Listed: provision.IsListedAnnouncement, Query: func(c context.Context, f nostr.Filter, n int) iter.Seq[nostr.Event] { return admission.Query(c, f, n) }, ResolveState: func(c context.Context, ev *nostr.Event) (store.Mapping, error) {
		for range admission.Query(c, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}, Authors: []nostr.PubKey{ev.PubKey}, Tags: nostr.TagMap{"d": {ev.Tags.GetD()}}}, 1) {
			return db.GetMapping(c, npub, ev.Tags.GetD())
		}
		return store.Mapping{}, nostrauthz.ErrAuthorityUnavailable
	}}
	admission = repoadmission.New(db, lm, rules.Evaluate, func(c nostrauthz.RepositoryCoordinate, fn func() error) error {
		pk, err := nostr.PubKeyFromHex(c.OwnerPubkey)
		if err != nil {
			return err
		}
		return provision.WithRepositoryPlacement(pk, c.RepoID, fn)
	}, repoadmission.WithClock(clock), repoadmission.WithHydration(true), repoadmission.WithHydrationStaging(filepath.Join(dir, "staging")), repoadmission.WithArchiveTransition(provision.ApplyArchiveTransition), repoadmission.WithArchiveReserve(provision.ChargeArchive))
	h := NewHydrator(service, admission, db, time.Hour)
	h.SetArchiveAccounting(provision)
	h.now = clock
	h.git.budget.now = clock
	h.git.client = peer.Client()
	h.SetAnnouncementProvisioner(func(c context.Context, ev *nostr.Event, source string) error {
		d, err := admission.Evaluate(c, repoadmission.Input{Event: *ev, Origin: repoadmission.Sync, SourceRelay: source})
		if err != nil {
			return err
		}
		return provision.HandleAdmittedParityAnnouncement(c, ev, source, d.Disposition)
	})
	apiServer.SetPendingGit(h.ServePendingGit)
	submit := func(ev nostr.Event, want bool) {
		t.Helper()
		got, err := admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Sync, SourceRelay: remoteRelay})
		if got != want || err != nil {
			t.Fatalf("submit kind %d: %v %v, want %v", ev.Kind, got, err, want)
		}
	}
	submit(ann, false)
	retained.Store(&state)
	client, err := relay.NewClientForEndpoint(remoteRelay, relayPeer.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	plannerCtx, stopPlanner := context.WithCancel(ctx)
	plannerDone := make(chan error, 1)
	go func() {
		plannerDone <- service.RunSubscriptionsWithPolicy(plannerCtx, client, admission, db, policies.Changes, nil, cfg.GraspRelayURL)
	}()
	defer func() { stopPlanner(); <-plannerDone }()
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-ctx.Done():
			t.Fatalf("missing %s", what)
		}
	}
	for {
		wake := admission.SyncPrerequisiteChanges()
		if row, err := db.Admission(ctx, state.ID.Hex()); err == nil && row.Phase == "held" {
			break
		}
		wait(wake, "held state from scoped relay REQ")
	}
	if _, _, ok, err := admission.PendingGitOffer(ctx, coord); ok || err != nil {
		t.Fatalf("archive must not offer first push: %v %v", ok, err)
	}
	httpStatus := func(method, path string, want int) {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		rec := httptest.NewRecorder()
		apiServer.Handler().ServeHTTP(rec, r)
		if rec.Code != want {
			t.Fatalf("%s %s: %d want %d: %s", method, path, rec.Code, want, rec.Body.String())
		}
	}
	canonical := "/" + npub + "/" + identifier + ".git"
	native := "/" + owner + "/repo.git"
	edit := "/api/v1/repos/" + owner + "/repo/contents/file"
	httpStatus(http.MethodGet, canonical+"/info/refs?service=git-receive-pack", 404)
	simulated.Store(start.Add(time.Second).UnixMilli())
	runJob := func() {
		t.Helper()
		jobs, err := db.HydrationQueue(ctx, 1)
		if err != nil || len(jobs) != 1 {
			t.Fatalf("hydration queue: %v %v", jobs, err)
		}
		when, attempts := h.process(ctx, jobs[0])
		if err := db.FinishHydration(ctx, jobs[0], when, attempts); err != nil {
			t.Fatal(err)
		}
	}
	runJob()
	if _, visible, err := admission.Visible(ctx, ann); err != nil || visible {
		t.Fatalf("archive exposed after failed native PATCH: %v %v", visible, err)
	}
	httpStatus(http.MethodGet, native+"/info/refs?service=git-upload-pack", 404)
	failArchive.Store(false)
	simulated.Add(time.Minute.Milliseconds())
	runJob()
	runJob()
	assertVisible := func(ev nostr.Event, want bool) {
		t.Helper()
		_, got, err := admission.Visible(ctx, ev)
		if err != nil || got != want {
			t.Fatalf("visibility kind %d: %v %v want %v", ev.Kind, got, err, want)
		}
	}
	assertVisible(ann, true)
	assertVisible(state, true)
	m, err := db.GetMapping(ctx, npub, identifier)
	if err != nil || !m.HookInstalled || m.RepoName != "repo" {
		t.Fatalf("case-preserving coordinate with normalized placement: %+v %v", m, err)
	}
	collision := hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock(), nostr.Tag{"d", "repo"}, nostr.Tag{"clone", gitURL})
	if err := provision.HandleAdmittedParityAnnouncement(ctx, &collision, remoteRelay, "archive"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("case-fold collision adopted existing repo: %v", err)
	}
	if !archived.Load() {
		t.Fatal("archive visible before Gitea locked native mutations")
	}
	direct, err := http.NewRequestWithContext(ctx, http.MethodPut, forge.URL+edit, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := forge.Client().Do(direct)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 423 {
		t.Fatalf("native editor bypass still writable: %d", resp.StatusCode)
	}
	if err := h.sync.ApplyGitFeed(ctx, admission, repoadmission.FeedItem{Event: state, Coordinate: coord, Visible: true}); err != nil {
		t.Fatal(err)
	}
	if got := fixtureGit(t, dir, "ls-remote", bridge.URL+canonical, "refs/heads/main"); !strings.HasPrefix(got, oid+"\t") {
		t.Fatalf("expected mirrored tip, got %q", got)
	}
	httpStatus(http.MethodGet, native+"/info/refs?service=git-upload-pack", 200)
	for _, p := range []string{canonical, native, "/" + owner + "/repo.wiki.git"} {
		httpStatus(http.MethodGet, p+"/info/refs?service=git-receive-pack", 403)
		httpStatus(http.MethodPost, p+"/git-receive-pack", 403)
	}
	httpStatus(http.MethodPut, edit, 403)
	httpStatus(http.MethodPatch, "/api/v1/repositories/11", 403)
	httpStatus(http.MethodPut, "/api/v1/teams/5/repos/"+owner+"/repo", 403)
	httpStatus(http.MethodPost, "/org/"+owner+"/teams/people/action/repo/addall", 403)
	r := httptest.NewRequest(http.MethodPost, "/org/"+owner+"/teams/people/action/repo/remove", strings.NewReader("repoid=11"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	apiServer.Handler().ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Fatalf("team form bypass: %d %s", rec.Code, rec.Body.String())
	}
	tokenPath := filepath.Join(dir, "hook-token")
	if err := os.WriteFile(tokenPath, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, filepath.Join(repoPath, "hooks", "pre-receive"))
	cmd.Dir = repoPath
	cmd.Env = append(os.Environ(), "GRASP_HOOK_ADMIN_TOKEN_FILE="+tokenPath, "GRASP_HOOK_ADMIN_URL="+bridge.URL)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "repository is not writable") {
		t.Fatalf("hook did not deny archive push: %v %s", err, out)
	}
	if nativeWrites.Load() != 0 || unmappedWriteStatus.Load() != 404 {
		t.Fatalf("blocked mutation reached Gitea or creation guard was absent: reaches=%d creation status=%d", nativeWrites.Load(), unmappedWriteStatus.Load())
	}
	wait(subscribed, "archive repository active state subscription")
	wait(connected, "initial relay connection")
	listed := hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock(), nostr.Tag{"d", identifier}, nostr.Tag{"clone", bridge.URL + canonical}, nostr.Tag{"relays", cfg.GraspRelayURL, remoteRelay})
	submit(listed, true)
	assertVisible(ann, false)
	assertVisible(listed, true)
	if row, err := db.Admission(ctx, listed.ID.Hex()); err != nil || row.Disposition != "listed" {
		t.Fatalf("listed replacement: %+v %v", row, err)
	}
	if archived.Load() {
		t.Fatal("listed replacement did not clear Gitea archive flag")
	}
	httpStatus(http.MethodPut, edit, 204)
	if nativeWrites.Load() != 1 {
		t.Fatal("listed mutation did not reach Gitea")
	}
	doc := policies.Document()
	doc.Archive.Blacklist = []string{npub + "/" + identifier}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(policyFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err = policies.Reload(); err != nil {
		t.Fatal(err)
	}
	wait(disconnected, "blacklisted repository subscription retirement")
	assertVisible(listed, false)
	assertVisible(state, false)
	if n, err := admission.Count(ctx, nostr.Filter{IDs: []nostr.ID{listed.ID, state.ID}}); err != nil || n != 0 {
		t.Fatalf("blacklisted COUNT: %v %v", n, err)
	}
	stateRow, err := db.Admission(ctx, state.ID.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admission.CurrentGitDemand(ctx, stateRow); !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatalf("blacklisted state Git demand: %v", err)
	}
	httpStatus(http.MethodGet, canonical+"/info/refs?service=git-upload-pack", 404)
	httpStatus(http.MethodGet, native+"/info/refs?service=git-upload-pack", 404)
	httpStatus(http.MethodGet, "/api/v1/repos/"+owner+"/repo", 404)
	updatePolicy := func() {
		t.Helper()
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(policyFile, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := policies.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	doc.Archive.Blacklist = nil
	updatePolicy()
	wait(connected, "relay scope after blacklist reversal")
	assertVisible(listed, true)
	assertVisible(state, true)
	httpStatus(http.MethodGet, canonical+"/info/refs?service=git-upload-pack", 200)

	announce := func(local bool) nostr.Event {
		simulated.Add(time.Second.Milliseconds())
		tags := []nostr.Tag{{"d", identifier}, {"clone", gitURL}, {"relays", remoteRelay}}
		if local {
			tags = append(tags, nostr.Tag{"clone", bridge.URL + canonical}, nostr.Tag{"relays", cfg.GraspRelayURL})
		}
		return hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock(), tags...)
	}
	withArchive := announce(false)
	submit(withArchive, true)
	if !archived.Load() {
		t.Fatal("eligible de-list did not lock Gitea")
	}
	assertVisible(withArchive, true)
	httpStatus(http.MethodPut, edit, 403)
	incumbent := announce(true)
	submit(incumbent, true)
	doc.Archive.Whitelist = nil
	updatePolicy()
	withoutArchive := announce(false)
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: withoutArchive, Origin: repoadmission.Sync}); ok || !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatalf("ineligible de-list: accepted=%v err=%v", ok, err)
	}
	wait(disconnected, "de-listed repository scope retirement")
	assertVisible(incumbent, false)
	assertVisible(withoutArchive, false)
	assertVisible(state, false)
	if !archived.Load() {
		t.Fatal("de-listed repository remained writable in Gitea")
	}
	httpStatus(http.MethodGet, canonical+"/info/refs?service=git-upload-pack", 404)
	httpStatus(http.MethodGet, native+"/info/refs?service=git-upload-pack", 404)
	if ok, _ := admission.Submit(ctx, repoadmission.Input{Event: incumbent, Origin: repoadmission.Sync}); ok {
		t.Fatal("older listed replay reopened a de-listed repository")
	}
	assertVisible(incumbent, false)
	relist := announce(true)
	submit(relist, true)
	assertVisible(relist, true)
	if archived.Load() {
		t.Fatal("newer re-list did not reopen Gitea")
	}
	doc.Archive.Services = []string{"localhost"}
	updatePolicy()
	simulated.Add(time.Second.Milliseconds())
	unproved := hydrationEvent(t, nostr.KindRepositoryAnnouncement, clock(), nostr.Tag{"d", identifier}, nostr.Tag{"clone", "https://localhost" + canonical}, nostr.Tag{"relays", remoteRelay})
	submit(unproved, false)
	assertVisible(relist, false)
	assertVisible(unproved, false)
	if !archived.Load() {
		t.Fatal("unproved service-only withdrawal left the previous listing writable")
	}
	httpStatus(http.MethodGet, canonical+"/info/refs?service=git-upload-pack", 404)
	if got := fixtureGit(t, repoPath, "rev-parse", "refs/heads/main"); got != oid || gitRequests.Load() == 0 {
		t.Fatalf("blacklist deleted data or no real Git transfer: tip %q, peer requests %d", got, gitRequests.Load())
	}
}
