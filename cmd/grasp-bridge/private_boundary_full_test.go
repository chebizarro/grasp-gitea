//go:build full

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/api"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/giteaproxy"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type privatePeerFixture struct {
	server      *httptest.Server
	endpoint    string
	cfg         config.Config
	gate        *graspprivate.Gate
	admission   *repoadmission.Service
	db          *store.SQLiteStore
	serviceKey  nostr.SecretKey
	root        string
	backendHits atomic.Int64
	webhookHits atomic.Int64
	hookOrigin  string
}

func newPrivatePeerFixture(t *testing.T, ctx context.Context, owner nostr.PubKey, seed string, git func(...string) string) *privatePeerFixture {
	t.Helper()
	p := &privatePeerFixture{root: t.TempDir(), serviceKey: nostr.Generate()}
	if err := os.Mkdir(filepath.Join(p.root, "org"), 0700); err != nil {
		t.Fatal(err)
	}
	git("clone", "--bare", seed, filepath.Join(p.root, "org", "repo.git"))
	var handlers atomic.Value
	p.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler := handlers.Load(); handler != nil {
			handler.(http.Handler).ServeHTTP(w, r)
		} else {
			w.WriteHeader(503)
		}
	}))
	t.Cleanup(p.server.Close)
	p.endpoint, _ = relay.NormalizeEndpoint("wss" + strings.TrimPrefix(p.server.URL, "https"))
	adminTokenFile := filepath.Join(p.root, "hook-token")
	if err := os.WriteFile(adminTokenFile, []byte("fixture-hook-token"), 0600); err != nil {
		t.Fatal(err)
	}
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlers.Load().(http.Handler).ServeHTTP(w, r)
	}))
	t.Cleanup(loopback.Close)
	p.hookOrigin = loopback.URL
	var private atomic.Bool
	gitHTTP := &cgi.Handler{Path: filepath.Join(git("--exec-path"), "git-http-backend"), Dir: p.root, Env: []string{"GIT_PROJECT_ROOT=" + p.root, "GIT_HTTP_EXPORT_ALL=1", "GRASP_HOOK_ADMIN_TOKEN_FILE=" + adminTokenFile}, InheritEnv: []string{"PATH"}}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.backendHits.Add(1)
		repo := map[string]any{"id": 11, "name": "repo", "owner": map[string]string{"username": "org"}, "private": private.Load()}
		if r.URL.Path == "/api/v1/repos/search" {
			data := []any{}
			if !private.Load() {
				data = append(data, repo)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "data": data})
			return
		}
		if r.URL.Path == "/api/v1/repos/org/repo" {
			if r.Method == http.MethodPatch {
				var patch map[string]bool
				if json.NewDecoder(r.Body).Decode(&patch) != nil || !patch["private"] {
					w.WriteHeader(400)
					return
				}
				private.Store(true)
				w.WriteHeader(204)
				return
			}
			_ = json.NewEncoder(w).Encode(repo)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/org/repo.git/") {
			if user, pass, ok := r.BasicAuth(); !ok || user != "fixture-backend" || pass != "fixture-password" || !private.Load() {
				w.WriteHeader(401)
				return
			}
			gitHTTP.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(backend.Close)
	keyPath := filepath.Join(p.root, "service.key")
	if err := os.WriteFile(keyPath, []byte(nip19.EncodeNsec(p.serviceKey)), 0600); err != nil {
		t.Fatal(err)
	}
	port, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	portNumber := port.Addr().(*net.TCPAddr).Port
	_ = port.Close()
	for name, value := range map[string]string{
		"GRASP02_ENABLED": "true", "GRASP06_ENABLED": "false", "GRASP08_ENABLED": "true", "GRASP_PRIVATE_MEMBERS": owner.Hex(),
		"GRASP_SERVICE_SIGNER_FILE": keyPath, "EMBEDDED_RELAY": "true", "EMBEDDED_RELAY_DB": filepath.Join(p.root, "lmdb"),
		"DB_PATH": filepath.Join(p.root, "ledger.sqlite"), "GITEA_REPOSITORIES_PATH": p.root,
		"GRASP_PUBLIC_URL": p.server.URL, "GRASP_RELAY_URL": p.endpoint, "GRASP_PRIVATE_PUBLIC_ORIGIN": p.server.URL,
		"CLONE_PREFIX": p.server.URL, "GITEA_URL": backend.URL, "GITEA_ADMIN_TOKEN": "fixture-gitea-token",
		"LISTEN": "127.0.0.1:18090", "GITEA_FULL_PROXY_ENABLED": "true", "ADMIN_API_TOKEN": "fixture-hook-token",
		"GRASP_EDGE_SHARED_SECRET": strings.Repeat("x", 48), "GITEA_ADMIN_USER": "fixture-admin",
		"GIT_BACKEND_USER": "fixture-backend", "GIT_BACKEND_PASSWORD": "fixture-password", "EMBEDDED_RELAY_PORT": strconv.Itoa(portNumber),
	} {
		t.Setenv(name, value)
	}
	p.cfg, err = config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateParityBoot(&p.cfg); err != nil {
		t.Fatal(err)
	}
	p.db, err = store.Open(p.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.db.Close() })
	if err := p.db.BindRepositoryTrustProfile(ctx, true); err != nil {
		t.Fatal(err)
	}
	if err := p.db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner), Pubkey: owner.Hex(), RepoID: "repo", Owner: "org", RepoName: "repo", GiteaRepoID: 11, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	policies := policy.New(p.cfg)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	native := gitea.NewClient(backend.URL, p.cfg.GiteaAdminToken)
	provision := provisioner.New(p.cfg, p.db, p.db, nil, native, nil, nil, logger)
	if err := provision.ReconcilePrivateRepositories(ctx); err != nil {
		t.Fatal(err)
	}
	if !private.Load() {
		t.Fatal("existing Gitea repository was not sealed")
	}
	p.backendHits.Store(0)
	profiles := &profileRegistry{}
	local, rootHandler, stop, admission, err := startEmbeddedRelay(ctx, p.cfg, policies, logger, provision, profiles)
	if err != nil {
		t.Fatal(err)
	}
	if local != privateLocalRelay {
		t.Fatalf("private relay opened a network backend: %s", local)
	}
	t.Cleanup(func() {
		deadline, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := stop(deadline); err != nil {
			t.Error(err)
		}
	})
	p.gate, p.admission = profiles.private, admission
	server := api.New(p.cfg, provision, nil, p.db, logger)
	proxy, err := giteaproxy.New(giteaproxy.Config{GiteaURL: backend.URL, FullProxy: true, GitBackendUser: p.cfg.GitBackendUser, GitBackendPassword: p.cfg.GitBackendPassword}, nil, native, p.db, logger)
	if err != nil {
		t.Fatal(err)
	}
	server.SetGiteaProxy(proxy)
	server.SetRootRelayHandler(rootHandler)
	server.SetPrivateBoundary(p.gate.Members, p.cfg.GRASPPrivatePublicOrigin, p.endpoint, p.cfg.EdgeSharedSecret, p.cfg.AdminAPIToken, p.serviceKey.Public(), graspprivate.HookReads(admission))
	server.SetWebhookHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.webhookHits.Add(1); w.WriteHeader(204) }))
	handlers.Store(server.Handler())
	return p
}

func privateTestClient(t *testing.T, peer *privatePeerFixture, sign relay.AuthSigner) *relay.Client {
	t.Helper()
	c, err := relay.NewClientForEndpoint(peer.endpoint, peer.server.Client().Transport, sign)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestGRASP08BootProcess(t *testing.T) {
	if os.Getenv("GRASP08_BOOT_TEST_CHILD") != "1" {
		t.Skip("boot subprocess helper")
	}
	main()
}

func TestGRASP08PrivateBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s (%v)", args, out, err)
		}
		return strings.TrimSpace(string(out))
	}
	seed := t.TempDir()
	git("init", "-b", "main", seed)
	commit := func(label string) string {
		t.Helper()
		git("-C", seed, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.net", "commit", "--allow-empty", "-m", label)
		return git("-C", seed, "rev-parse", "HEAD")
	}
	commit("seed")
	owner := nostr.Generate()
	b := newPrivatePeerFixture(t, ctx, owner.Public(), seed, git)
	oldOID := commit("history")
	newOID := commit("live")
	a := newPrivatePeerFixture(t, ctx, owner.Public(), seed, git)
	git("--git-dir", filepath.Join(a.root, "org", "repo.git"), "update-ref", "refs/heads/history", oldOID)
	repoPath := "/" + nip19.EncodeNpub(owner.Public()) + "/repo.git"
	originA, originB := a.server.URL, b.server.URL
	cfg := a.cfg
	cfg.GRASP06Enabled = true
	if err := validateParityBoot(&cfg); err == nil || !strings.Contains(err.Error(), "GRASP-06") {
		t.Fatalf("06+08 boot: %v", err)
	}

	// Native routes and canonical Git are checked before lookup, backend I/O or body reads.
	request := func(peer *privatePeerFixture, method, path, credential, edge, accept string) (int, http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, peer.server.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", credential)
		r.Header.Set("X-Grasp-Operator", edge)
		if edge != peer.cfg.EdgeSharedSecret {
			r.Header.Set("X-Grasp-Public", "1")
		}
		r.Header.Set("Accept", accept)
		resp, err := peer.server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, body
	}
	proof := func(key nostr.SecretKey, root string, at nostr.Timestamp) string {
		t.Helper()
		ev := nostr.Event{Kind: 27235, CreatedAt: at, Tags: nostr.Tags{{"u", root}, {"method", "GET"}, {"payload", "ignored"}}}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(ev)
		return "Nostr " + base64.StdEncoding.EncodeToString(raw)
	}
	outsider := nostr.Generate()
	for _, p := range []string{repoPath, repoPath + "/info/refs?service=git-upload-pack", strings.Replace(repoPath, "repo.git", "missing.git", 1) + "/git-receive-pack"} {
		for _, credential := range []string{"", "Nostr not-base64", proof(owner, originA+repoPath, nostr.Now()-61), proof(outsider, originA+repoPath, nostr.Now())} {
			code, h, body := request(a, "POST", p, credential, "", "")
			if code != 401 || len(body) != 0 || h.Get("WWW-Authenticate") != `Nostr method="GET"` || !strings.Contains(h.Get("Access-Control-Allow-Headers"), "Authorization") {
				t.Fatalf("auth oracle on %s: %d, %v, %q", p, code, h, body)
			}
		}
	}
	for _, path := range []string{"/org/repo", "/org/repo.git/info/refs?service=git-upload-pack", "/org/repo.wiki.git/info/refs", "/api/v1/repos/org/repo", "/api/v1/repositories/11", "/org/repo/archive/main.zip", "/api/v1/packages/org", "/admin", "/admin/policy", "/webhook/gitea", "/metrics", "/health", "/ready", "/mappings", "/prs" + repoPath + "/info/refs", "/domains/repo", repoPath + "/info/lfs/objects/batch", "/repository-state/accepted", "/repository-state/proposed"} {
		code, _, _ := request(a, "GET", path, "Bearer fake", "fake-edge", "")
		if code != 404 {
			t.Fatalf("public alternate %s reached a handler: %d", path, code)
		}
	}
	for _, path := range []string{"/webhook/gitea", "/admin/policy", "/api/v1/repos/org/repo", "/api/v1/repos/org/repo/pulls", "/repository-state/accepted", "/internal/mirror-sync", "/api/v1/orgs/org/repos"} {
		if code, _, _ := request(a, "POST", path, "Bearer "+a.cfg.AdminAPIToken, "", ""); code != 404 {
			t.Fatalf("public POST %s returned %d", path, code)
		}
	}
	if a.webhookHits.Load() != 0 {
		t.Fatal("public POST reached webhook")
	}
	if a.backendHits.Load() != 0 {
		t.Fatalf("unauthenticated access reached Gitea %d times", a.backendHits.Load())
	}
	if code, _, _ := request(a, "GET", "/api/v1/repos/org/repo", "", a.cfg.EdgeSharedSecret, ""); code != 200 {
		t.Fatalf("operator native API: %d", code)
	}
	if code, _, body := request(a, "GET", "/.well-known/nostr.json?name=_", "", "", ""); code != 200 || !strings.Contains(string(body), a.serviceKey.Public().Hex()) {
		t.Fatalf("NIP-05: %d %s", code, body)
	}
	boot := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestGRASP08BootProcess$")
	boot.Env = append(os.Environ(), "GRASP08_BOOT_TEST_CHILD=1", "GRASP06_ENABLED=true")
	out, err := boot.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(string(out), "GRASP06_ENABLED cannot be combined with GRASP08_ENABLED") {
		t.Fatalf("boot did not fail fatally for 06+08: %v %s", err, out)
	}
	clientA := privateTestClient(t, a, func(ev *nostr.Event) error { return ev.Sign(owner) })
	clientB := privateTestClient(t, b, func(ev *nostr.Event) error { return ev.Sign(owner) })
	capsA, err := clientA.Probe(ctx, a.endpoint)
	if err != nil || capsA.PubKey != a.serviceKey.Public().Hex() || !slices.Contains(capsA.Profiles, "GRASP-08") || !slices.Contains(capsA.NIPs, 42) || !slices.Contains(capsA.NIPs, 98) {
		t.Fatalf("NIP-11 A: %+v, %v", capsA, err)
	}
	capsB, err := clientB.Probe(ctx, b.endpoint)
	if err != nil || capsB.PubKey != b.serviceKey.Public().Hex() {
		t.Fatalf("NIP-11 B: %+v, %v", capsB, err)
	}
	alice, err := clientA.Connect(ctx, a.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()
	bob, err := clientB.Connect(ctx, b.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	makeEvent := func(key nostr.SecretKey, kind nostr.Kind, at nostr.Timestamp, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: at, Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	publish := func(s *relay.Session, ev nostr.Event) {
		t.Helper()
		reply, err := s.Publish(ctx, ev)
		if err != nil || !reply.OK {
			t.Fatalf("publish kind %d: %+v %v", ev.Kind, reply, err)
		}
	}
	now := nostr.Now()
	announcement := makeEvent(owner, 30617, now-8, nostr.Tag{"d", "repo"}, nostr.Tag{"relays", a.endpoint, b.endpoint}, nostr.Tag{"clone", originA + repoPath, originB + repoPath}, nostr.Tag{"private", "true"})
	rejected := makeEvent(outsider, 30617, now-8, nostr.Tag{"d", "not-a-member"}, nostr.Tag{"relays", b.endpoint})
	if _, err := alice.Publish(ctx, rejected); err == nil || !relay.ParkPeer(err) {
		t.Fatalf("transport member admitted outsider author: %v", err)
	}
	publish(alice, announcement)
	publish(bob, announcement)
	history := makeEvent(owner, 30618, now-6, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", oldOID})
	publish(alice, history)
	watchCtx, stopWatch := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() { stopWatch(); workers.Wait() }()
	for _, pair := range []struct {
		p, peer *privatePeerFixture
		client  *relay.Client
	}{{a, b, clientB}, {b, a, clientA}} {
		// A exercises synchronous visibility updates without a feed watcher.
		if pair.p == b {
			workers.Go(func() { _ = pair.p.gate.Members.RunReferences(watchCtx, pair.p.admission, pair.p.endpoint) })
		}
		t.Cleanup(func() { pair.p.gate.Members.SetReferences(nil) })
		workers.Go(func() { pair.p.gate.Members.RunProbes(watchCtx, pair.client.Probe) })
		for {
			_, members, changed := pair.p.gate.Members.Snapshot()
			if members[pair.peer.serviceKey.Public()] && pair.p.gate.Members.Approves(pair.peer.endpoint) {
				break
			}
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal("accepted announcement did not confer peer membership")
			}
		}
	}

	// Real authenticated history through EOSE and a retained live subscription.
	var authActor, gitActor atomic.Value
	signed := func(ev *nostr.Event) error {
		if err := ev.Sign(b.serviceKey); err != nil {
			return err
		}
		if ev.Kind == 22242 {
			authActor.Store(ev.PubKey.Hex())
		} else if ev.Kind == 27235 {
			gitActor.Store(ev.PubKey.Hex())
		}
		return nil
	}
	bToA := privateTestClient(t, a, signed)
	transport := graspprivate.PeerTransport{Client: bToA, Discovery: privateTestClient(t, a, nil), Members: b.gate.Members}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := proactivesync.New(b.root, b.db, logger)
	h := proactivesync.NewHydrator(svc, b.admission, b.db, time.Hour)
	httpClient := *a.server.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	httpClient.Transport = graspprivate.GitTransport{Members: b.gate.Members, Base: httpClient.Transport, Sign: signed}
	h.SetGitHTTPClient(&httpClient)
	accepted := make(chan nostr.ID, 16)
	workers.Go(func() { _ = h.Run(watchCtx) })
	workers.Go(func() {
		b.admission.RunConsumer(watchCtx, "w7-topology", logger, func(ctx context.Context, item repoadmission.FeedItem) error {
			if err := h.Accept(ctx, item); err != nil {
				return err
			}
			if item.Visible && item.Event.Kind == 30618 {
				select {
				case accepted <- item.Event.ID:
				case <-ctx.Done():
				}
			}
			return nil
		})
	})
	ready := make(chan struct{}, 1)
	workers.Go(func() {
		_ = svc.RunSubscriptionsWithMailbox(watchCtx, transport, b.admission, b.db, nil, func(live, retained bool) {
			if live && retained {
				select {
				case ready <- struct{}{}:
				default:
				}
			}
		}, nil, b.endpoint)
	})
	waitAccepted := func(id nostr.ID) {
		t.Helper()
		for {
			select {
			case got := <-accepted:
				if got == id {
					return
				}
			case <-ctx.Done():
				t.Fatalf("state not admitted: %x", id)
			}
		}
	}
	waitAccepted(history.ID)
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatal("retained planner did not reach EOSE")
	}
	live := makeEvent(owner, 30618, now-4, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", newOID})
	publish(alice, live)
	waitAccepted(live.ID)
	if authActor.Load() != capsB.PubKey || gitActor.Load() != capsB.PubKey {
		t.Fatalf("D9: NIP-11=%s AUTH=%v NIP-98=%v", capsB.PubKey, authActor.Load(), gitActor.Load())
	}
	if got := git("--git-dir", filepath.Join(b.root, "org", "repo.git"), "cat-file", "-t", newOID); got != "commit" {
		t.Fatalf("private hydration did not receive live object: %s", got)
	}

	// No public relay fallback, even for an old CI outbox destination.
	publicCalls := atomic.Int64{}
	public := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { publicCalls.Add(1); w.WriteHeader(500) }))
	defer public.Close()
	publicEndpoint := "wss" + strings.TrimPrefix(public.URL, "https") + "/"
	publicClient, err := relay.NewClientForEndpoint(publicEndpoint, public.Client().Transport, signed)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := openCIOutboxDialer(b.cfg, privateLocalRelay, publicClient)
	if err != nil {
		t.Fatal(err)
	}
	dialer, err = privateCIDialer(dialer, b.gate, b.serviceKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	if s, err := dialer.Connect(ctx, publicEndpoint); err == nil {
		s.Close()
		t.Fatal("CI connected to unapproved relay")
	}
	if s, err := transport.ConnectPrivatePeer(ctx, publicEndpoint, relay.Capabilities{}, nil, false); err == nil {
		s.Close()
		t.Fatal("repository sync connected to public relay")
	}
	if _, err := httpClient.Get(public.URL + repoPath + "/info/refs?service=git-upload-pack"); err == nil {
		t.Fatal("Git transport connected to public origin")
	}
	if publicCalls.Load() != 0 {
		t.Fatalf("metadata egress: %d public requests", publicCalls.Load())
	}

	// Exercise the real installed hook through Git smart HTTP. The backend
	// process here is git-http-backend, not a deployed Gitea instance.
	hookPath := filepath.Join(t.TempDir(), "grasp-pre-receive")
	build := exec.CommandContext(ctx, "go", "build", "-o", hookPath, "./cmd/grasp-pre-receive")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build hook: %v %s", err, out)
	}
	installer := hooks.NewInstaller(a.root, hookPath, a.hookOrigin)
	installer.SetPrivateMode(true)
	if err := installer.InstallAt("org", "repo", nip19.EncodeNpub(owner.Public()), "repo"); err != nil {
		t.Fatal(err)
	}
	git("--git-dir", filepath.Join(a.root, "org", "repo.git"), "config", "http.receivepack", "true")
	approved := makeEvent(owner, 30618, now-2, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", newOID}, nostr.Tag{"refs/heads/approved", oldOID})
	publish(alice, approved)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	push := func(ref string) ([]byte, error) {
		t.Helper()
		return exec.CommandContext(ctx, "git", "-C", seed, "-c", "http.sslCAInfo="+ca, "-c", "http.extraHeader=Authorization: "+proof(owner, originA+repoPath, nostr.Now()), "push", originA+repoPath, oldOID+":refs/heads/"+ref).CombinedOutput()
	}
	if out, err := push("approved"); err != nil {
		t.Fatalf("signed push through the installed hook: %v %s", err, out)
	}
	if out, err := push("denied"); err == nil || !strings.Contains(string(out), "pre-receive hook declined") {
		t.Fatalf("unsigned ref push was not denied by the hook: %v %s", err, out)
	}
	if got := git("--git-dir", filepath.Join(a.root, "org", "repo.git"), "rev-parse", "refs/heads/approved"); got != oldOID {
		t.Fatalf("signed push landed at %s", got)
	}
	for _, fixture := range []*privatePeerFixture{a, b} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(fixture.cfg.EmbeddedRelayPort)), time.Second)
		if err == nil {
			conn.Close()
			t.Fatal("standalone embedded relay port is reachable")
		}
	}

	// Revocation is driven by an accepted replacement, not by deleting Git data.
	session, err := b.gate.Members.ConnectApproved(ctx, bToA, a.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	sub, err := session.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{30618}, Authors: []nostr.PubKey{owner.Public()}, Tags: nostr.TagMap{"d": {"repo"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Type == "CLOSED" {
			if err := sub.RetryAuth(ctx, frame.Reason); err != nil {
				t.Fatal(err)
			}
		}
		if frame.Type == "EOSE" {
			break
		}
	}
	replacement := makeEvent(owner, 30617, now-1, nostr.Tag{"d", "repo"}, nostr.Tag{"relays", a.endpoint}, nostr.Tag{"clone", originA + repoPath})
	publish(alice, replacement)
	if a.gate.Members.Contains(b.serviceKey.Public()) {
		t.Fatal("acknowledged visibility transition left stale peer membership")
	}
	select {
	case <-session.Done():
		if errors.Is(session.Err(), context.DeadlineExceeded) || ctx.Err() != nil {
			t.Fatalf("revocation failed: %v", session.Err())
		}
	case <-ctx.Done():
		t.Fatal("revoked peer socket remained open")
	}
	if a.gate.Members.Contains(b.serviceKey.Public()) {
		t.Fatal("last qualifying reference removed but member survived")
	}
}
