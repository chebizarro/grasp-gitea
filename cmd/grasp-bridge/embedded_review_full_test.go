//go:build full

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func startReviewRelay(t *testing.T, cfg config.Config, st *store.SQLiteStore) (*httptest.Server, func(context.Context) error) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	provision := provisioner.New(cfg, st, nil, nil, nil, nil, nil, log)
	_, handler, shutdown, _, err := startEmbeddedRelay(t.Context(), cfg, nil, log, provision)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, shutdown
}

func reviewWS(t *testing.T, ctx context.Context, server *httptest.Server) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn
}

func TestEmbeddedParityOffMatchesMainOKAndNIP11(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(dir, "bridge.sqlite"), EmbeddedRelayDB: filepath.Join(dir, "current"), GiteaRepositoriesDir: dir, EmbeddedRelay: true}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BindRepositoryTrustProfile(ctx, false); err != nil {
		t.Fatal(err)
	}
	owner := nostr.SecretKey{31: 1}
	pk := owner.Public()
	if err := st.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(pk), Pubkey: pk.Hex(), RepoID: "repo", Owner: "org", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	git := func(input string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir", filepath.Join(dir, "org", "repo.git")}, args...)...)
		cmd.Stdin = strings.NewReader(input)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s %v", args, out, err)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.MkdirAll(filepath.Join(dir, "org"), 0700); err != nil {
		t.Fatal(err)
	}
	git("", "init", "--bare", "-q")
	tree := git("", "mktree")
	commit := git("test\n", "-c", "user.name=Test", "-c", "user.email=test@example.test", "commit-tree", tree)
	current, shutdown := startReviewRelay(t, cfg, st)
	defer func() { _ = shutdown(context.Background()) }()
	// Reproduce main's production UseEventstore wiring and its whitelist for
	// the representative cases below. The state is authorized and its Git tip exists.
	old := khatru.NewRelay()
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "main")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	old.UseEventstore(raw, 500)
	old.Info.AddSupportedNIP("9") // Reproduce main's explicit legacy advertisement.
	defer old.DisableExpirationManager()
	old.OnEvent = func(_ context.Context, ev nostr.Event) (bool, string) {
		switch ev.Kind {
		case nostr.KindRepositoryAnnouncement, nostr.KindRepositoryState, relay.KindIssue:
			return false, ""
		}
		return true, "only GRASP repository and collaboration events are accepted"
	}
	baseline := httptest.NewServer(graspNIP11Handler(old, cfg, nil))
	defer baseline.Close()
	nip11 := func(h *httptest.Server) map[string]any {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.URL, nil)
		req.Header.Set("Accept", "application/nostr+json")
		res, err := h.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var doc map[string]any
		if res.StatusCode != 200 {
			t.Fatal(res.Status)
		}
		if err := json.NewDecoder(res.Body).Decode(&doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	before, after := nip11(baseline), nip11(current)
	// Main advertised NIP-09 even though its kind-5 whitelist refused deletion.
	// The deliberate parity-off difference is to remove that inaccurate claim.
	nips, ok := before["supported_nips"].([]any)
	if !ok {
		t.Fatalf("baseline has no supported_nips: %v", before)
	}
	filtered := make([]any, 0, len(nips))
	for _, nip := range nips {
		if nip != float64(9) {
			filtered = append(filtered, nip)
		}
	}
	if len(filtered) == len(nips) {
		t.Fatal("legacy baseline must advertise NIP-09")
	}
	before["supported_nips"] = filtered
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("NIP-11 changed: main=%v current=%v", before, after)
	}
	a, b := reviewWS(t, ctx, baseline), reviewWS(t, ctx, current)
	for _, ev := range []nostr.Event{
		{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: 100, Tags: nostr.Tags{{"d", "repo"}}},
		{Kind: nostr.KindRepositoryState, CreatedAt: 101, Tags: nostr.Tags{{"d", "repo"}, {"refs/heads/main", commit}, {"HEAD", "ref: refs/heads/undeclared"}}},
		{Kind: relay.KindIssue, CreatedAt: 102, Tags: nostr.Tags{{"a", "30617:" + pk.Hex() + ":repo"}}},
		{Kind: relay.KindUserGraspList, CreatedAt: 103}, {Kind: 5, CreatedAt: 104}, {Kind: 20001, CreatedAt: 105},
		{Kind: 62, CreatedAt: 106, Tags: nostr.Tags{{"relay", "ALL_RELAYS"}}},
	} {
		if err := ev.Sign(owner); err != nil {
			t.Fatal(err)
		}
		send := func(conn *websocket.Conn) []any {
			t.Helper()
			if err := wsjson.Write(ctx, conn, []any{"EVENT", ev}); err != nil {
				t.Fatal(err)
			}
			var msg []any
			if err := wsjson.Read(ctx, conn, &msg); err != nil {
				t.Fatal(err)
			}
			return msg
		}
		want, got := send(a), send(b)
		if len(want) != 4 || want[0] != "OK" || !reflect.DeepEqual(want, got) {
			t.Fatalf("kind %d: main=%v current=%v", ev.Kind, want, got)
		}
		if (ev.Kind == 5 || ev.Kind == 62) && got[2] != false {
			t.Fatalf("kind %d accepted with lifecycle disabled: %v", ev.Kind, got)
		}
		if ev.Kind == nostr.KindRepositoryState && got[2] != true {
			t.Fatal("legacy state with bad HEAD was rejected")
		}
	}
}

func TestEmbeddedShutdownClosesUpgradedConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(dir, "bridge.sqlite"), EmbeddedRelayDB: filepath.Join(dir, "lmdb"), EmbeddedRelay: true}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	server, shutdown := startReviewRelay(t, cfg, st)
	conn := reviewWS(t, ctx, server)
	if err := wsjson.Write(ctx, conn, []any{"REQ", "live", map[string]any{"limit": 0}}); err != nil {
		t.Fatal(err)
	}
	var msg []any
	if err := wsjson.Read(ctx, conn, &msg); err != nil || len(msg) != 2 || msg[0] != "EOSE" {
		t.Fatalf("subscribe: %v %v", msg, err)
	}
	if err := shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatalf("shutdown did not close the upgraded connection: %v (context: %v)", err, ctx.Err())
	}
}

func TestParityGraspListsReachPublisherOnlyFromAcceptedFeed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	st := embeddedPolicyStore(t)
	raw := &lmdb.LMDBBackend{Path: filepath.Join(t.TempDir(), "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}}
	svc := repoadmission.New(st, raw, rules.Evaluate, nil, repoadmission.WithClock(func() time.Time { return time.Unix(101, 0) }))
	called := make(chan nostr.ID, 4)
	handle := func(_ context.Context, ev *nostr.Event, _ string) error { called <- ev.ID; return nil }
	expired := nostr.Event{Kind: relay.KindUserGraspList, CreatedAt: 100, Tags: nostr.Tags{{"expiration", "101"}}}
	if err := expired.Sign([32]byte{31: 1}); err != nil {
		t.Fatal(err)
	}
	if err := svc.IngestSync(ctx, expired, "wss://example.test"); !errors.Is(err, repoadmission.ErrRejected) {
		t.Fatal(err)
	}
	live := nostr.Event{Kind: relay.KindUserGraspList, CreatedAt: 101}
	if err := live.Sign([32]byte{31: 1}); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []*nostr.Event{&expired, &live} {
		if err := handleSubscriberGraspList(ctx, ev, "wss://example.test", true, handle); err != nil {
			t.Fatal(err)
		}
	}
	if len(called) != 0 {
		t.Fatal("subscriber bypassed admission")
	}
	if err := svc.IngestSync(ctx, live, "wss://example.test"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.RunConsumer(ctx, "list-test", slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			return handleAcceptedGraspList(ctx, item, handle)
		})
	}()
	defer func() { cancel(); <-done }()
	select {
	case id := <-called:
		if id != live.ID {
			t.Fatalf("publisher received non-visible ID %v", id)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := handleSubscriberGraspList(ctx, &expired, "wss://example.test", false, handle); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-called:
		if id != expired.ID {
			t.Fatalf("legacy callback received %v", id)
		}
	default:
		t.Fatal("parity-off callback was not preserved")
	}
}
