//go:build full

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type observedRelayProfiles struct {
	*profileRegistry
	mailboxChanges, relayChanges chan bool
}

func (p observedRelayProfiles) mailboxReady(live, retained bool) {
	p.profileRegistry.mailboxReady(live, retained)
	select {
	case p.mailboxChanges <- live && retained:
	default:
	}
}

func (p observedRelayProfiles) relayReady(live, retained bool) {
	p.profileRegistry.relayReady(live, retained)
	select {
	case p.relayChanges <- live && retained:
	default:
	}
}

type mailboxFixtureTransport struct {
	host string
	base http.RoundTripper
}

func (m mailboxFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.URL.Host = m.host
	return m.base.RoundTrip(req)
}

func awaitGRASP03[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-ctx.Done():
		t.Fatalf("missing relay barrier: %v", ctx.Err())
		var zero T
		return zero
	}
}

func TestGRASP03RuntimeReadinessAndSharedRelayRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	owner, author := nostr.Generate(), nostr.Generate()
	repo := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}).String()
	db, err := store.Open(filepath.Join(t.TempDir(), "repo.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(t.TempDir(), "events")}
	if err = lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASP03Enabled: true}}
	rules := repoadmission.Rules{Config: cfg.ParityConfig, Ledger: db, Listed: func(nostr.Event) bool { return true }}
	admission := repoadmission.New(db, lm, func(ctx context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		return rules.Evaluate(ctx, in)
	}, nil, repoadmission.WithMailboxRepositoryPolicy(rules.MailboxRepositoryEligible))
	rules.Query, rules.WalkVisible, rules.CoordinateOf = admission.Query, admission.WalkVisible, admission.Visible
	if err = db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner.Public()), Pubkey: owner.Public().Hex(), RepoID: "repo", Owner: "fixture", RepoName: "repo", GiteaRepoID: 1}); err != nil {
		t.Fatal(err)
	}
	sign := func(key nostr.SecretKey, kind nostr.Kind, ts nostr.Timestamp, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: ts, Tags: tags}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	type request struct {
		id string
		ws *websocket.Conn
	}
	mailboxREQ, repoREQ := make(chan request, 8), make(chan request, 8)
	write := func(ws *websocket.Conn, fields ...any) error {
		raw, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		return ws.Write(ctx, websocket.MessageText, raw)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			_, _ = w.Write([]byte(`{"supported_nips":[45],"limitation":{"max_subscriptions":32}}`))
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		repoLiveSeen := false
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var fields []json.RawMessage
			var id string
			if json.Unmarshal(raw, &fields) != nil || len(fields) < 2 || json.Unmarshal(fields[1], &id) != nil {
				t.Error("invalid request")
				return
			}
			switch string(fields[0]) {
			case `"REQ"`:
				var f nostr.Filter
				if len(fields) != 3 || json.Unmarshal(fields[2], &f) != nil {
					t.Error("invalid REQ filter")
					return
				}
				if err = write(ws, "EOSE", id); err != nil {
					return
				}
				if f.LimitZero && len(f.Kinds) == 0 && len(f.Tags["e"]) != 0 {
					if !repoLiveSeen {
						t.Error("mailbox requested live capacity before repository subscriptions")
					}
					mailboxREQ <- request{id, ws}
				} else if f.LimitZero && slices.Contains(f.Kinds, relay.KindNIP22Comment) && slices.Contains(f.Tags["a"], repo) {
					repoLiveSeen = true
					repoREQ <- request{id, ws}
				}
			case `"COUNT"`:
				if err = write(ws, "COUNT", id, map[string]int{"count": 0}); err != nil {
					return
				}
			case `"CLOSE"`:
			default:
				t.Errorf("unexpected request: %s", raw)
				return
			}
		}
	}))
	defer srv.Close()
	endpoint, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	// Learned endpoints reject local literals. Use a public-shaped fixture
	// name with a transport pinned to this one local server.
	fixtureURL := "ws://fixture.example/"
	transport := mailboxFixtureTransport{host: endpoint.Host, base: srv.Client().Transport}
	client, err := relay.NewClientForEndpoint(fixtureURL, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RelayURLs = []string{fixtureURL}
	root := sign(author, relay.KindIssue, 101, nostr.Tag{"a", repo})
	for _, event := range []nostr.Event{
		sign(owner, relay.KindRepositoryAnnouncement, 100, nostr.Tag{"d", "repo"}, nostr.Tag{"relays", fixtureURL}),
		root, sign(author, repoadmission.KindMailboxRelays, 102, nostr.Tag{"r", fixtureURL, "read"}),
	} {
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: event}); err != nil || !ok {
			t.Fatalf("seed kind %d: accepted=%t err=%v", event.Kind, ok, err)
		}
	}
	received := make(chan nostr.ID, 4)
	admission.SetBroadcast(func(event nostr.Event) { received <- event.ID })
	profiles := observedRelayProfiles{profileRegistry: &profileRegistry{}, mailboxChanges: make(chan bool, 128), relayChanges: make(chan bool, 128)}
	profiles.git.Store(true) // isolate the relay boundary; the Git worker has its own test
	done := make(chan error, 1)
	go func() {
		done <- runBridgeRelaySubscriptions(ctx, cfg, proactivesync.New("", nil, nil), client, admission, db, nil, profiles)
	}()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("planner stopped: %v", err)
		}
	}()
	mailbox := awaitGRASP03(t, ctx, mailboxREQ)
	repository := awaitGRASP03(t, ctx, repoREQ)
	if mailbox.ws != repository.ws {
		t.Fatal("repository and mailbox routes did not share one session")
	}
	for !awaitGRASP03(t, ctx, profiles.mailboxChanges) {
	}
	// Mailbox readiness can race repository completion. The profile only
	// depends on both; wait for its real relay callback as well.
	for !awaitGRASP03(t, ctx, profiles.relayChanges) {
	}
	assertNIP11 := func(want ...string) {
		t.Helper()
		r := httptest.NewRecorder()
		writeGRASPNIP11(r, khatru.NewRelay(), cfg, nil, profiles.profileRegistry)
		var doc struct {
			Profiles []string `json:"supported_grasps"`
		}
		if json.Unmarshal(r.Body.Bytes(), &doc) != nil || !slices.Equal(doc.Profiles, want) {
			t.Fatalf("expected profiles %v: %s", want, r.Body)
		}
	}
	assertNIP11("GRASP-01", "GRASP-02", "GRASP-03")
	if err = write(mailbox.ws, "CLOSED", mailbox.id, "blocked: mailbox filters refused"); err != nil {
		t.Fatal(err)
	}
	for awaitGRASP03(t, ctx, profiles.mailboxChanges) {
	}
	assertNIP11("GRASP-01", "GRASP-02")
	// Same connection and same repository REQ still deliver after refusal.
	fresh := sign(author, relay.KindNIP22Comment, 103, nostr.Tag{"a", repo})
	if err = write(repository.ws, "EVENT", repository.id, fresh); err != nil {
		t.Fatal(err)
	}
	if id := awaitGRASP03(t, ctx, received); id != fresh.ID {
		t.Fatalf("wrong accepted event %s", id.Hex())
	}
}
