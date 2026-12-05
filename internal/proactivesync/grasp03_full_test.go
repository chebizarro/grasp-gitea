//go:build full

package proactivesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type observedMailboxConn struct {
	net.Conn
	onClose func()
}

func (c observedMailboxConn) Close() error {
	err := c.Conn.Close()
	c.onClose()
	return err
}

type mailboxLocalPeers map[string]*relay.Client

func (p mailboxLocalPeers) Probe(ctx context.Context, endpoint string) (relay.Capabilities, error) {
	return p[endpoint].Probe(ctx, endpoint)
}
func (p mailboxLocalPeers) Connect(ctx context.Context, endpoint string) (*relay.Session, error) {
	return p[endpoint].Connect(ctx, endpoint)
}

func TestGRASP03InboxTopology(t *testing.T) { testGRASP03InboxTopology(t, "allowlist") }

func TestGRASP03ArchiveInboxTopology(t *testing.T) {
	for _, mode := range []string{"blacklist", "park"} {
		t.Run(mode, func(t *testing.T) { testGRASP03InboxTopology(t, mode) })
	}
}

func testGRASP03InboxTopology(t *testing.T, retirement string) {
	archive := retirement != "allowlist"
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	var clockMu sync.Mutex
	tick := time.Unix(1000, 0)
	now := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return tick }
	wait := func(ctx context.Context, d time.Duration) error {
		if d >= time.Second {
			return errors.New("unexpected reconnect in local topology")
		}
		clockMu.Lock()
		tick = tick.Add(d)
		clockMu.Unlock()
		return ctx.Err()
	}
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "repo.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lm := &lmdb.LMDBBackend{Path: filepath.Join(dir, "events")}
	if err = lm.Init(); err != nil {
		t.Fatal(err)
	}
	defer lm.Close()
	var ownerRemoved atomic.Bool
	var policyChanges atomic.Pointer[chan struct{}]
	initial := make(chan struct{})
	policyChanges.Store(&initial)
	policyChanged := func() { next := make(chan struct{}); close(*policyChanges.Swap(&next)) }
	var blacklisted, archiveDisabled atomic.Bool
	archiveLists := func() config.ArchiveLists {
		var lists config.ArchiveLists
		if !archiveDisabled.Load() {
			lists.Whitelist = []string{"repo"}
		}
		if blacklisted.Load() {
			lists.Blacklist = []string{"repo"}
		}
		return lists
	}
	if archive {
		db.ConfigureArchiveAccess(repoadmission.ArchiveBlacklist(archiveLists), true)
	}
	rules := repoadmission.Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true, GRASP03Enabled: true, GRASP05Enabled: archive}, ArchiveLists: archiveLists, Listed: func(ev nostr.Event) bool { return !archive || ev.Tags.Find("listed") != nil }, Allowed: func(nostrauthz.RepositoryCoordinate) bool { return !ownerRemoved.Load() }}
	admission := repoadmission.New(db, lm, func(ctx context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		return rules.Evaluate(ctx, in)
	}, nil, repoadmission.WithClock(now), repoadmission.WithMailboxRepositoryPolicy(rules.MailboxRepositoryEligible))
	rules.Query, rules.WalkVisible, rules.CoordinateOf = admission.Query, admission.WalkVisible, admission.Visible
	admitted := make(chan nostr.ID, 128)
	admission.SetBroadcast(func(ev nostr.Event) { admitted <- ev.ID })
	owner, maintainer, rootAuthor, participant, indirect, outsider := nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate()
	coord := (nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}).String()
	if err = db.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(owner.Public()), Pubkey: owner.Public().Hex(), RepoID: "repo", Owner: "fixture", RepoName: "repo", GiteaRepoID: 1}); err != nil {
		t.Fatal(err)
	}
	signed := func(sk nostr.SecretKey, kind nostr.Kind, ts nostr.Timestamp, tags ...nostr.Tag) nostr.Event {
		t.Helper()
		ev := nostr.Event{Kind: kind, CreatedAt: ts, Tags: nostr.Tags(tags), Content: "{}"}
		if err := ev.Sign(sk); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	submit := func(ev nostr.Event) {
		t.Helper()
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev}); err != nil || !ok {
			t.Fatalf("submit kind %d: accepted=%v err=%v", ev.Kind, ok, err)
		}
	}
	deny := func(ev nostr.Event) {
		t.Helper()
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev}); ok || !errors.Is(err, repoadmission.ErrRejected) {
			t.Fatalf("reject kind %d: accepted=%v err=%v", ev.Kind, ok, err)
		}
	}
	initialAnnouncement := signed(owner, relay.KindRepositoryAnnouncement, 100, nostr.Tag{"d", "repo"}, nostr.Tag{"maintainers", maintainer.Public().Hex()}, nostr.Tag{"relays", "ws://relay.example/repository"})
	if !archive {
		initialAnnouncement = signed(owner, relay.KindRepositoryAnnouncement, 100, nostr.Tag{"d", "repo"}, nostr.Tag{"maintainers", maintainer.Public().Hex()})
	}
	submit(initialAnnouncement)
	if archive {
		row, err := db.Admission(ctx, initialAnnouncement.ID.Hex())
		if err != nil || row.Disposition != "archive" {
			t.Fatalf("wanted archive-only mailbox root: %+v %v", row, err)
		}
	}
	root := signed(rootAuthor, relay.KindIssue, 101, nostr.Tag{"a", coord})
	submit(root)
	parent := signed(participant, relay.KindNIP22Comment, 102, nostr.Tag{"E", root.ID.Hex()})
	submit(parent)
	submit(signed(indirect, relay.KindNIP22Comment, 103, nostr.Tag{"e", parent.ID.Hex()}))
	// Merely having a retained event related to the repository is not thread eligibility.
	submit(signed(outsider, 7, 104, nostr.Tag{"a", coord}))
	deny(signed(outsider, repoadmission.KindMailboxProfile, 105))

	endpoint := func(path string) string { return "ws://relay.example/" + path }
	rootList := signed(rootAuthor, repoadmission.KindMailboxRelays, 106, nostr.Tag{"r", endpoint("root-old"), "read"}, nostr.Tag{"r", endpoint("root-outbox"), "write"})
	participantList := signed(participant, repoadmission.KindMailboxRelays, 106, nostr.Tag{"r", endpoint("participant"), "write"})
	maintainerProfile := signed(maintainer, repoadmission.KindMailboxProfile, 106)
	ownerProfile := signed(owner, repoadmission.KindMailboxProfile, 106)
	indirectProfile := signed(indirect, repoadmission.KindMailboxProfile, 106)
	rootStored := signed(participant, 7, 107, nostr.Tag{"e", root.ID.Hex()})
	partStored := signed(participant, 7, 108, nostr.Tag{"e", parent.ID.Hex()})
	unrelated := signed(outsider, 7, 109)
	retained := map[string][]nostr.Event{
		"/index": {rootList, maintainerProfile, ownerProfile, indirectProfile}, "/bootstrap": {participantList},
		"/root-old": {rootStored, unrelated}, "/participant": {partStored, unrelated},
	}
	paths := []string{"index", "bootstrap", "root-old", "root-outbox", "participant", "root-new", "repository"}
	wires := make(map[string]chan plannerWire)
	for _, path := range paths {
		wires["/"+path] = make(chan plannerWire, 256)
	}
	var dialClosed sync.Map // client address -> <-chan struct{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Header.Get("Accept") == "application/nostr+json" {
			if path == "/index" || path == "/bootstrap" {
				_, _ = fmt.Fprint(w, `{}`) // identity needs neither COUNT nor NEG
			} else {
				_, _ = fmt.Fprint(w, `{"supported_nips":[45]}`)
			}
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		// Assert retirement on the planner's actual socket Close, rather
		// than on when the test server eventually observes TCP EOF.
		observed, ok := dialClosed.Load(r.RemoteAddr)
		if !ok {
			t.Errorf("unobserved mailbox dial from %s", r.RemoteAddr)
			return
		}
		gone := observed.(<-chan struct{})
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var fields []json.RawMessage
			var m plannerWire
			m.ws, m.gone = ws, gone
			if json.Unmarshal(raw, &fields) != nil || len(fields) < 2 || json.Unmarshal(fields[0], &m.label) != nil || json.Unmarshal(fields[1], &m.id) != nil {
				t.Error("invalid relay message")
				return
			}
			if m.label == "CLOSE" {
				continue
			}
			if len(fields) != 3 || json.Unmarshal(fields[2], &m.filter) != nil {
				t.Error("invalid relay filter")
				return
			}
			if len(m.filter.Tags) == 0 {
				if path == "/root-old" || path == "/root-new" || len(m.filter.Authors) == 0 || slices.Contains(m.filter.Authors, outsider.Public()) {
					t.Errorf("unscoped or ineligible lookup on %s: %s", path, m.filter)
				}
			} else if path == "/index" || path == "/bootstrap" || path == "/root-outbox" || (path == "/participant" && m.filter.LimitZero) {
				t.Errorf("repository/thread scope on the wrong relay role %s: %s", path, m.filter)
			}
			n := 0
			for _, ev := range retained[path] {
				if m.filter.Matches(ev) && !m.filter.LimitZero {
					n++
					if m.label == "REQ" && writePlanner(ctx, ws, "EVENT", m.id, ev) != nil {
						return
					}
				}
			}
			switch m.label {
			case "REQ":
				err = writePlanner(ctx, ws, "EOSE", m.id)
			case "COUNT":
				err = writePlanner(ctx, ws, "COUNT", m.id, map[string]int{"count": n})
			default:
				t.Errorf("unexpected relay operation %q", m.label)
				return
			}
			if err != nil {
				return
			}
			select {
			case wires[path] <- m:
			case <-ctx.Done():
				return
			}
		}
	}))
	defer srv.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		closed := make(chan struct{})
		dialClosed.Store(conn.LocalAddr().String(), (<-chan struct{})(closed))
		return observedMailboxConn{conn, sync.OnceFunc(func() { close(closed) })}, nil
	}}
	defer transport.CloseIdleConnections()
	clients := make(mailboxLocalPeers)
	for _, path := range paths {
		clients[endpoint(path)], err = relay.NewClientForEndpoint(endpoint(path), transport, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	p := &subscriptionPlanner{client: clients, admission: admission, store: db, logger: slog.Default(), clock: plannerClock{now, wait}, dialing: make(chan struct{}, 8), history: make(chan struct{}, 8), spacing: make(chan struct{}, 1), accepted: make(map[nostr.ID]bool), policyChanges: func() <-chan struct{} { return *policyChanges.Load() }, mailbox: &MailboxOptions{UserIndex: []string{endpoint("index")}, Bootstrap: []string{endpoint("bootstrap")}}}
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, nil) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("planner stopped: %v", err)
		}
	}()
	nextReq := func(path string, match func(nostr.Filter) bool) plannerWire {
		t.Helper()
		for {
			m := recvPlanner(t, ctx, wires["/"+path])
			if m.label == "REQ" && match(m.filter) {
				return m
			}
		}
	}
	await := func(events ...nostr.Event) {
		t.Helper()
		want := make(map[nostr.ID]bool)
		for _, e := range events {
			want[e.ID] = true
		}
		for len(want) != 0 {
			select {
			case id := <-admitted:
				delete(want, id)
			case <-ctx.Done():
				t.Fatalf("missing admitted events: %v", want)
			}
		}
	}
	identity := nextReq("index", func(f nostr.Filter) bool {
		return f.LimitZero && slices.Contains(f.Authors, maintainer.Public()) && slices.Contains(f.Authors, indirect.Public())
	})
	await(rootList, participantList, maintainerProfile, ownerProfile, indirectProfile, rootStored, partStored)
	live := func(f nostr.Filter) bool { return f.LimitZero && slices.Contains(f.Tags["e"], root.ID.Hex()) }
	old := nextReq("root-old", live)
	updated := signed(rootAuthor, repoadmission.KindMailboxRelays, 110, nostr.Tag{"r", endpoint("root-new"), "read"})
	if err = writePlanner(ctx, identity.ws, "EVENT", identity.id, updated); err != nil {
		t.Fatal(err)
	}
	await(updated)
	next := nextReq("root-new", live)
	select {
	case <-old.gone:
	case <-ctx.Done():
		t.Fatal("replaced inbox connection did not retire")
	}
	liveReply := signed(participant, 7, 111, nostr.Tag{"e", root.ID.Hex()})
	if err = writePlanner(ctx, next.ws, "EVENT", next.id, liveReply); err != nil {
		t.Fatal(err)
	}
	await(liveReply)
	var repositoryPeer <-chan struct{}
	if archive {
		repositoryPeer = nextReq("repository", func(f nostr.Filter) bool { return slices.Contains(f.Tags["d"], "repo") }).gone
	}
	tags := []nostr.Tag{{"d", "repo"}}
	if archive {
		tags = append(tags, nostr.Tag{"relays", endpoint("repository")})
	}
	if retirement == "park" {
		tags = append(tags, nostr.Tag{"listed", "1"})
	}
	submit(signed(owner, relay.KindRepositoryAnnouncement, 112, tags...))
	remaining := nextReq("index", func(f nostr.Filter) bool {
		return f.LimitZero && slices.Contains(f.Authors, rootAuthor.Public()) && !slices.Contains(f.Authors, maintainer.Public())
	})
	deny(signed(maintainer, repoadmission.KindMailboxProfile, 113))
	switch retirement {
	case "allowlist":
		ownerRemoved.Store(true)
		policyChanged()
	case "blacklist":
		blacklisted.Store(true)
		policyChanged()
	case "park":
		archiveDisabled.Store(true)
		deny(signed(owner, relay.KindRepositoryAnnouncement, 115, nostr.Tag{"d", "repo"}))
	}
	deny(signed(rootAuthor, repoadmission.KindMailboxProfile, 114))
	deny(signed(owner, repoadmission.KindMailboxProfile, 116))
	gonePeers := []<-chan struct{}{next.gone, remaining.gone}
	if repositoryPeer != nil {
		gonePeers = append(gonePeers, repositoryPeer)
	}
	for _, gone := range gonePeers {
		select {
		case <-gone:
		case <-ctx.Done():
			t.Fatal("identity, inbox, or repository target survived retirement of its only qualifying repository")
		}
	}
	if _, visible, err := admission.Visible(ctx, unrelated); visible || err != nil {
		t.Fatalf("unexpected unrelated event: visible=%v err=%v", visible, err)
	}
}
