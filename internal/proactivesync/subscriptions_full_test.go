//go:build full

package proactivesync

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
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

type plannerWire struct {
	label, id string
	filter    nostr.Filter
	auth      nostr.Event
	ws        *websocket.Conn
	gone      <-chan struct{}
}

type observedFrontiers struct {
	*store.SQLiteStore
	key   string
	saves chan relay.Frontier
}

func (o observedFrontiers) SaveRelayFrontier(ctx context.Context, endpoint, key string, f relay.Frontier) error {
	if err := o.SQLiteStore.SaveRelayFrontier(ctx, endpoint, key, f); err != nil {
		return err
	}
	if key == o.key {
		select {
		case o.saves <- f:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

type plannerLog chan string

func (l plannerLog) Write(b []byte) (int, error) {
	select {
	case l <- string(b):
	default:
	}
	return len(b), nil
}

type plannerFixture struct {
	t                    *testing.T
	ctx                  context.Context
	db                   *store.SQLiteStore
	admission            *repoadmission.Service
	owner                nostr.SecretKey
	coord, endpoint, key string
	wire                 chan plannerWire
	saves                chan relay.Frontier
	waits                chan scheduledWait
	logs                 plannerLog
	started, release     chan struct{}
	admitted             chan nostr.ID
	firstSession         chan *relay.Session
}

type observedPlannerClient struct {
	*relay.Client
	onConnect func(*relay.Session)
}

func (c observedPlannerClient) Connect(ctx context.Context, endpoint string) (*relay.Session, error) {
	session, err := c.Client.Connect(ctx, endpoint)
	if err == nil {
		c.onConnect(session)
	}
	return session, err
}

func recvPlanner[T any](t *testing.T, ctx context.Context, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-ctx.Done():
		t.Fatalf("missing planner barrier: %v", ctx.Err())
		var zero T
		return zero
	}
}

func newPlannerFixture(t *testing.T, mapped bool) *plannerFixture {
	t.Helper()
	// The fake clock and frame barriers drive this fixture. Let the test
	// binary's timeout diagnose a stuck barrier without canceling relay I/O
	// while a slow machine is still making progress.
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	f := &plannerFixture{t: t, ctx: ctx, owner: nostr.Generate(), wire: make(chan plannerWire, 16), saves: make(chan relay.Frontier, 64), waits: make(chan scheduledWait), logs: make(plannerLog, 32), started: make(chan struct{}), release: make(chan struct{}), admitted: make(chan nostr.ID, 32), firstSession: make(chan *relay.Session, 1)}
	f.coord = (nostrauthz.RepositoryCoordinate{OwnerPubkey: f.owner.Public().Hex(), RepoID: "repo"}).String()
	target := nostr.Filter{Kinds: anchorKinds, Tags: nostr.TagMap{"a": {f.coord}}}
	f.key = fingerprint(target)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			_, _ = fmt.Fprint(w, `{"supported_nips":[45],"limitation":{"max_limit":64}}`)
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var fields []json.RawMessage
			if json.Unmarshal(raw, &fields) != nil || len(fields) < 2 {
				return
			}
			var m plannerWire
			m.ws = ws
			_ = json.Unmarshal(fields[0], &m.label)
			switch m.label {
			case "AUTH":
				if json.Unmarshal(fields[1], &m.auth) != nil || !m.auth.CheckID() || !m.auth.VerifySignature() {
					t.Error("invalid signed AUTH")
					return
				}
			case "REQ", "COUNT":
				if len(fields) != 3 || json.Unmarshal(fields[1], &m.id) != nil || json.Unmarshal(fields[2], &m.filter) != nil {
					return
				}
				if len(m.filter.Tags["a"]) != 1 || m.filter.Tags["a"][0] != f.coord {
					if m.label == "REQ" {
						err = writePlanner(ctx, ws, "EOSE", m.id)
					} else {
						err = writePlanner(ctx, ws, "COUNT", m.id, map[string]int{"count": 0})
					}
					if err != nil {
						return
					}
					continue
				}
			default:
				continue
			}
			select {
			case f.wire <- m:
			case <-ctx.Done():
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	f.endpoint = "wss" + strings.TrimPrefix(srv.URL, "https") + "/"
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "admission.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	f.db = db
	t.Cleanup(func() { _ = db.Close() })
	raw := &lmdb.LMDBBackend{Path: filepath.Join(dir, "events")}
	if err = raw.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	rules := repoadmission.Rules{Config: config.ParityConfig{GRASP02Enabled: true}, Ledger: db, Listed: func(nostr.Event) bool { return true }}
	f.admission = repoadmission.New(db, raw, func(ctx context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		return rules.Evaluate(ctx, in)
	}, nil)
	rules.Query, rules.CoordinateOf = f.admission.Query, f.admission.Visible
	f.admission.SetBroadcast(func(ev nostr.Event) {
		select {
		case f.admitted <- ev.ID:
		default:
		}
		if ev.Content == "queue barrier" {
			close(f.started)
			select {
			case <-f.release:
			case <-ctx.Done():
			}
		}
	})
	ann := f.event(relay.KindRepositoryAnnouncement, 100, "announcement", nostr.Tag{"d", "repo"}, nostr.Tag{"relays", f.endpoint})
	if ok, err := f.admission.Submit(ctx, repoadmission.Input{Event: ann, Origin: repoadmission.Client}); err != nil || !ok {
		t.Fatalf("seed target: %v %v", ok, err)
	}
	if mapped {
		f.mapRepo()
	}
	var mu sync.Mutex
	clock := time.Unix(1000, 0)
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	wait := func(ctx context.Context, d time.Duration) error {
		if d >= time.Second {
			w := scheduledWait{d, make(chan struct{})}
			select {
			case f.waits <- w:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case <-w.resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		mu.Lock()
		clock = clock.Add(d)
		mu.Unlock()
		return nil
	}
	sign := nostr.Generate()
	client, err := relay.NewClientForEndpoint(f.endpoint, srv.Client().Transport, func(ev *nostr.Event) error { return ev.Sign(sign) })
	if err != nil {
		t.Fatal(err)
	}
	var first sync.Once
	observed := observedPlannerClient{client, func(s *relay.Session) {
		first.Do(func() { f.firstSession <- s })
	}}
	p := &subscriptionPlanner{client: observed, admission: f.admission, store: observedFrontiers{db, f.key, f.saves}, logger: slog.New(slog.NewTextHandler(f.logs, nil)), clock: plannerClock{now, wait}, dialing: make(chan struct{}, 8), history: make(chan struct{}, 8), spacing: make(chan struct{}, 1), accepted: make(map[nostr.ID]bool)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := p.run(ctx, nil); ctx.Err() == nil {
			t.Errorf("planner stopped: %v", err)
		}
	}()
	t.Cleanup(func() { cancel(); <-done })
	return f
}

func (f *plannerFixture) mapRepo() {
	f.t.Helper()
	if err := f.db.UpsertMapping(f.ctx, store.Mapping{Npub: nip19.EncodeNpub(f.owner.Public()), Pubkey: f.owner.Public().Hex(), RepoID: "repo", Owner: "fixture", RepoName: "repo", GiteaRepoID: 1}); err != nil {
		f.t.Fatal(err)
	}
}
func (f *plannerFixture) event(kind nostr.Kind, ts nostr.Timestamp, content string, tags ...nostr.Tag) nostr.Event {
	f.t.Helper()
	e := nostr.Event{Kind: kind, CreatedAt: ts, Content: content, Tags: nostr.Tags(tags)}
	if err := e.Sign(f.owner); err != nil {
		f.t.Fatal(err)
	}
	return e
}
func (f *plannerFixture) issue(ts nostr.Timestamp, label string) nostr.Event {
	return f.event(relay.KindIssue, ts, label, nostr.Tag{"a", f.coord})
}
func writePlanner(ctx context.Context, ws *websocket.Conn, args ...any) error {
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageText, raw)
}
func (f *plannerFixture) send(m plannerWire, args ...any) {
	f.t.Helper()
	if err := writePlanner(f.ctx, m.ws, args...); err != nil {
		f.t.Fatal(err)
	}
}
func (f *plannerFixture) next(label string, live bool, until nostr.Timestamp) plannerWire {
	f.t.Helper()
	m := recvPlanner(f.t, f.ctx, f.wire)
	if m.label != label || (label != "AUTH" && (m.filter.LimitZero != live || m.filter.Until != until || (label == "REQ" && m.filter.Since != 0))) {
		f.t.Fatalf("want %s live=%t until=%d, got %s %s", label, live, until, m.label, m.filter)
	}
	return m
}
func (f *plannerFixture) eose(m plannerWire, events ...nostr.Event) {
	f.t.Helper()
	for _, e := range events {
		f.send(m, "EVENT", m.id, e)
	}
	f.send(m, "EOSE", m.id)
}
func (f *plannerFixture) waitRetry(d time.Duration) scheduledWait {
	f.t.Helper()
	w := recvPlanner(f.t, f.ctx, f.waits)
	if w.duration != d {
		f.t.Fatalf("retry delay %v, want %v", w.duration, d)
	}
	return w
}
func (f *plannerFixture) frontier() relay.Frontier {
	f.t.Helper()
	v, err := f.db.LoadRelayFrontier(f.ctx, f.endpoint, f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	return v
}
func (f *plannerFixture) complete(events ...nostr.Event) {
	f.t.Helper()
	for !recvPlanner(f.t, f.ctx, f.saves).HistoryComplete {
	}
	if v := f.frontier(); !v.HistoryComplete || v.Since != 0 {
		f.t.Fatalf("frontier %+v", v)
	}
	for _, ev := range events {
		f.visible(ev, true)
	}
}
func (f *plannerFixture) visible(ev nostr.Event, want bool) {
	f.t.Helper()
	_, visible, err := f.admission.Visible(f.ctx, ev)
	if err != nil || visible != want {
		f.t.Fatalf("%s visibility=%v want=%v: %v", ev.Content, visible, want, err)
	}
}
func (f *plannerFixture) empty(until nostr.Timestamp) {
	f.t.Helper()
	f.eose(f.next("REQ", false, until))
	count := f.next("COUNT", false, until)
	f.send(count, "COUNT", count.id, map[string]int{"count": 0})
}
func (f *plannerFixture) finishSecond(event nostr.Event) {
	f.t.Helper()
	f.eose(f.next("REQ", false, event.CreatedAt), event)
	count := f.next("COUNT", false, event.CreatedAt)
	if count.filter.Since != event.CreatedAt {
		f.t.Fatalf("count scope %s", count.filter)
	}
	f.send(count, "COUNT", count.id, map[string]int{"count": 1})
	f.empty(event.CreatedAt - 1)
}

func TestPlannerShortHistoryRequiresCoverage(t *testing.T) {
	t.Run("progresses through short pages", func(t *testing.T) {
		f := newPlannerFixture(t, true)
		a, b := f.issue(300, "new"), f.issue(200, "older")
		f.eose(f.next("REQ", true, 0))
		f.eose(f.next("REQ", false, 0), a)
		if f.frontier().HistoryComplete {
			t.Fatal("short EOSE claimed full coverage")
		}
		f.eose(f.next("REQ", false, 300), a, b)
		f.finishSecond(b)
		f.complete(a, b)
	})
	t.Run("clamped tied second stays incomplete", func(t *testing.T) {
		f := newPlannerFixture(t, true)
		a := f.issue(300, "partial second")
		f.eose(f.next("REQ", true, 0))
		f.eose(f.next("REQ", false, 0), a)
		f.eose(f.next("REQ", false, 300), a)
		count := f.next("COUNT", false, 300)
		f.send(count, "COUNT", count.id, map[string]int{"count": 2})
		for !strings.Contains(recvPlanner(t, f.ctx, f.logs), "history incomplete") {
		}
		v := f.frontier()
		if v.HistoryComplete || v.Until == nil || *v.Until != 300 || len(v.BoundaryIDs) != 1 {
			t.Fatalf("frontier %+v", v)
		}
		f.visible(a, true)
	})
}

func TestPlannerMissingPrerequisiteKeepsHistoryUncommitted(t *testing.T) {
	f := newPlannerFixture(t, false)
	issue := f.issue(300, "mapping not ready")
	f.eose(f.next("REQ", true, 0))
	f.eose(f.next("REQ", false, 0), issue)
	f.finishSecond(issue)
	for !strings.Contains(recvPlanner(t, f.ctx, f.logs), "waiting on admission prerequisites") {
	}
	if f.frontier().HistoryComplete {
		t.Fatal("retryable refusal counted as completion")
	}
	f.visible(issue, false)
	f.mapRepo()
	f.admission.NotifySyncPrerequisiteChange()
	f.eose(f.next("REQ", false, 0), issue)
	f.finishSecond(issue)
	f.complete(issue)
}

func TestPlannerReplayCoversFutureAndDroppedBackdatedEvents(t *testing.T) {
	f := newPlannerFixture(t, true)
	future := f.issue(1010, "future at registration")
	first := f.next("REQ", true, 0)
	f.send(first, "CLOSED", first.id, "unsupported: limit zero")
	live := f.next("REQ", false, 0)
	f.eose(live)
	f.eose(f.next("REQ", false, 0), future)
	f.finishSecond(future)
	f.complete(future)

	gate := f.issue(800, "queue barrier")
	backdated := f.issue(100, "backdated during overflow")
	f.send(live, "EVENT", live.id, gate)
	recvPlanner(t, f.ctx, f.started)
	for range 96 {
		if writePlanner(f.ctx, live.ws, "EVENT", live.id, backdated) != nil {
			break
		}
	}
	// Overflow invalidates the client session before the peer necessarily
	// sees TCP teardown. Keep admission blocked until that invalidation,
	// not until the peer's WebSocket reader reports EOF.
	failed := recvPlanner(t, f.ctx, f.firstSession)
	recvPlanner(t, f.ctx, failed.Done())
	if err := failed.Err(); err == nil || err.Error() != "relay receive queue full" {
		t.Fatalf("expected receive overflow, got %v", err)
	}
	close(f.release)
	wait := f.waitRetry(5 * time.Second)
	f.visible(backdated, false)
	close(wait.resume)
	f.eose(f.next("REQ", true, 0))
	f.eose(f.next("REQ", false, 0), future, backdated)
	f.finishSecond(backdated)
	f.complete(future, backdated)
}

func TestPlannerReconcilesAfterReauthEOSE(t *testing.T) {
	f := newPlannerFixture(t, true)
	live := f.next("REQ", true, 0)
	f.send(live, "CLOSED", live.id, "auth-required: initial")
	f.send(live, "AUTH", "initial")
	initial := f.next("AUTH", false, 0)
	f.send(initial, "OK", initial.auth.ID.Hex(), true, "")
	live = f.next("REQ", true, 0)
	f.eose(live)
	f.empty(0)
	f.complete()
	f.send(live, "CLOSED", live.id, "auth-required: challenge")
	f.send(live, "AUTH", "reauth")
	auth := f.next("AUTH", false, 0)
	f.send(auth, "OK", auth.auth.ID.Hex(), true, "")
	resumed := f.next("REQ", true, 0)
	if f.frontier().HistoryComplete {
		t.Fatal("stale coverage survived AUTH closure")
	}
	f.eose(resumed)
	gap := f.issue(220, "stored during AUTH")
	f.eose(f.next("REQ", false, 0), gap)
	f.finishSecond(gap)
	f.complete(gap)
}

func TestPlannerAuthRateLimitIsNotPolicyParking(t *testing.T) {
	f := newPlannerFixture(t, true)
	live := f.next("REQ", true, 0)
	f.send(live, "CLOSED", live.id, "auth-required: challenge")
	f.send(live, "AUTH", "cooldown")
	auth := f.next("AUTH", false, 0)
	f.send(auth, "OK", auth.auth.ID.Hex(), false, "rate-limited: wait")
	wait := f.waitRetry(65 * time.Second)
	close(wait.resume)
	f.eose(f.next("REQ", true, 0))
	f.empty(0)
	f.complete()
}

func TestPlannerReplaysNewestFirstReplyAfterParentAdmission(t *testing.T) {
	f := newPlannerFixture(t, false)
	// The primary scoped repo has no mapping. The older issue also references
	// an already-hosted coordinate, so it can be admitted after the reply has
	// failed with a genuinely missing parent.
	other := (nostrauthz.RepositoryCoordinate{OwnerPubkey: f.owner.Public().Hex(), RepoID: "other"}).String()
	if err := f.db.UpsertMapping(f.ctx, store.Mapping{Npub: nip19.EncodeNpub(f.owner.Public()), Pubkey: f.owner.Public().Hex(), RepoID: "other", Owner: "fixture", RepoName: "other", GiteaRepoID: 2}); err != nil {
		t.Fatal(err)
	}
	parent := f.event(relay.KindIssue, 200, "older issue", nostr.Tag{"a", f.coord}, nostr.Tag{"a", other})
	reply := f.event(relay.KindNIP22Comment, 300, "newer reply", nostr.Tag{"a", f.coord}, nostr.Tag{"E", parent.ID.Hex()})
	f.eose(f.next("REQ", true, 0))
	f.eose(f.next("REQ", false, 0), reply, parent)
	f.finishSecond(parent)
	// Parent acceptance pulses the subscription while history is still running;
	// the generation must not lose that notification or need a reconnect.
	replay := f.next("REQ", false, 0)
	f.visible(reply, false)
	f.visible(parent, true)
	if f.frontier().HistoryComplete {
		t.Fatal("completed before parent-dependent reply was processed")
	}
	f.eose(replay, reply, parent)
	f.finishSecond(parent)
	f.complete(reply, parent)
}

func TestPlannerDefersLiveReplyWithoutDisconnecting(t *testing.T) {
	f := newPlannerFixture(t, false)
	other := (nostrauthz.RepositoryCoordinate{OwnerPubkey: f.owner.Public().Hex(), RepoID: "other"}).String()
	if err := f.db.UpsertMapping(f.ctx, store.Mapping{Npub: nip19.EncodeNpub(f.owner.Public()), Pubkey: f.owner.Public().Hex(), RepoID: "other", Owner: "fixture", RepoName: "other", GiteaRepoID: 2}); err != nil {
		t.Fatal(err)
	}
	live := f.next("REQ", true, 0)
	f.eose(live)
	f.empty(0)
	f.complete()
	parent := f.event(relay.KindIssue, 200, "live issue", nostr.Tag{"a", f.coord}, nostr.Tag{"a", other})
	barrier := f.event(relay.KindIssue, 199, "live barrier", nostr.Tag{"a", f.coord}, nostr.Tag{"a", other})
	reply := f.event(relay.KindNIP22Comment, 300, "live reply", nostr.Tag{"a", f.coord}, nostr.Tag{"E", parent.ID.Hex()})
	f.send(live, "EVENT", live.id, reply)
	f.send(live, "EVENT", live.id, barrier)
	if id := recvPlanner(t, f.ctx, f.admitted); id != barrier.ID {
		t.Fatalf("barrier was bypassed: %s", id)
	}
	f.visible(reply, false)
	f.send(live, "EVENT", live.id, parent)
	for recvPlanner(t, f.ctx, f.admitted) != reply.ID {
	}
	f.visible(parent, true)
	f.visible(reply, true)
}

func TestPlannerCannotProveCoverageBelowSecondOne(t *testing.T) {
	f := newPlannerFixture(t, true)
	event := f.issue(1, "first representable upper bound")
	f.eose(f.next("REQ", true, 0))
	f.eose(f.next("REQ", false, 0), event)
	f.eose(f.next("REQ", false, 1), event)
	count := f.next("COUNT", false, 1)
	f.send(count, "COUNT", count.id, map[string]int{"count": 1})
	for !strings.Contains(recvPlanner(t, f.ctx, f.logs), "history incomplete") {
	}
	v := f.frontier()
	if v.HistoryComplete || v.Until == nil || *v.Until != 1 {
		t.Fatalf("covered unqueried second zero: %+v", v)
	}
	f.visible(event, true)
}
