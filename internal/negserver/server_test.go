package negserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
)

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// Advance moves the clock and runs the timers that came due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if !t.stopped && !c.now.Before(t.at) {
			t.stopped = true
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

type harness struct {
	t      *testing.T
	s      *Server
	clock  *fakeClock
	events []nostr.Event
	fail   error
	opens  int
}

func newHarness(t *testing.T, limits Limits, n int) *harness {
	h := &harness{t: t, clock: &fakeClock{now: time.Unix(1_000_000, 0)}}
	for i := 0; i < n; i++ {
		h.events = append(h.events, testEvent(i))
	}
	var mu sync.Mutex
	h.s = New(limits, func(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error {
		mu.Lock()
		h.opens++
		fail := h.fail
		mu.Unlock()
		if fail != nil {
			return fail
		}
		if f.Limit != 0 {
			return errors.New("the REQ limit must not narrow a negentropy set")
		}
		for i, ev := range h.events {
			if i == limit || !visit(ev) {
				break
			}
		}
		return nil
	}, nil)
	h.s.now, h.s.after = h.clock.Now, h.clock.After
	return h
}

// testLimits are the defaults without the NEG-OPEN rate limit, which has
// its own test; the fake clock does not advance between frames.
func testLimits() Limits {
	l := DefaultLimits()
	l.MaxOpensPerSecond = 1 << 20
	return l
}

func testEvent(i int) nostr.Event {
	var id nostr.ID
	id[0], id[1], id[31] = byte(i), byte(i>>8), 0xee
	return nostr.Event{ID: id, CreatedAt: nostr.Timestamp(1000 + i/3), Kind: 1}
}

type client struct {
	h      *harness
	conn   *Conn
	out    chan []any
	stop   context.CancelFunc
	closed chan struct{} // Peer.Close was called
}

var clientSeq atomic.Int64

// connect opens a connection for a distinct client unless one is named.
func (h *harness) connect(keys ...string) *client {
	ctx, cancel := context.WithCancel(context.Background())
	h.t.Cleanup(cancel)
	c := &client{h: h, out: make(chan []any, 64), stop: cancel, closed: make(chan struct{})}
	key := fmt.Sprint("client-", clientSeq.Add(1))
	if len(keys) > 0 {
		key = keys[0]
	}
	c.conn = h.s.Open(ctx, Peer{Client: key, Send: func(raw []byte) error {
		var frame []any
		if err := json.Unmarshal(raw, &frame); err != nil {
			return err
		}
		c.out <- frame
		return nil
	}, Close: func() { close(c.closed) }})
	return c
}

func (c *client) send(frame ...any) {
	c.h.t.Helper()
	raw, err := json.Marshal(frame)
	if err != nil {
		c.h.t.Fatal(err)
	}
	if err := c.conn.Submit(raw, true); err != nil {
		c.h.t.Fatal(err)
	}
}

func (c *client) next() []any {
	c.h.t.Helper()
	select {
	case f := <-c.out:
		return f
	case <-time.After(5 * time.Second):
		c.h.t.Fatal("no reply from the negentropy worker")
		return nil
	}
}

func (c *client) expect(label, id, reasonPrefix string) []any {
	c.h.t.Helper()
	f := c.next()
	if len(f) < 2 || f[0] != label || (id != "" && f[1] != id) {
		c.h.t.Fatalf("got %v, want %s %s", f, label, id)
	}
	if reasonPrefix != "" && (len(f) != 3 || !strings.HasPrefix(fmt.Sprint(f[2]), reasonPrefix)) {
		c.h.t.Fatalf("got %v, want reason %q", f, reasonPrefix)
	}
	return f
}

func emptyStart() string {
	v := vector.New()
	v.Seal()
	return negentropy.New(v, 0, false, false).Start()
}

func TestServerReconcilesWholeVisibleSetIgnoringREQLimit(t *testing.T) {
	h := newHarness(t, testLimits(), 200)
	c := h.connect()
	local := vector.New()
	var want []nostr.ID
	for i, ev := range h.events {
		if i%4 == 0 {
			local.Insert(ev.CreatedAt, ev.ID)
		} else {
			want = append(want, ev.ID)
		}
	}
	extra := testEvent(9999)
	local.Insert(extra.CreatedAt, extra.ID)
	local.Seal()
	neg := negentropy.New(local, 0, true, true)
	var needs, has []nostr.ID
	done := make(chan struct{}, 2)
	go func() {
		for id := range neg.HaveNots {
			needs = append(needs, id)
		}
		done <- struct{}{}
	}()
	go func() {
		for id := range neg.Haves {
			has = append(has, id)
		}
		done <- struct{}{}
	}()
	c.send("NEG-OPEN", "sync", map[string]any{"kinds": []int{1}, "limit": 1}, neg.Start())
	for round := 0; ; round++ {
		f := c.expect("NEG-MSG", "sync", "")
		next, err := neg.Reconcile(f[2].(string))
		if err != nil {
			t.Fatal(err)
		}
		if next == "" {
			break
		}
		if round > 20 {
			t.Fatal("reconciliation did not converge")
		}
		c.send("NEG-MSG", "sync", next)
	}
	<-done
	<-done
	slices.SortFunc(needs, func(a, b nostr.ID) int { return strings.Compare(a.Hex(), b.Hex()) })
	slices.SortFunc(want, func(a, b nostr.ID) int { return strings.Compare(a.Hex(), b.Hex()) })
	if !slices.Equal(needs, want) || len(has) != 1 || has[0] != extra.ID {
		t.Fatalf("needs %d (want %d), has %v", len(needs), len(want), has)
	}
}

func TestServerRefusesMalformedFrames(t *testing.T) {
	h := newHarness(t, testLimits(), 3)
	c := h.connect()
	start := emptyStart()
	c.conn.Submit([]byte(`["NEG-OPEN","a",{}`), true)
	c.expect("NOTICE", "", "")
	c.send("NEG-OPEN", "a", map[string]any{}) // wrong arity
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{}, "zz")
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{}, hugePrefix)
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{}, hugeIDList)
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{}, wrappedLength)
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{"limit": 0}, start)
	c.expect("NEG-ERR", "a", "invalid:")
	c.send("NEG-OPEN", "a", map[string]any{"search": "x"}, start)
	c.expect("NEG-ERR", "a", "blocked:")
	long := strings.Repeat("x", 65)
	c.send("NEG-OPEN", long, map[string]any{}, start)
	if f := c.expect("NOTICE", "", ""); strings.Contains(fmt.Sprint(f), long) {
		t.Fatalf("over-long subscription id was echoed: %v", f)
	}
	c.send("NEG-MSG", "", start)
	c.expect("NOTICE", "", "")
	if err := c.conn.Submit([]byte(`["NEG-MSG","`+long+`","61`), false); err != nil {
		t.Fatal(err)
	}
	if f := c.expect("NOTICE", "", ""); strings.Contains(fmt.Sprint(f), long) {
		t.Fatalf("over-long id from a truncated frame was echoed: %v", f)
	}
	c.send("NEG-MSG", "nope", start)
	c.expect("NEG-ERR", "nope", "closed:")
	// A future protocol version is answered with ours, without a session.
	c.send("NEG-OPEN", "v2", map[string]any{}, "62")
	if f := c.expect("NEG-MSG", "v2", ""); f[2] != "61" {
		t.Fatalf("version negotiation reply %v", f)
	}
	if h.opens != 0 {
		t.Fatalf("a refused NEG-OPEN read the store %d times", h.opens)
	}
	// A malformed NEG-MSG closes the session it names.
	c.send("NEG-OPEN", "s", map[string]any{}, start)
	c.expect("NEG-MSG", "s", "")
	c.send("NEG-MSG", "s", hugePrefix)
	c.expect("NEG-ERR", "s", "invalid:")
	c.send("NEG-MSG", "s", start)
	c.expect("NEG-ERR", "s", "closed:")
}

func TestServerOversizedFrame(t *testing.T) {
	limits := testLimits()
	limits.MaxFrameBytes = 300
	h := newHarness(t, limits, 3)
	c := h.connect()
	c.send("NEG-OPEN", "big", map[string]any{}, "61"+strings.Repeat("00", 400))
	c.expect("NEG-ERR", "big", "blocked:")
	// The transport's truncated head is enough to answer.
	if err := c.conn.Submit([]byte(`["NEG-MSG","cut","6100`), false); err != nil {
		t.Fatal(err)
	}
	c.expect("NEG-ERR", "cut", "blocked:")
	if h.opens != 0 {
		t.Fatal("an oversized frame reached the store")
	}
}

func TestServerSessionLimits(t *testing.T) {
	limits := testLimits()
	limits.MaxSessionsPerConn, limits.MaxSessions, limits.MaxSetSize = 2, 3, 5
	h := newHarness(t, limits, 5)
	a, b := h.connect(), h.connect()
	start := emptyStart()
	a.send("NEG-OPEN", "1", map[string]any{}, start)
	a.expect("NEG-MSG", "1", "")
	a.send("NEG-OPEN", "2", map[string]any{}, start)
	a.expect("NEG-MSG", "2", "")
	a.send("NEG-OPEN", "3", map[string]any{}, start)
	a.expect("NEG-ERR", "3", "blocked:")
	// Reopening an id replaces it rather than adding a session.
	a.send("NEG-OPEN", "2", map[string]any{}, start)
	a.expect("NEG-MSG", "2", "")
	b.send("NEG-OPEN", "1", map[string]any{}, start)
	b.expect("NEG-MSG", "1", "")
	b.send("NEG-OPEN", "2", map[string]any{}, start)
	b.expect("NEG-ERR", "2", "blocked: relay negentropy capacity")
	a.send("NEG-CLOSE", "1")
	a.send("NEG-MSG", "1", start) // replies only after the close was handled
	a.expect("NEG-ERR", "1", "closed:")
	b.send("NEG-OPEN", "2", map[string]any{}, start)
	b.expect("NEG-MSG", "2", "")
	// Disconnecting releases every lease the connection held.
	a.stop()
	<-a.conn.Done()
	c := h.connect()
	c.send("NEG-OPEN", "x", map[string]any{}, start)
	c.expect("NEG-MSG", "x", "")

	// More than MaxSetSize visible events is refused, not truncated.
	c.send("NEG-CLOSE", "x")
	h.events = append(h.events, testEvent(77))
	c.send("NEG-OPEN", "y", map[string]any{}, start)
	c.expect("NEG-ERR", "y", "blocked: this query is too big")
	h.events = h.events[:5]
	c.send("NEG-OPEN", "y", map[string]any{}, start)
	c.expect("NEG-MSG", "y", "")
}

func TestServerSnapshotErrorReleasesLease(t *testing.T) {
	limits := testLimits()
	limits.MaxSessions = 1
	h := newHarness(t, limits, 3)
	c := h.connect()
	h.fail = errors.New("disk")
	c.send("NEG-OPEN", "a", map[string]any{}, emptyStart())
	c.expect("NEG-ERR", "a", "error:")
	h.fail = nil
	c.send("NEG-OPEN", "a", map[string]any{}, emptyStart())
	c.expect("NEG-MSG", "a", "")
}

func TestServerSessionDeadlines(t *testing.T) {
	limits := testLimits()
	limits.MaxSessions = 1
	h := newHarness(t, limits, 40)
	c := h.connect()
	local := vector.New()
	local.Seal()
	neg := negentropy.New(local, 0, false, false)
	start := neg.Start()

	// Idle: no NEG-MSG for IdleTimeout.
	c.send("NEG-OPEN", "idle", map[string]any{}, start)
	c.expect("NEG-MSG", "idle", "")
	h.clock.Advance(limits.IdleTimeout - time.Second)
	h.clock.Advance(time.Second)
	c.expect("NEG-ERR", "idle", "closed:")
	c.send("NEG-MSG", "idle", start)
	c.expect("NEG-ERR", "idle", "closed:")

	// Absolute: activity does not extend a session past MaxLifetime. The
	// lease from the idle session was released, so this open succeeds.
	c.send("NEG-OPEN", "busy", map[string]any{}, start)
	c.expect("NEG-MSG", "busy", "")
	for elapsed := time.Duration(0); elapsed+limits.IdleTimeout/2 < limits.MaxLifetime; elapsed += limits.IdleTimeout / 2 {
		h.clock.Advance(limits.IdleTimeout / 2)
		c.send("NEG-MSG", "busy", start)
		c.expect("NEG-MSG", "busy", "")
	}
	h.clock.Advance(limits.IdleTimeout / 2)
	c.expect("NEG-ERR", "busy", "closed:")
}

func TestServerBacklogIsRefusedThenFatal(t *testing.T) {
	limits := testLimits()
	limits.MaxQueued = 1
	h := newHarness(t, limits, 3)
	entered, release := make(chan struct{}, 8), make(chan struct{})
	var mu sync.Mutex
	var replies [][]any
	conn := h.s.Open(t.Context(), Peer{Client: "c", Send: func(raw []byte) error {
		entered <- struct{}{}
		<-release
		var f []any
		_ = json.Unmarshal(raw, &f)
		mu.Lock()
		replies = append(replies, f)
		mu.Unlock()
		return nil
	}})
	frame := func(id string) []byte {
		raw, _ := json.Marshal([]any{"NEG-OPEN", id, map[string]any{}, emptyStart()})
		return raw
	}
	if err := conn.Submit(frame("1"), true); err != nil {
		t.Fatal(err)
	}
	<-entered // the worker is now blocked writing the reply to 1
	if err := conn.Submit(frame("2"), true); err != nil {
		t.Fatal(err)
	}
	if err := conn.Submit(frame("3"), true); err != nil {
		t.Fatal("the reserved slot should refuse 3 with NEG-ERR:", err)
	}
	if err := conn.Submit(frame("4"), true); !errors.Is(err, ErrOverloaded) {
		t.Fatalf("a full backlog must end the connection, got %v", err)
	}
	close(release)
	for range 2 {
		<-entered
	}
	mu.Lock()
	defer mu.Unlock()
	if len(replies) < 2 || replies[1][0] != "NEG-MSG" || replies[1][1] != "2" {
		t.Fatalf("replies %v", replies)
	}
}

func TestServerStopsWhenWriterFails(t *testing.T) {
	h := newHarness(t, testLimits(), 3)
	conn := h.s.Open(t.Context(), Peer{Client: "c", Send: func([]byte) error { return errors.New("gone") }})
	raw, _ := json.Marshal([]any{"NEG-OPEN", "a", map[string]any{}, emptyStart()})
	if err := conn.Submit(raw, true); err != nil {
		t.Fatal(err)
	}
	<-conn.Done()
	if err := conn.Submit(raw, true); !errors.Is(err, ErrClosed) {
		t.Fatalf("got %v", err)
	}
	if len(h.s.slots) != 0 {
		t.Fatal("lease leaked after the writer failed")
	}
}

func TestServerSnapshotDeadline(t *testing.T) {
	limits := testLimits()
	limits.MaxSessions, limits.SnapshotTimeout = 1, time.Millisecond
	blocked := true
	s := New(limits, func(ctx context.Context, _ nostr.Filter, _ int, _ func(nostr.Event) bool) error {
		if blocked {
			<-ctx.Done() // a read that only stops when cancelled
			return ctx.Err()
		}
		return nil
	}, nil)
	h := &harness{t: t, s: s, clock: &fakeClock{now: time.Unix(1, 0)}}
	c := h.connect()
	c.send("NEG-OPEN", "slow", map[string]any{}, emptyStart())
	c.expect("NEG-ERR", "slow", "error:")
	blocked = false
	c.send("NEG-OPEN", "next", map[string]any{}, emptyStart())
	c.expect("NEG-MSG", "next", "")
}

// Finding 1: one client cannot take every relay-wide session by opening
// more connections.
func TestServerPerClientSessionCap(t *testing.T) {
	limits := testLimits()
	limits.MaxSessionsPerConn, limits.MaxSessionsPerClient = 2, 3
	h := newHarness(t, limits, 3)
	a, b, other := h.connect("ip:198.51.100.7"), h.connect("ip:198.51.100.7"), h.connect("ip:203.0.113.9")
	start := emptyStart()
	a.send("NEG-OPEN", "1", map[string]any{}, start)
	a.expect("NEG-MSG", "1", "")
	a.send("NEG-OPEN", "2", map[string]any{}, start)
	a.expect("NEG-MSG", "2", "")
	b.send("NEG-OPEN", "1", map[string]any{}, start)
	b.expect("NEG-MSG", "1", "")
	b.send("NEG-OPEN", "2", map[string]any{}, start)
	b.expect("NEG-ERR", "2", "blocked: at most 3 negentropy sessions per client")
	other.send("NEG-OPEN", "1", map[string]any{}, start)
	other.expect("NEG-MSG", "1", "")
	a.send("NEG-CLOSE", "1")
	a.send("NEG-MSG", "1", start)
	a.expect("NEG-ERR", "1", "closed:")
	b.send("NEG-OPEN", "2", map[string]any{}, start)
	b.expect("NEG-MSG", "2", "")
}

// Finding 2: every NEG-OPEN counts against the per-connection rate,
// including ones refused before reading anything.
func TestServerOpenRateLimit(t *testing.T) {
	limits := DefaultLimits()
	h := newHarness(t, limits, 3)
	c := h.connect()
	for range limits.MaxOpensPerSecond {
		c.send("NEG-OPEN", "bad", map[string]any{}, "zz")
		c.expect("NEG-ERR", "bad", "invalid:")
	}
	c.send("NEG-OPEN", "ok", map[string]any{}, emptyStart())
	c.expect("NEG-ERR", "ok", "rate-limited:")
	h.clock.Advance(time.Second)
	c.send("NEG-OPEN", "ok", map[string]any{}, emptyStart())
	c.expect("NEG-MSG", "ok", "")
	if h.opens != 1 {
		t.Fatalf("store read %d times", h.opens)
	}
}

// Finding 2: concurrent set reads are bounded relay-wide.
func TestServerSnapshotReadSemaphore(t *testing.T) {
	limits := testLimits()
	limits.MaxConcurrentSnapshots = 1
	entered, release := make(chan struct{}), make(chan struct{})
	s := New(limits, func(_ context.Context, f nostr.Filter, _ int, _ func(nostr.Event) bool) error {
		if slices.Contains(f.Kinds, 7) {
			entered <- struct{}{}
			<-release
		}
		return nil
	}, nil)
	h := &harness{t: t, s: s, clock: &fakeClock{now: time.Unix(1, 0)}}
	a, b := h.connect(), h.connect()
	a.send("NEG-OPEN", "slow", map[string]any{"kinds": []int{7}}, emptyStart())
	<-entered
	b.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, emptyStart())
	b.expect("NEG-ERR", "x", "rate-limited: relay is busy")
	close(release)
	a.expect("NEG-MSG", "slow", "")
	b.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, emptyStart())
	b.expect("NEG-MSG", "x", "")
	if s.Sessions() != 2 {
		t.Fatalf("sessions %d", s.Sessions())
	}
}

// Finding 2: one client cannot take every set-read slot by opening more
// connections; another client still gets one.
func TestServerSnapshotReadsPerClient(t *testing.T) {
	limits := testLimits()
	limits.MaxConcurrentSnapshots, limits.MaxSnapshotsPerClient = 3, 2
	entered, release := make(chan struct{}), make(chan struct{})
	s := New(limits, func(_ context.Context, f nostr.Filter, _ int, _ func(nostr.Event) bool) error {
		if slices.Contains(f.Kinds, 7) {
			entered <- struct{}{}
			<-release
		}
		return nil
	}, nil)
	h := &harness{t: t, s: s, clock: &fakeClock{now: time.Unix(1, 0)}}
	a1, a2, a3, other := h.connect("ip:a"), h.connect("ip:a"), h.connect("ip:a"), h.connect("ip:b")
	a1.send("NEG-OPEN", "slow", map[string]any{"kinds": []int{7}}, emptyStart())
	<-entered
	a2.send("NEG-OPEN", "slow", map[string]any{"kinds": []int{7}}, emptyStart())
	<-entered
	a3.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, emptyStart())
	a3.expect("NEG-ERR", "x", "rate-limited: too many negentropy set reads in progress for this client")
	other.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, emptyStart())
	other.expect("NEG-MSG", "x", "")
	close(release)
	a1.expect("NEG-MSG", "slow", "")
	a2.expect("NEG-MSG", "slow", "")
	a3.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, emptyStart())
	a3.expect("NEG-MSG", "x", "")
}

// Finding 7: a panic in the worker ends only that connection, and its leases
// (including the one held for the open in progress) are released.
func TestServerWorkerPanicEndsOnlyThatConnection(t *testing.T) {
	limits := testLimits()
	s := New(limits, func(_ context.Context, f nostr.Filter, _ int, _ func(nostr.Event) bool) error {
		if slices.Contains(f.Kinds, 666) {
			panic("defect")
		}
		return nil
	}, nil)
	h := &harness{t: t, s: s, clock: &fakeClock{now: time.Unix(1, 0)}}
	a, b := h.connect(), h.connect()
	a.send("NEG-OPEN", "ok", map[string]any{"kinds": []int{1}}, emptyStart())
	a.expect("NEG-MSG", "ok", "")
	b.send("NEG-OPEN", "ok", map[string]any{"kinds": []int{1}}, emptyStart())
	b.expect("NEG-MSG", "ok", "")
	a.send("NEG-OPEN", "boom", map[string]any{"kinds": []int{666}}, emptyStart())
	<-a.closed
	<-a.conn.Done()
	if err := a.conn.Submit([]byte(`["NEG-CLOSE","ok"]`), true); !errors.Is(err, ErrClosed) {
		t.Fatalf("connection still accepts frames: %v", err)
	}
	if s.Sessions() != 1 {
		t.Fatalf("leases after panic: %d, want b's 1", s.Sessions())
	}
	b.send("NEG-MSG", "ok", emptyStart())
	b.expect("NEG-MSG", "ok", "")
}
