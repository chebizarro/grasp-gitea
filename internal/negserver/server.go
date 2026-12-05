package negserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
)

// Limits bound the server-side cost of NIP-77.
type Limits struct {
	MaxFrameBytes          int           // largest accepted NEG-* frame, in JSON bytes
	MaxSessionsPerConn     int           // open sessions on one connection
	MaxSessionsPerClient   int           // open sessions of one client address or member, over all its connections
	MaxSessions            int           // open sessions on the relay
	MaxConcurrentSnapshots int           // NEG-OPEN set reads in progress on the relay
	MaxSnapshotsPerClient  int           // set reads in progress for one client, over all its connections
	MaxOpensPerSecond      int           // NEG-OPEN frames per connection per second
	MaxSetSize             int           // most events one NEG-OPEN may snapshot
	MaxQueued              int           // NEG-* frames waiting for the connection's worker
	IdleTimeout            time.Duration // session closed after this long without a NEG-MSG
	MaxLifetime            time.Duration // session closed this long after NEG-OPEN regardless
	SnapshotTimeout        time.Duration // longest a NEG-OPEN may spend reading its set
	FrameSizeLimit         int           // reconciliation payload limit for replies, in bytes
}

// DefaultLimits keeps the frame cap at khatru's MaxMessageSize, so a NEG-*
// frame is never allowed to be larger than any other relay message. One
// client needs 16 addresses or members to hold every relay-wide session and
// 4 to hold every set-read slot. Each connection reads one set at a time, so
// the NEG-OPEN rate only bounds churn; it is sized, like the private gate's
// CLOSE budget, above what a client reconciling scope after scope sends
// (each NEG-OPEN costs at least two round trips and a read).
func DefaultLimits() Limits {
	return Limits{
		MaxFrameBytes:          512000,
		MaxSessionsPerConn:     4,
		MaxSessionsPerClient:   8,
		MaxSessions:            128,
		MaxConcurrentSnapshots: 8,
		MaxSnapshotsPerClient:  2,
		MaxOpensPerSecond:      32,
		MaxSetSize:             10000,
		MaxQueued:              4,
		IdleTimeout:            2 * time.Minute,
		MaxLifetime:            10 * time.Minute,
		SnapshotTimeout:        30 * time.Second,
		FrameSizeLimit:         128 << 10,
	}
}

// Snapshot visits the events visible to the relay that match f. It must
// apply the same visibility predicate as REQ, stop when visit returns false,
// return any read error, and visit at most limit events.
type Snapshot func(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error

// Authorize applies relay request policy to a NEG-OPEN filter. A refusal
// returns a NIP-01 prefixed reason.
type Authorize func(ctx context.Context, f nostr.Filter) (reason string, ok bool)

var (
	ErrOverloaded = errors.New("negentropy: connection exceeded its queued message budget")
	ErrClosed     = errors.New("negentropy: connection worker stopped")
)

type Server struct {
	limits   Limits
	snapshot Snapshot
	log      *slog.Logger
	slots    chan struct{} // relay-wide sessions, held from NEG-OPEN to retirement
	reads    chan struct{} // set reads in progress
	mu       sync.Mutex
	clients  map[string]int // sessions held per client key
	readers  map[string]int // set reads in progress per client key
	now      func() time.Time
	after    func(time.Duration, func()) func() bool
}

func New(limits Limits, snapshot Snapshot, log *slog.Logger) *Server {
	if limits.FrameSizeLimit < 4096 {
		// negentropy.New panics below 4096.
		limits.FrameSizeLimit = 4096
	}
	if log == nil {
		log = slog.Default()
	}
	return &Server{
		limits:   limits,
		snapshot: snapshot,
		log:      log,
		slots:    make(chan struct{}, max(limits.MaxSessions, 1)),
		reads:    make(chan struct{}, max(limits.MaxConcurrentSnapshots, 1)),
		clients:  map[string]int{},
		readers:  map[string]int{},
		now:      time.Now,
		after: func(d time.Duration, f func()) func() bool {
			return time.AfterFunc(d, f).Stop
		},
	}
}

// Limits returns the configured limits.
func (s *Server) Limits() Limits { return s.limits }

// Sessions reports the relay-wide sessions currently held, including one
// being opened.
func (s *Server) Sessions() int { return len(s.slots) }

// acquire takes a session lease for client, or returns the refusal.
func (s *Server) acquire(client string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clients[client] >= s.limits.MaxSessionsPerClient {
		return fmt.Sprintf("blocked: at most %d negentropy sessions per client", s.limits.MaxSessionsPerClient)
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return "blocked: relay negentropy capacity reached, try again later"
	}
	s.clients[client]++
	return ""
}

func (s *Server) release(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.clients[client]; n > 1 {
		s.clients[client] = n - 1
	} else {
		delete(s.clients, client)
	}
	<-s.slots
}

// beginRead takes a set-read slot for client, or returns the refusal.
func (s *Server) beginRead(client string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readers[client] >= s.limits.MaxSnapshotsPerClient {
		return "rate-limited: too many negentropy set reads in progress for this client"
	}
	select {
	case s.reads <- struct{}{}:
	default:
		return "rate-limited: relay is busy reading negentropy sets, try again later"
	}
	s.readers[client]++
	return ""
}

func (s *Server) endRead(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.readers[client]; n > 1 {
		s.readers[client] = n - 1
	} else {
		delete(s.readers, client)
	}
	<-s.reads
}

// Peer is the transport side of one client connection.
type Peer struct {
	// Client keys the per-client session cap: the trusted client address in
	// public mode, the authenticated member in private mode.
	Client string
	// Send writes one complete text frame; it must be safe to call
	// concurrently with the connection's other writes.
	Send func([]byte) error
	// Close ends the connection. It is called when the worker fails.
	Close func()
	// Authorize, if set, applies relay request policy to NEG-OPEN.
	Authorize Authorize
}

type item struct {
	payload  []byte
	complete bool
	overload bool
}

type session struct {
	neg        *negentropy.Negentropy
	opened     time.Time
	lastActive time.Time
	stop       func() bool
}

// Conn is the NIP-77 state of one client connection. A single worker
// goroutine owns every session, so Reconcile is never called concurrently.
type Conn struct {
	s        *Server
	ctx      context.Context
	peer     Peer
	inbox    chan item
	wake     chan struct{}
	start    sync.Once
	failed   atomic.Bool
	done     chan struct{}
	sessions map[string]*session
	pending  bool // a lease is held for a NEG-OPEN not yet a session

	window time.Time // NEG-OPEN rate window
	opens  int
}

// Open binds NIP-77 state to a connection. ctx must end when the connection
// ends; every lease is released then.
func (s *Server) Open(ctx context.Context, peer Peer) *Conn {
	if peer.Close == nil {
		peer.Close = func() {}
	}
	return &Conn{
		s: s, ctx: ctx, peer: peer,
		inbox:    make(chan item, max(s.limits.MaxQueued, 1)+1),
		wake:     make(chan struct{}, 1),
		done:     make(chan struct{}),
		sessions: map[string]*session{},
	}
}

// Submit queues one NEG-OPEN, NEG-MSG or NEG-CLOSE frame. complete is false
// when the transport stopped buffering an oversized frame; payload then holds
// only its beginning. Submit never blocks. It has a single caller per
// connection (the transport's reader). When the queue is full the frame is
// refused with NEG-ERR through one reserved slot; if that is also taken the
// caller must terminate the connection.
func (c *Conn) Submit(payload []byte, complete bool) error {
	if c.failed.Load() {
		return ErrClosed
	}
	c.start.Do(func() { go c.run() })
	if complete && len(payload) > c.s.limits.MaxFrameBytes {
		payload, complete = payload[:c.s.limits.MaxFrameBytes], false
	}
	if len(c.inbox) < cap(c.inbox)-1 {
		c.inbox <- item{payload: payload, complete: complete}
		return nil
	}
	select {
	case c.inbox <- item{payload: payload, overload: true}:
		return nil
	default:
		return ErrOverloaded
	}
}

// Done is closed when the worker has stopped and released every lease.
func (c *Conn) Done() <-chan struct{} { return c.done }

func (c *Conn) run() {
	defer close(c.done)
	defer func() {
		c.failed.Store(true)
		for id := range c.sessions {
			c.retire(id)
		}
		if c.pending {
			c.pending = false
			c.s.release(c.peer.Client)
		}
	}()
	// A defect in the pinned decoder or a store callback ends this
	// connection only; the leases above are still released.
	defer func() {
		if r := recover(); r != nil {
			c.s.log.Error("negentropy worker panic; closing the connection", "panic", r)
			c.failed.Store(true)
			c.peer.Close()
		}
	}()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.wake:
			if !c.expire() {
				return
			}
		case it := <-c.inbox:
			if !c.expire() || !c.handle(it) {
				return
			}
		}
	}
}

func (c *Conn) write(frame ...any) bool {
	raw, err := json.Marshal(frame)
	if err == nil {
		err = c.peer.Send(raw)
	}
	if err != nil {
		c.failed.Store(true)
		return false
	}
	return true
}

func (c *Conn) refuse(id, reason string) bool {
	c.retire(id)
	return c.write("NEG-ERR", id, reason)
}

func (c *Conn) retire(id string) {
	sess := c.sessions[id]
	if sess == nil {
		return
	}
	delete(c.sessions, id)
	if sess.stop != nil {
		sess.stop()
	}
	c.s.release(c.peer.Client)
}

func (c *Conn) deadline(sess *session) time.Time {
	idle := sess.lastActive.Add(c.s.limits.IdleTimeout)
	if hard := sess.opened.Add(c.s.limits.MaxLifetime); hard.Before(idle) {
		return hard
	}
	return idle
}

func (c *Conn) schedule(sess *session) {
	if sess.stop != nil {
		sess.stop()
	}
	wait := c.deadline(sess).Sub(c.s.now())
	sess.stop = c.s.after(max(wait, 0), func() {
		select {
		case c.wake <- struct{}{}:
		default:
		}
	})
}

// expire retires sessions past their deadline. A stale wake only rechecks.
func (c *Conn) expire() bool {
	now := c.s.now()
	for id, sess := range c.sessions {
		if !now.Before(c.deadline(sess)) {
			if !c.refuse(id, "closed: negentropy session timed out") {
				return false
			}
		}
	}
	return true
}

// head extracts the label and subscription id from the start of a frame,
// which may be truncated.
func head(payload []byte) (label, id string, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return "", "", false
	}
	if t, err := dec.Token(); err == nil {
		label, _ = t.(string)
	}
	if t, err := dec.Token(); err == nil {
		id, ok = t.(string)
	}
	return label, id, ok
}

// validID is NIP-01's subscription id rule. An id that breaks it is never
// echoed back.
func validID(id string) bool { return id != "" && len(id) <= 64 }

const badID = "invalid: subscription id must be 1 to 64 characters"

func (c *Conn) handle(it item) bool {
	if it.overload || !it.complete {
		_, id, ok := head(it.payload)
		if !ok {
			return c.write("NOTICE", "invalid: unreadable negentropy frame")
		}
		if !validID(id) {
			return c.write("NOTICE", badID)
		}
		if it.overload {
			return c.refuse(id, "blocked: too many pending negentropy messages")
		}
		return c.refuse(id, fmt.Sprintf("blocked: negentropy message exceeds %d bytes", c.s.limits.MaxFrameBytes))
	}
	var parts []json.RawMessage
	var label, id string
	if json.Unmarshal(it.payload, &parts) != nil || len(parts) < 2 ||
		json.Unmarshal(parts[0], &label) != nil || json.Unmarshal(parts[1], &id) != nil {
		return c.write("NOTICE", "invalid: malformed negentropy frame")
	}
	if !validID(id) {
		return c.write("NOTICE", badID)
	}
	switch label {
	case "NEG-CLOSE":
		c.retire(id)
		return true
	case "NEG-OPEN":
		return c.open(id, parts)
	case "NEG-MSG":
		return c.message(id, parts)
	}
	return c.write("NOTICE", "invalid: unknown negentropy frame")
}

// rateLimited counts a NEG-OPEN in a one-second window, like the private
// gate's CLOSE budget.
func (c *Conn) rateLimited() bool {
	if now := c.s.now(); !now.Before(c.window) {
		c.window, c.opens = now.Add(time.Second), 0
	}
	c.opens++
	return c.opens > c.s.limits.MaxOpensPerSecond
}

func (c *Conn) open(id string, parts []json.RawMessage) bool {
	// NIP-77: a NEG-OPEN for an open id first closes the existing session.
	c.retire(id)
	if c.rateLimited() {
		return c.write("NEG-ERR", id, fmt.Sprintf("rate-limited: at most %d NEG-OPEN per second per connection", c.s.limits.MaxOpensPerSecond))
	}
	var f nostr.Filter
	var msg string
	if len(parts) != 4 || json.Unmarshal(parts[2], &f) != nil || json.Unmarshal(parts[3], &msg) != nil {
		return c.write("NEG-ERR", id, "invalid: NEG-OPEN needs a subscription id, a filter and a message")
	}
	if f.LimitZero {
		return c.write("NEG-ERR", id, "invalid: limit 0 selects no stored events")
	}
	if f.Search != "" {
		return c.write("NEG-ERR", id, "blocked: search filters are not supported for negentropy")
	}
	switch Check(msg) {
	case UnsupportedVersion:
		return c.write("NEG-MSG", id, fmt.Sprintf("%02x", negentropy.ProtocolVersion))
	case Invalid:
		return c.write("NEG-ERR", id, "invalid: malformed negentropy message")
	}
	if c.peer.Authorize != nil {
		if reason, ok := c.peer.Authorize(c.ctx, f); !ok {
			return c.write("NEG-ERR", id, reason)
		}
	}
	if len(c.sessions) >= c.s.limits.MaxSessionsPerConn {
		return c.write("NEG-ERR", id, fmt.Sprintf("blocked: at most %d negentropy sessions per connection", c.s.limits.MaxSessionsPerConn))
	}
	if reason := c.s.acquire(c.peer.Client); reason != "" {
		return c.write("NEG-ERR", id, reason)
	}
	c.pending = true
	vec, reason := c.read(f)
	if reason != "" {
		c.pending = false
		c.s.release(c.peer.Client)
		return c.write("NEG-ERR", id, reason)
	}
	neg := negentropy.New(vec, c.s.limits.FrameSizeLimit, false, false)
	out, err := neg.Reconcile(msg)
	if err != nil {
		c.pending = false
		c.s.release(c.peer.Client)
		return c.write("NEG-ERR", id, "invalid: malformed negentropy message")
	}
	now := c.s.now()
	sess := &session{neg: neg, opened: now, lastActive: now}
	c.sessions[id] = sess
	c.pending = false
	c.schedule(sess)
	return c.write("NEG-MSG", id, out)
}

// read snapshots the visible set for f under the relay-wide read semaphore
// and the snapshot deadline. The whole matching scope is reconciled: a
// positive filter limit does not apply.
func (c *Conn) read(f nostr.Filter) (*vector.Vector, string) {
	if reason := c.s.beginRead(c.peer.Client); reason != "" {
		return nil, reason
	}
	defer c.s.endRead(c.peer.Client)
	// The worker cannot expire other sessions while it reads, so the read
	// has its own deadline; its leases are held until the read returns.
	ctx, cancel := c.ctx, context.CancelFunc(func() {})
	if c.s.limits.SnapshotTimeout > 0 {
		ctx, cancel = context.WithTimeout(c.ctx, c.s.limits.SnapshotTimeout)
	}
	defer cancel()
	f.Limit = 0
	vec := vector.New()
	seen := make(map[nostr.ID]struct{})
	over := false
	err := c.s.snapshot(ctx, f, c.s.limits.MaxSetSize+1, func(ev nostr.Event) bool {
		if _, dup := seen[ev.ID]; dup {
			return true
		}
		if len(seen) == c.s.limits.MaxSetSize {
			over = true
			return false
		}
		seen[ev.ID] = struct{}{}
		vec.Insert(ev.CreatedAt, ev.ID)
		return true
	})
	switch {
	case err != nil:
		return nil, "error: could not read stored events"
	case over:
		return nil, fmt.Sprintf("blocked: this query is too big (more than %d events)", c.s.limits.MaxSetSize)
	}
	vec.Seal()
	return vec, ""
}

func (c *Conn) message(id string, parts []json.RawMessage) bool {
	sess := c.sessions[id]
	if sess == nil {
		return c.write("NEG-ERR", id, "closed: no open negentropy session with this id")
	}
	var msg string
	if len(parts) < 3 || json.Unmarshal(parts[2], &msg) != nil {
		return c.refuse(id, "invalid: NEG-MSG needs a subscription id and a message")
	}
	if Check(msg) != Valid {
		return c.refuse(id, "invalid: malformed negentropy message")
	}
	out, err := sess.neg.Reconcile(msg)
	if err != nil {
		return c.refuse(id, "invalid: malformed negentropy message")
	}
	sess.lastActive = c.s.now()
	c.schedule(sess)
	return c.write("NEG-MSG", id, out)
}

// normalizeReason gives a policy refusal the NIP-01 machine-readable prefix.
func normalizeReason(reason string) string {
	if i := strings.IndexByte(reason, ':'); i > 0 && !strings.ContainsAny(reason[:i], " \t") {
		return reason
	}
	if reason == "" {
		return "blocked: request refused"
	}
	return "blocked: " + reason
}
