package negserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	MaxFrameBytes      int           // largest accepted NEG-* frame, in JSON bytes
	MaxSessionsPerConn int           // concurrently open sessions on one connection
	MaxSessions        int           // concurrently open sessions on the relay
	MaxSetSize         int           // most events one NEG-OPEN may snapshot
	MaxQueued          int           // NEG-* frames waiting for the connection's worker
	IdleTimeout        time.Duration // session closed after this long without a NEG-MSG
	MaxLifetime        time.Duration // session closed this long after NEG-OPEN regardless
	FrameSizeLimit     int           // reconciliation payload limit for replies, in bytes
	SnapshotTimeout    time.Duration // longest a NEG-OPEN may spend reading its set
}

// DefaultLimits keeps the frame cap at khatru's MaxMessageSize, so a NEG-*
// frame is never allowed to be larger than any other relay message.
func DefaultLimits() Limits {
	return Limits{
		MaxFrameBytes:      512000,
		MaxSessionsPerConn: 4,
		MaxSessions:        128,
		MaxSetSize:         10000,
		MaxQueued:          4,
		IdleTimeout:        2 * time.Minute,
		MaxLifetime:        10 * time.Minute,
		FrameSizeLimit:     128 << 10,
		SnapshotTimeout:    30 * time.Second,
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
	slots    chan struct{}
	now      func() time.Time
	after    func(time.Duration, func()) func() bool
}

func New(limits Limits, snapshot Snapshot) *Server {
	if limits.FrameSizeLimit < 4096 {
		// negentropy.New panics below 4096.
		limits.FrameSizeLimit = 4096
	}
	return &Server{
		limits:   limits,
		snapshot: snapshot,
		slots:    make(chan struct{}, max(limits.MaxSessions, 1)),
		now:      time.Now,
		after: func(d time.Duration, f func()) func() bool {
			return time.AfterFunc(d, f).Stop
		},
	}
}

// Limits returns the configured limits.
func (s *Server) Limits() Limits { return s.limits }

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
	s         *Server
	ctx       context.Context
	send      func([]byte) error
	authorize Authorize
	inbox     chan item
	wake      chan struct{}
	start     sync.Once
	failed    atomic.Bool
	done      chan struct{}
	sessions  map[string]*session
}

// Open binds NIP-77 state to a connection. ctx must end when the connection
// ends; every lease is released then. send writes one complete text frame
// and must be safe to call concurrently with the connection's other writes.
func (s *Server) Open(ctx context.Context, send func([]byte) error, authorize Authorize) *Conn {
	return &Conn{
		s: s, ctx: ctx, send: send, authorize: authorize,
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
		err = c.send(raw)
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
	<-c.s.slots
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

func (c *Conn) handle(it item) bool {
	if it.overload || !it.complete {
		_, id, ok := head(it.payload)
		if !ok {
			return c.write("NOTICE", "invalid: unreadable negentropy frame")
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
	if id == "" || len(id) > 64 {
		return c.write("NEG-ERR", id, "invalid: subscription id must be 1 to 64 characters")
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

func (c *Conn) open(id string, parts []json.RawMessage) bool {
	// NIP-77: a NEG-OPEN for an open id first closes the existing session.
	c.retire(id)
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
	if c.authorize != nil {
		if reason, ok := c.authorize(c.ctx, f); !ok {
			return c.write("NEG-ERR", id, reason)
		}
	}
	if len(c.sessions) >= c.s.limits.MaxSessionsPerConn {
		return c.write("NEG-ERR", id, fmt.Sprintf("blocked: at most %d negentropy sessions per connection", c.s.limits.MaxSessionsPerConn))
	}
	select {
	case c.s.slots <- struct{}{}:
	default:
		return c.write("NEG-ERR", id, "blocked: relay negentropy capacity reached, try again later")
	}
	// The whole matching scope is reconciled; a REQ limit does not apply.
	f.Limit = 0
	vec := vector.New()
	seen := make(map[nostr.ID]struct{})
	over := false
	// The worker cannot expire other sessions while it reads, so the read
	// has its own deadline; its lease is held until the read returns.
	readCtx, cancel := c.ctx, context.CancelFunc(func() {})
	if c.s.limits.SnapshotTimeout > 0 {
		readCtx, cancel = context.WithTimeout(c.ctx, c.s.limits.SnapshotTimeout)
	}
	err := c.s.snapshot(readCtx, f, c.s.limits.MaxSetSize+1, func(ev nostr.Event) bool {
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
	cancel()
	if err != nil || over {
		<-c.s.slots
		if err != nil {
			return c.write("NEG-ERR", id, "error: could not read stored events")
		}
		return c.write("NEG-ERR", id, fmt.Sprintf("blocked: this query is too big (more than %d events)", c.s.limits.MaxSetSize))
	}
	vec.Seal()
	neg := negentropy.New(vec, c.s.limits.FrameSizeLimit, false, false)
	out, err := neg.Reconcile(msg)
	if err != nil {
		<-c.s.slots
		return c.write("NEG-ERR", id, "invalid: malformed negentropy message")
	}
	now := c.s.now()
	sess := &session{neg: neg, opened: now, lastActive: now}
	c.sessions[id] = sess
	c.schedule(sess)
	return c.write("NEG-MSG", id, out)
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
