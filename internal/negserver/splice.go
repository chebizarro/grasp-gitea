package negserver

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"github.com/fasthttp/websocket"
)

// ErrKhatruNegentropy refuses to serve a relay whose own NIP-77 handler is
// on: khatru would then hand NEG-* frames this splice releases to its
// unchecked decoder.
var ErrKhatruNegentropy = errors.New("negentropy: khatru.Relay.Negentropy must be false; NIP-77 is answered by negserver")

// RequestPolicy applies rl.OnRequest, read at each call, to a NEG-OPEN filter
// with the context marked as negentropy, as khatru does for its own handler.
// The same policy is used in both modes. In private mode ctx carries no
// khatru connection, so a policy that needs one refuses, which fails closed.
func RequestPolicy(rl *khatru.Relay) Authorize {
	return func(ctx context.Context, f nostr.Filter) (string, bool) {
		onRequest := rl.OnRequest
		if onRequest == nil {
			return "", true
		}
		reject, msg := onRequest(khatru.SetNegentropy(ctx), f)
		if !reject {
			return "", true
		}
		reason := normalizeReason(msg)
		if strings.HasPrefix(reason, "auth-required:") && khatru.GetConnection(ctx) != nil {
			khatru.RequestAuth(ctx)
		}
		return reason, false
	}
}

// Ingress serves a khatru relay and answers NIP-77 frames itself.
type Ingress struct {
	s    *Server
	rl   *khatru.Relay
	next http.Handler
	hook uintptr // code address of the installed OnConnect
}

// Khatru returns the public-mode ingress: it serves rl through next and
// answers NIP-77 frames itself. It fails if rl.Negentropy is set: khatru then
// never parses a NEG-* frame, and its own decoder path is unreachable.
//
// The adapter only sees the client's bytes. On a websocket upgrade it wraps
// the hijacked connection; a data message that begins with the label
// NEG-OPEN, NEG-MSG or NEG-CLOSE is removed from the stream and handed to the
// server. Every other byte reaches khatru unchanged. While a message's label
// is still unread, at most holdMax bytes of its data frames are held back;
// control frames are never held, so they may reach khatru ahead of those
// data fragments, which RFC 6455 permits and khatru cannot distinguish.
// Replies are written with khatru's own serialized writer. clientKey names
// the client for the per-client session cap. Call Khatru once, before
// serving; it chains rl.OnConnect.
func (s *Server) Khatru(rl *khatru.Relay, next http.Handler, clientKey func(*http.Request) string) (*Ingress, error) {
	if rl.Negentropy {
		return nil, ErrKhatruNegentropy
	}
	prev := rl.OnConnect
	policy := RequestPolicy(rl)
	hook := func(ctx context.Context) {
		if prev != nil {
			prev(ctx)
		}
		ws := khatru.GetConnection(ctx)
		if ws == nil || ws.Request == nil {
			return
		}
		sp, _ := ws.Request.Context().Value(spliceKey{}).(*splice)
		if sp == nil {
			return
		}
		sp.ws = ws
		if rl.Negentropy {
			s.log.Error("khatru NIP-77 was enabled after startup; refusing the connection")
			sp.fail()
			return
		}
		sp.conn.Store(s.Open(ws.Context, Peer{
			Client:    "ip:" + clientKey(ws.Request),
			Send:      func(b []byte) error { return ws.WriteJSON(json.RawMessage(b)) },
			Close:     sp.fail,
			Authorize: func(_ context.Context, f nostr.Filter) (string, bool) { return policy(ctx, f) },
		}))
	}
	rl.OnConnect = hook
	return &Ingress{s: s, rl: rl, next: next, hook: reflect.ValueOf(hook).Pointer()}, nil
}

// Serving reports whether NIP-77 is answered on new connections: the hook
// installed by Khatru is still rl.OnConnect (a later reassignment would
// silently stop the service) and khatru's own handler is still off. NIP-11
// advertises 77 only while this holds.
func (in *Ingress) Serving() bool {
	return in != nil && !in.rl.Negentropy && in.rl.OnConnect != nil && reflect.ValueOf(in.rl.OnConnect).Pointer() == in.hook
}

func (in *Ingress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// khatru dispatches upgrades on exactly this header value.
	if r.Header.Get("Upgrade") != "websocket" {
		in.next.ServeHTTP(w, r)
		return
	}
	sp := &splice{limit: in.s.limits.MaxFrameBytes}
	in.next.ServeHTTP(&hijacker{ResponseWriter: w, sp: sp}, r.WithContext(context.WithValue(r.Context(), spliceKey{}, sp)))
}

type spliceKey struct{}

type splice struct {
	limit int
	ws    *khatru.WebSocket    // set by OnConnect, before khatru's first read
	sc    *spliceConn          // set at hijack
	conn  atomic.Pointer[Conn] // nil until attached; frames pass through until then
}

// fail ends the connection with 1011 (internal error).
func (sp *splice) fail() {
	if sp.ws != nil {
		_ = sp.ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseInternalServerErr, ""))
	}
	if sp.sc != nil {
		_ = sp.sc.Conn.Close()
	}
}

type hijacker struct {
	http.ResponseWriter
	sp *splice
}

func (h *hijacker) Unwrap() http.ResponseWriter { return h.ResponseWriter }

func (h *hijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	var src io.Reader = conn
	if n := brw.Reader.Buffered(); n > 0 {
		src = io.MultiReader(io.LimitReader(brw.Reader, int64(n)), conn)
	}
	sc := &spliceConn{Conn: conn, src: src, sp: h.sp}
	h.sp.sc = sc
	return sc, bufio.NewReadWriter(bufio.NewReader(sc), brw.Writer), nil
}

const (
	// classifyMax bounds how much payload is read to find a message's label.
	// A label later than this (only possible with padding whitespace) is not
	// recognized, and khatru answers the frame as an unknown label.
	classifyMax = 256
	// holdMax bounds the raw bytes (payload and frame headers) held while
	// classifying, so empty continuation frames cannot grow the buffer.
	holdMax = 1024
)

type frameMode uint8

const (
	modePass frameMode = iota
	modeClassify
	modeSwallow
)

var (
	errProtocol = errors.New("negentropy: websocket protocol violation inside a NEG-* message")
	errTooBig   = errors.New("negentropy: NEG-* message far exceeds the frame limit")
)

// spliceConn filters client-to-server websocket frames. It is read only by
// khatru's single reader goroutine; writes and deadlines go to the
// underlying connection unchanged.
type spliceConn struct {
	net.Conn
	src io.Reader
	sp  *splice

	buf    []byte // read scratch
	in     []byte // unprocessed input
	out    []byte // bytes ready for khatru
	outPos int
	err    error // read error, returned once buffered input is delivered
	fatal  error // the splice ended the connection

	hdr     []byte // header bytes of the frame being parsed
	inFrame bool
	mode    frameMode
	fin     bool
	left    uint64 // payload bytes left in the current frame
	mask    [4]byte
	off     uint64 // payload offset in the current frame

	hold        []byte // raw data-frame bytes held while classifying
	head        []byte // unmasked payload prefix of the message
	classifying bool   // a data message's label is not yet known
	negMsg      bool   // inside a removed message, awaiting continuations
	payload     []byte // unmasked payload of the removed message
	truncated   bool
	msgSize     uint64 // payload bytes of the removed message, received or declared
}

func (c *spliceConn) Read(p []byte) (int, error) {
	for {
		if c.outPos < len(c.out) {
			n := copy(p, c.out[c.outPos:])
			c.outPos += n
			if c.outPos == len(c.out) {
				c.out, c.outPos = c.out[:0], 0
			}
			return n, nil
		}
		if c.fatal != nil {
			return 0, c.fatal
		}
		// Payload of a frame that passes through is copied straight out.
		if c.inFrame && c.mode == modePass && len(c.in) > 0 {
			n := min(uint64(len(p)), uint64(len(c.in)), c.left)
			copy(p, c.in[:n])
			c.in = c.in[n:]
			c.left -= n
			if c.left == 0 {
				c.endFrame()
			}
			return int(n), nil
		}
		if len(c.in) > 0 {
			c.process()
			continue
		}
		if c.err != nil {
			if len(c.hdr)+len(c.hold) > 0 {
				// An incomplete held frame reaches khatru, which then sees
				// the same truncated stream it would have seen directly.
				c.out = append(append(c.out, c.hold...), c.hdr...)
				c.hdr, c.hold = c.hdr[:0], c.hold[:0]
				continue
			}
			return 0, c.err
		}
		if c.buf == nil {
			c.buf = make([]byte, 4096)
		}
		n, err := c.src.Read(c.buf)
		c.in, c.err = c.buf[:n], err
	}
}

// process consumes input until it is exhausted, a pass-through payload
// begins (Read copies that directly), or the splice fails the connection.
func (c *spliceConn) process() {
	for len(c.in) > 0 {
		if c.fatal != nil {
			c.in = nil
			return
		}
		if !c.inFrame {
			c.header() // consumes header bytes; may set fatal
			continue
		}
		switch c.mode {
		case modePass:
			return
		case modeClassify:
			n := min(uint64(len(c.in)), c.left, uint64(classifyMax-len(c.head)))
			c.hold = append(c.hold, c.in[:n]...)
			for _, b := range c.in[:n] {
				c.head = append(c.head, b^c.mask[c.off&3])
				c.off++
			}
			c.in, c.left = c.in[n:], c.left-n
			c.classify()
		case modeSwallow:
			n := min(uint64(len(c.in)), c.left)
			for _, b := range c.in[:n] {
				if !c.truncated {
					c.payload = append(c.payload, b^c.mask[c.off&3])
				}
				c.off++
			}
			c.in, c.left = c.in[n:], c.left-n
			c.msgSize += n
			if !c.truncated && len(c.payload) > c.sp.limit {
				c.truncated = true
				c.submit(c.payload[:c.sp.limit], false)
			}
		}
		if c.left == 0 && c.inFrame {
			c.endFrame()
		}
	}
}

// header accumulates and decodes one frame header. It returns false when
// more input is needed.
func (c *spliceConn) header() bool {
	need := 2
	for {
		if len(c.hdr) >= 2 {
			need = 2 + 4*int(c.hdr[1]>>7)
			switch c.hdr[1] & 0x7f {
			case 126:
				need += 2
			case 127:
				need += 8
			}
		}
		if len(c.hdr) >= need {
			break
		}
		if len(c.in) == 0 {
			return false
		}
		k := min(need-len(c.hdr), len(c.in))
		c.hdr = append(c.hdr, c.in[:k]...)
		c.in = c.in[k:]
	}
	h := c.hdr
	c.fin = h[0]&0x80 != 0
	rsv := h[0] & 0x70
	opcode := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	pos := 2
	switch length := uint64(h[1] & 0x7f); length {
	case 126:
		c.left = uint64(binary.BigEndian.Uint16(h[2:4]))
		pos = 4
	case 127:
		c.left = binary.BigEndian.Uint64(h[2:10])
		pos = 10
	default:
		c.left = length
	}
	if masked {
		copy(c.mask[:], h[pos:pos+4])
	} else {
		c.mask = [4]byte{}
	}
	c.inFrame, c.off = true, 0
	control := opcode&0x08 != 0
	continuation := opcode == 0 && rsv == 0 && masked
	switch {
	case control:
		c.mode = modePass
	case c.negMsg:
		if !continuation {
			c.protocolError()
			return false
		}
		c.mode = modeSwallow
		if c.tooBig(c.left) {
			return false
		}
	case c.classifying && continuation:
		c.mode = modeClassify
	case c.classifying:
		// Not a valid continuation: release the held message unchanged and
		// let khatru see, and reject, the stream as the client sent it.
		c.release()
		c.mode = modePass
	case (opcode == 1 || opcode == 2) && rsv == 0 && masked && c.sp.conn.Load() != nil:
		c.mode = modeClassify
		c.classifying = true
		c.head, c.hold = c.head[:0], c.hold[:0]
	default:
		c.mode = modePass
	}
	switch c.mode {
	case modePass:
		c.out = append(c.out, c.hdr...)
	case modeClassify:
		c.hold = append(c.hold, c.hdr...)
	}
	c.hdr = c.hdr[:0]
	if c.mode == modeClassify {
		c.classify()
	}
	if c.left == 0 && c.inFrame {
		c.endFrame()
	}
	return true
}

// classify decides a held message once its label is known, the message
// ends, or the classification budget is spent.
func (c *spliceConn) classify() {
	verdict := label(c.head, c.left == 0 && c.fin || len(c.head) >= classifyMax)
	if verdict == 0 && len(c.hold) >= holdMax {
		verdict = -1
	}
	switch verdict {
	case 0:
		return
	case 1:
		c.hold = c.hold[:0]
		c.classifying = false
		c.mode = modeSwallow
		c.negMsg = true
		c.truncated = false
		c.msgSize = uint64(len(c.head))
		c.payload = append(make([]byte, 0, len(c.head)+int(min(c.left, 4096))), c.head...)
		c.tooBig(c.left)
	default:
		c.release()
		c.mode = modePass
	}
}

// release hands the held bytes of an ordinary message to khatru.
func (c *spliceConn) release() {
	c.out = append(c.out, c.hold...)
	c.hold = c.hold[:0]
	c.classifying = false
}

func (c *spliceConn) endFrame() {
	c.inFrame = false
	if c.mode == modeSwallow && c.fin {
		if !c.truncated {
			c.submit(c.payload, true)
		}
		c.negMsg, c.payload, c.truncated, c.msgSize = false, nil, false, 0
	}
}

func (c *spliceConn) submit(payload []byte, complete bool) {
	conn := c.sp.conn.Load()
	frame := append([]byte(nil), payload...)
	if err := conn.Submit(frame, complete); err != nil {
		// The connection cannot keep up with its own NEG-* traffic.
		c.closeWith(websocket.ClosePolicyViolation, "negentropy backlog exceeded")
		c.fatal = err
	}
}

// discardFactor sets how far past MaxFrameBytes a removed NEG-* message is
// still read and discarded so that it can be refused with NEG-ERR and the
// connection kept. Beyond it, or when a frame header declares more, the
// connection is closed with 1009 as khatru would close for any oversized
// message, so a message that never ends is not read forever.
const discardFactor = 4

// tooBig closes the connection when the removed message, counting more
// bytes still declared by the current frame, passes the discard ceiling.
func (c *spliceConn) tooBig(more uint64) bool {
	if c.msgSize+more <= uint64(c.sp.limit)*discardFactor {
		return false
	}
	c.closeWith(websocket.CloseMessageTooBig, "")
	c.fatal = errTooBig
	return true
}

func (c *spliceConn) protocolError() {
	// Matches what the websocket library does on a protocol error.
	c.closeWith(websocket.CloseProtocolError, "")
	c.fatal = errProtocol
}

func (c *spliceConn) closeWith(code int, text string) {
	if c.sp.ws == nil {
		return
	}
	_ = c.sp.ws.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, text))
}

func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

var negLabels = []string{"NEG-OPEN", "NEG-MSG", "NEG-CLOSE"}

// label reports 1 when p starts a JSON array whose first element is the
// string label NEG-OPEN, NEG-MSG or NEG-CLOSE, -1 when it cannot, and 0 when
// more bytes are needed. final means no more bytes will be offered.
func label(p []byte, final bool) int {
	undecided := 0
	if final {
		undecided = -1
	}
	i := 0
	for i < len(p) && isSpace(p[i]) {
		i++
	}
	if i == len(p) {
		return undecided
	}
	if p[i] != '[' {
		return -1
	}
	i++
	for i < len(p) && isSpace(p[i]) {
		i++
	}
	if i == len(p) {
		return undecided
	}
	if p[i] != '"' {
		return -1
	}
	i++
	start := i
	for i < len(p) && p[i] != '"' {
		i++
	}
	got := string(p[start:i])
	if i < len(p) {
		for _, l := range negLabels {
			if got == l {
				return 1
			}
		}
		return -1
	}
	for _, l := range negLabels {
		if strings.HasPrefix(l, got) {
			return undecided
		}
	}
	return -1
}
