package graspprivate

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/negserver"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

const wsFrameLimit = 1 << 20
const authTimeout = 30 * time.Second

type Gate struct {
	Members  *Members
	Endpoint string
	Lifetime context.Context
	// Relay handles a WebSocket upgrade over an in-memory connection.
	Relay http.Handler
	// Negentropy, when set, answers NIP-77 frames of authenticated sessions.
	// They are never forwarded to Relay.
	Negentropy *negserver.Server
	// NegentropyPolicy is the relay's request policy, applied to NEG-OPEN as
	// it is to REQ (negserver.RequestPolicy).
	NegentropyPolicy negserver.Authorize
}

type authenticatedKey struct{}

func Identity(r *http.Request) nostr.PubKey {
	pk, _ := r.Context().Value(authenticatedKey{}).(nostr.PubKey)
	return pk
}

func writeFrame(ctx context.Context, ws *websocket.Conn, args ...any) error {
	msg, err := json.Marshal(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, writeDeadline)
	defer cancel()
	return ws.Write(ctx, websocket.MessageText, msg)
}

func authEvent(raw json.RawMessage, endpoint, challenge string) (nostr.Event, bool) {
	var ev nostr.Event
	if json.Unmarshal(raw, &ev) != nil || ev.Kind != nostr.KindClientAuthentication || ev.Content != "" || !current(ev.CreatedAt, time.Now(), 600) {
		return ev, false
	}
	r, ok := uniqueTag(ev.Tags, "relay")
	normalized, err := relay.NormalizeEndpoint(r)
	c, hasChallenge := uniqueTag(ev.Tags, "challenge")
	return ev, ok && err == nil && normalized == endpoint && hasChallenge && c == challenge && nostrverify.ValidateEventIDAndSignature(&ev) == nil
}

func wsFrame(raw []byte) (string, []json.RawMessage) {
	var parts []json.RawMessage
	var label string
	if json.Unmarshal(raw, &parts) == nil && len(parts) != 0 && json.Unmarshal(parts[0], &label) == nil {
		return label, parts
	}
	return "", nil
}

func rejectFrame(ctx context.Context, ws *websocket.Conn, label string, parts []json.RawMessage) error {
	const required = "auth-required: authenticate before using this relay"
	var id string
	if len(parts) >= 2 {
		if label == "EVENT" {
			var event struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(parts[1], &event)
			id = event.ID
		} else {
			_ = json.Unmarshal(parts[1], &id)
		}
	}
	switch label {
	case "REQ", "COUNT":
		return writeFrame(ctx, ws, "CLOSED", id, required)
	case "NEG-OPEN", "NEG-MSG", "NEG-CLOSE":
		return writeFrame(ctx, ws, "NEG-ERR", id, required)
	case "EVENT":
		return writeFrame(ctx, ws, "OK", id, false, required)
	default:
		return writeFrame(ctx, ws, "NOTICE", required)
	}
}

func (g Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(wsFrameLimit)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(g.Lifetime, cancel)
	defer stop()
	authCtx, authDone := context.WithTimeout(ctx, authTimeout)
	defer authDone()
	var challengeBytes [32]byte
	if _, err := rand.Read(challengeBytes[:]); err != nil {
		return
	}
	challenge := hex.EncodeToString(challengeBytes[:])
	if writeFrame(authCtx, ws, "AUTH", challenge) != nil {
		return
	}
	attempts := 0
	var key nostr.PubKey
	for {
		typ, raw, err := ws.Read(authCtx)
		if err != nil {
			return
		}
		label, parts := wsFrame(raw)
		if typ != websocket.MessageText || label != "AUTH" {
			if rejectFrame(authCtx, ws, label, parts) != nil {
				return
			}
			continue
		}
		var ev nostr.Event
		valid := false
		if len(parts) == 2 {
			ev, valid = authEvent(parts[1], g.Endpoint, challenge)
		}
		if !valid {
			attempts++
			if writeFrame(authCtx, ws, "OK", ev.ID.Hex(), false, "invalid: invalid authentication event") != nil || attempts == 3 {
				return
			}
			continue
		}
		release, ok := g.Members.Attach(ev.PubKey, cancel)
		if !ok {
			_ = writeFrame(authCtx, ws, "OK", ev.ID.Hex(), false, "restricted: not a member")
			return
		}
		defer release()
		key = ev.PubKey
		if writeFrame(authCtx, ws, "OK", ev.ID.Hex(), true, "") != nil {
			return
		}
		authDone()
		break
	}

	upstream, err := g.dial(ctx, key)
	if err != nil {
		return
	}
	defer upstream.CloseNow()
	upstream.SetReadLimit(wsFrameLimit)
	work := newRequestBudget()
	output := newOutputQueue()
	readDone, writeDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(readDone)
		defer cancel()
		// This reader never waits for the external socket. Overflow shuts
		// the pipe down rather than blocking khatru's broadcast loop.
		for {
			typ, data, err := upstream.Read(ctx)
			if err != nil {
				return
			}
			drop, closeID, next := work.complete(data)
			if next != nil && !output.add(message{typ: websocket.MessageText, data: next, toRelay: true}) {
				return
			}
			if closeID != "" {
				closeFrame, _ := json.Marshal([]string{"CLOSE", closeID})
				if !output.add(message{typ: websocket.MessageText, data: closeFrame, closeID: closeID, toRelay: true}) {
					return
				}
			}
			if !drop && !output.add(message{typ: typ, data: data}) {
				return
			}
		}
	}()
	go func() {
		defer close(writeDone)
		defer cancel()
		_ = output.consume(ctx, func(writeCtx context.Context, msg message) error {
			if !g.Members.Contains(key) {
				return context.Canceled
			}
			if msg.toRelay {
				if err := upstream.Write(writeCtx, msg.typ, msg.data); err != nil {
					return err
				}
				if msg.closeID != "" {
					next, err := work.closeForwarded(msg.closeID)
					if err != nil {
						return err
					}
					if next != nil {
						return upstream.Write(writeCtx, websocket.MessageText, next)
					}
				}
				return nil
			}
			return ws.Write(writeCtx, msg.typ, msg.data)
		})
	}()
	var neg *negserver.Conn
	var negMu sync.Mutex // guards writes to neg, and ended
	ended := false
	// The client socket is read under its own context, which ends only after
	// the session's leases are released. coder/websocket closes a socket the
	// moment its read context ends, so reading under ctx let a revoked or
	// expired client see its socket end while it still held its leases. (A
	// client that is being written to when the session ends can still see the
	// end first: stopping that write is what closes the socket.)
	readCtx, endRead := context.WithCancel(context.WithoutCancel(ctx))
	released := make(chan struct{})
	go func() {
		defer close(released)
		defer endRead()
		<-ctx.Done()
		upstream.CloseNow()
		<-readDone
		<-writeDone
		negMu.Lock()
		ended = true
		open := neg
		negMu.Unlock()
		if open != nil {
			<-open.Done()
		}
	}()
	// Runs before the deferred client close.
	defer func() {
		cancel()
		<-released
	}()
	negReply := func(frame []byte) error {
		if !output.add(message{typ: websocket.MessageText, data: frame}) {
			cancel()
			return errSessionBudget
		}
		return nil
	}
	for {
		typ, message, err := ws.Read(readCtx)
		if err != nil {
			return
		}
		if typ != websocket.MessageText || !g.Members.Contains(key) {
			return
		}
		label, parts := wsFrame(message)
		if label == "AUTH" {
			// A session is bound to the first authenticated identity and challenge.
			var ev nostr.Event
			valid := false
			if len(parts) == 2 {
				ev, valid = authEvent(parts[1], g.Endpoint, challenge)
			}
			if !valid || ev.PubKey != key {
				attempts++
				if writeFrame(ctx, ws, "OK", ev.ID.Hex(), false, "invalid: session identity cannot be changed") != nil || attempts == 3 {
					return
				}
			} else if writeFrame(ctx, ws, "OK", ev.ID.Hex(), true, "") != nil {
				return
			}
			continue
		}
		if g.Negentropy != nil && (label == "NEG-OPEN" || label == "NEG-MSG" || label == "NEG-CLOSE") {
			if neg == nil {
				negMu.Lock()
				if !ended { // a session that has ended opens nothing new
					neg = g.Negentropy.Open(ctx, negserver.Peer{Client: "member:" + key.Hex(), Send: negReply, Close: cancel, Authorize: g.NegentropyPolicy})
				}
				negMu.Unlock()
				if neg == nil {
					return
				}
			}
			if neg.Submit(message, true) != nil {
				return
			}
			continue
		}
		if strings.HasPrefix(label, "NEG-") {
			var id string
			if len(parts) > 1 {
				_ = json.Unmarshal(parts[1], &id)
			}
			if writeFrame(ctx, ws, "NEG-ERR", id, "unsupported: negentropy is not enabled") != nil {
				return
			}
			continue
		}
		env, err := nostr.ParseMessage(string(message))
		if err != nil {
			if writeFrame(ctx, ws, "NOTICE", "invalid: invalid relay frame") != nil {
				return
			}
			continue
		}
		forward, err := work.reserve(env, len(message), message)
		if err != nil {
			return
		}
		if forward && upstream.Write(ctx, typ, message) != nil {
			return
		}
	}
}

// No port is opened for the downstream relay. The handler receives a
// synthetic HTTP upgrade directly on one end of an in-memory pipe.
type pipeUpgrade struct {
	header   http.Header
	conn     net.Conn
	rw       *bufio.ReadWriter
	hijacked bool
}

func (p *pipeUpgrade) Header() http.Header { return p.header }
func (p *pipeUpgrade) WriteHeader(code int) {
	_, _ = fmt.Fprintf(p.rw, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	_ = p.header.Write(p.rw)
	_, _ = p.rw.WriteString("\r\n")
	_ = p.rw.Flush()
}
func (p *pipeUpgrade) Write(data []byte) (int, error) { return p.conn.Write(data) }

func (p *pipeUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	p.hijacked = true
	return p.conn, p.rw, nil
}

func (g Gate) dial(ctx context.Context, key nostr.PubKey) (*websocket.Conn, error) {
	conn, _, err := websocket.Dial(ctx, "ws://in-process/", &websocket.DialOptions{HTTPClient: &http.Client{Transport: g.InProcessTransport(key)}})
	return conn, err
}

// InProcessTransport is reachable only as a Go object, never through ingress.
func (g Gate) InProcessTransport(key nostr.PubKey) *http.Transport {
	return &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			w := &pipeUpgrade{header: make(http.Header), conn: server, rw: bufio.NewReadWriter(bufio.NewReader(server), bufio.NewWriter(server))}
			defer func() {
				if !w.hijacked {
					_ = server.Close()
				}
			}()
			req, err := http.ReadRequest(w.rw.Reader)
			if err == nil {
				g.Relay.ServeHTTP(w, req.WithContext(context.WithValue(context.Background(), authenticatedKey{}, key)))
			}
		}()
		return client, nil
	}}
}
