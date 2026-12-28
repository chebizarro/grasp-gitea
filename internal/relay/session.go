package relay

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/safefetch"
)

const operationTimeout = 20 * time.Second
const maxAUTHExchanges = 2 // initial authentication plus one renewal

func NormalizeEndpoint(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || strings.Contains(raw, "#") || strings.Contains(u.Hostname(), "%") {
		return "", errors.New("invalid relay endpoint")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	port := u.Port()
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", errors.New("invalid relay port")
		}
		port = strconv.FormatUint(n, 10)
	}
	if port == "80" && u.Scheme == "ws" || port == "443" && u.Scheme == "wss" {
		port = ""
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		u.Host = "[" + host + "]"
	} else {
		u.Host = host
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

// AuthSigner signs a NIP-42 challenge with the service identity.
type AuthSigner func(*nostr.Event) error

type Client struct {
	http     *http.Client
	endpoint string
	sign     AuthSigner
	now      func() time.Time
}

// NewClient guards the actual dial, with neither a proxy nor redirects.
func NewClient(sign AuthSigner) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: safefetch.PublicDialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sign: sign, now: time.Now}
}

type Capabilities struct {
	PubKey     string   `json:"pubkey"`
	NIPs       []int    `json:"supported_nips"`
	Profiles   []string `json:"supported_grasps"`
	Limitation struct {
		MaxLimit         int `json:"max_limit"`
		MaxSubscriptions int `json:"max_subscriptions"`
	} `json:"limitation"`
}

func (c *Client) Probe(ctx context.Context, endpoint string) (Capabilities, error) {
	var caps Capabilities
	endpoint, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return caps, err
	}
	if c.endpoint != "" && c.endpoint != endpoint {
		return caps, errors.New("relay endpoint not trusted by this transport")
	}
	u, _ := url.Parse(endpoint)
	if u.Scheme == "wss" {
		u.Scheme = "https"
	} else {
		u.Scheme = "http"
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return caps, err
	}
	req.Header.Set("Accept", "application/nostr+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return caps, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return caps, &Refusal{Reason: "rate-limited: NIP-11"}
	}
	if resp.StatusCode != http.StatusOK {
		return caps, errors.New("relay did not provide NIP-11")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(body) > 65536 {
		return caps, errors.New("invalid NIP-11 response body")
	}
	err = json.Unmarshal(body, &caps)
	return caps, err
}

type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "relay refused operation: " + r.Reason }
func RateLimited(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && strings.HasPrefix(r.Reason, "rate-limited:")
}
func ParkPeer(err error) bool {
	var r *Refusal
	return errors.As(err, &r) && (strings.HasPrefix(r.Reason, "restricted:") || strings.HasPrefix(r.Reason, "auth-required:") || strings.HasPrefix(r.Reason, "blocked:"))
}

type authExchange struct {
	challenge string
	done      chan struct{}
	result    error // published before done closes
}

type Frame struct {
	Type    string
	Event   nostr.Event
	Reason  string
	message string
	OK      bool
	bytes   int
	count   uint64
	auth    *authExchange
}

type sessionSocket interface {
	Read(context.Context) (websocket.MessageType, []byte, error)
	Write(context.Context, websocket.MessageType, []byte) error
	CloseNow() error
}

type Session struct {
	ctx          context.Context
	cancel       context.CancelCauseFunc
	conn         sessionSocket
	writing      chan struct{}
	endpoint     string
	client       *Client
	mu           sync.Mutex
	routes       map[string]chan Frame
	closedReason map[string]string // terminal CLOSED for active REQ routes
	queuedBytes  int
	seq          uint64
	challenges   chan string
	authChanged  chan struct{}
	auth         *authExchange
	authID       string
	authAttempts int
	done         chan struct{}
}

// NewClientForEndpoint uses an explicitly trusted transport for one endpoint.
// The caller owns address policy and TLS trust for this endpoint. Redirects
// and attempts to reuse the transport at another endpoint are forbidden.
func NewClientForEndpoint(endpoint string, transport http.RoundTripper, sign AuthSigner) (*Client, error) {
	endpoint, err := NormalizeEndpoint(endpoint)
	if err != nil || transport == nil {
		return nil, errors.New("trusted relay endpoint and transport required")
	}
	return &Client{endpoint: endpoint, http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sign: sign, now: time.Now}, nil
}

func (c *Client) Connect(ctx context.Context, endpoint string) (*Session, error) {
	endpoint, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	if c.endpoint != "" && c.endpoint != endpoint {
		return nil, errors.New("relay endpoint not trusted by this transport")
	}
	dialCtx, stop := context.WithTimeout(ctx, operationTimeout)
	defer stop()
	conn, resp, err := websocket.Dial(dialCtx, endpoint, &websocket.DialOptions{HTTPClient: c.http})
	if err != nil {
		if resp != nil {
			switch resp.StatusCode {
			case http.StatusTooManyRequests:
				return nil, &Refusal{Reason: "rate-limited: websocket handshake"}
			case http.StatusForbidden, http.StatusUnauthorized:
				return nil, &Refusal{Reason: "restricted: websocket handshake"}
			}
		}
		return nil, err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	s := &Session{ctx: ctx, cancel: cancel, conn: conn, writing: make(chan struct{}, 1), endpoint: endpoint, client: c, routes: make(map[string]chan Frame), challenges: make(chan string, maxAUTHExchanges), authChanged: make(chan struct{}), done: make(chan struct{})}
	conn.SetReadLimit(2 << 20)
	go s.read()
	return s, nil
}

func (s *Session) Close()                    { s.cancel(context.Canceled); <-s.done }
func (s *Session) Done() <-chan struct{}     { return s.ctx.Done() }
func (s *Session) Err() error                { return context.Cause(s.ctx) }
func (s *Session) Challenges() <-chan string { return s.challenges }

func (s *Session) write(ctx context.Context, label string, values ...any) error {
	raw, err := json.Marshal(append([]any{label}, values...))
	if err != nil {
		return err
	}
	switch label {
	case "REQ", "COUNT", "NEG-OPEN", "NEG-MSG":
		return s.writeFrame(ctx, raw, true)
	default:
		return s.writeFrame(ctx, raw, false)
	}
}

func (s *Session) writeFrame(ctx context.Context, raw []byte, routeScoped bool) error {
	ctx, stopWaiting := context.WithTimeout(ctx, operationTimeout)
	defer stopWaiting()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return s.Err()
	case s.writing <- struct{}{}:
	}
	defer func() { <-s.writing }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.Err(); err != nil {
		return err
	}
	if routeScoped {
		// After the route commits to a wire write, its cancellation must not
		// abort the shared WebSocket. Finish this frame or fail the session
		// on a transport error. A retired REQ still gets its matching CLOSE.
		wire, stopWrite := context.WithTimeout(s.ctx, operationTimeout)
		defer stopWrite()
		ctx = wire
	}
	err := s.conn.Write(ctx, websocket.MessageText, raw)
	if err != nil {
		s.cancel(err)
	}
	return err
}

func (s *Session) read() {
	defer close(s.done)
	defer close(s.challenges)
	defer s.conn.CloseNow()
	for {
		typ, raw, err := s.conn.Read(s.ctx)
		if err != nil {
			s.cancel(err)
			return
		}
		if typ != websocket.MessageText {
			continue
		}
		if err = s.route(raw); err != nil {
			s.cancel(err)
			return
		}
	}
}

func (s *Session) route(raw []byte) error {
	var v []json.RawMessage
	if json.Unmarshal(raw, &v) != nil || len(v) == 0 {
		return nil
	}
	var typ, key string
	if json.Unmarshal(v[0], &typ) != nil {
		return nil
	}
	if typ == "CLOSED" || typ == "NEG-ERR" || typ == "NEG-ERROR" {
		var id *string
		if len(v) < 3 || json.Unmarshal(v[1], &id) != nil || id == nil {
			return errors.New("malformed relay refusal")
		}
		key = *id
	} else if len(v) < 2 || json.Unmarshal(v[1], &key) != nil {
		return nil
	}
	if typ == "AUTH" && len(v) == 2 && key != "" && len(key) <= 1024 {
		return s.authenticate(key)
	}
	f := Frame{Type: typ, bytes: len(raw)}
	switch typ {
	case "OK":
		if len(v) != 4 || (string(v[2]) != "true" && string(v[2]) != "false") || json.Unmarshal(v[2], &f.OK) != nil || json.Unmarshal(v[3], &f.Reason) != nil {
			return errors.New("malformed OK")
		}
		s.mu.Lock()
		if key == s.authID && s.authID != "" {
			s.authID = ""
			if !f.OK {
				s.auth.result = &Refusal{Reason: f.Reason}
			}
			result := s.auth.result
			close(s.auth.done)
			s.mu.Unlock()
			if RateLimited(result) {
				return result
			}
			return nil
		}
		s.mu.Unlock()
		key = "ok:" + key
	case "EVENT":
		key = "req:" + key
		if len(v) != 3 || json.Unmarshal(v[2], &f.Event) != nil {
			return errors.New("malformed EVENT")
		}
	case "EOSE", "NEG-CLOSE":
		if typ == "EOSE" {
			key = "req:" + key
		} else {
			key = "neg:" + key
		}
		if len(v) != 2 {
			return errors.New("malformed relay boundary")
		}
	case "CLOSED", "NEG-ERR", "NEG-ERROR":
		if typ == "CLOSED" {
			key = "req:" + key
		} else {
			key = "neg:" + key
		}
		// NIP-77 permits a trailing record limit; routing only needs the reason.
		var reason *string
		if (typ == "CLOSED" && len(v) != 3) || json.Unmarshal(v[2], &reason) != nil || reason == nil {
			return errors.New("malformed relay refusal")
		}
		f.Reason = *reason
	case "COUNT":
		key = "count:" + key
		var count struct {
			Count       *uint64
			Approximate bool
		}
		if len(v) != 3 || json.Unmarshal(v[2], &count) != nil || count.Count == nil || count.Approximate {
			f.Type = "COUNT-INEXACT"
		} else {
			f.count = *count.Count
		}
	case "NEG-MSG":
		key = "neg:" + key
		if len(v) != 3 || json.Unmarshal(v[2], &f.message) != nil {
			return errors.New("malformed NEG-MSG")
		}
	default:
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if typ == "EOSE" && s.auth != nil {
		select {
		case <-s.auth.done:
			f.auth = s.auth
		default:
		}
	}
	ch := s.routes[key]
	if ch != nil && typ == "CLOSED" && !strings.HasPrefix(f.Reason, "auth-required:") {
		// Keep the terminal control result even if a subsequent socket
		// failure invalidates buffered events for this subscription.
		if s.closedReason == nil {
			s.closedReason = make(map[string]string)
		}
		s.closedReason[key] = f.Reason
	}
	if ch == nil && typ == "CLOSED" {
		id := strings.TrimPrefix(key, "req:")
		ch = s.routes["neg:"+id]
		if ch == nil {
			ch = s.routes["count:"+id]
		}
	}
	if ch != nil {
		if s.queuedBytes+f.bytes > 16<<20 {
			return errors.New("relay receive byte budget exhausted")
		}
		select {
		case ch <- f:
			s.queuedBytes += f.bytes
		default:
			return errors.New("relay receive queue full")
		}
	}
	return nil
}

func (s *Session) authenticate(challenge string) error {
	s.mu.Lock()
	if s.auth != nil && (s.auth.challenge == challenge || s.authID != "") {
		s.mu.Unlock()
		return nil
	}
	if s.authAttempts >= maxAUTHExchanges {
		s.mu.Unlock()
		return errors.New("relay AUTH renewal requires a new connection")
	}
	exchange := &authExchange{challenge: challenge, done: make(chan struct{})}
	s.auth = exchange
	s.authAttempts++
	close(s.authChanged)
	s.authChanged = make(chan struct{})
	s.mu.Unlock()
	select {
	case s.challenges <- challenge:
	default:
	} // observer is optional
	if s.client.sign == nil || !strings.HasPrefix(s.endpoint, "wss:") {
		exchange.result = &Refusal{Reason: "auth-required: no secure service signer"}
		close(exchange.done)
		return nil
	}
	ev := nostr.Event{Kind: nostr.KindClientAuthentication, CreatedAt: nostr.Timestamp(s.client.now().Unix()), Tags: nostr.Tags{{"relay", s.endpoint}, {"challenge", challenge}}}
	if err := s.client.sign(&ev); err != nil {
		return errors.New("could not sign relay AUTH")
	}
	s.mu.Lock()
	s.authID = ev.ID.Hex()
	s.mu.Unlock()
	return s.write(s.ctx, "AUTH", ev)
}

func (s *Session) awaitAuth(ctx context.Context) error { return s.awaitAuthAfter(ctx, nil) }
func (s *Session) awaitAuthAfter(ctx context.Context, previous *authExchange) error {
	ctx, stop := context.WithTimeout(ctx, operationTimeout)
	defer stop()
	for {
		s.mu.Lock()
		auth, changed := s.auth, s.authChanged
		s.mu.Unlock()
		var ready <-chan struct{}
		if auth != nil && auth != previous {
			ready = auth.done
		}
		// A completed exchange owns the result even when session cancellation
		// races with its negative ACK.
		select {
		case <-ready:
			return auth.result
		default:
		}
		select {
		case <-ready:
			return auth.result
		case <-changed:
			continue
		case <-s.ctx.Done():
			return s.Err()
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.Canceled) {
				return ctx.Err()
			}
			return &Refusal{Reason: "auth-required: no successful AUTH"}
		}
	}
}

const MaxSessionRoutes = 32

var ErrRouteCapacity = errors.New("relay route capacity exhausted")

func (s *Session) register(namespace, id string, depth int) (string, chan Frame, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return "", nil, nil, s.Err()
	}
	if len(s.routes) >= MaxSessionRoutes {
		return "", nil, nil, ErrRouteCapacity
	}
	if id == "" {
		s.seq++
		id = fmt.Sprintf("w2-%x", s.seq)
	}
	key := namespace + ":" + id
	if _, exists := s.routes[key]; exists {
		return "", nil, nil, errors.New("relay operation already pending")
	}
	ch := make(chan Frame, depth)
	s.routes[key] = ch
	return id, ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.routes, key)
		delete(s.closedReason, key)
		for {
			select {
			case f := <-ch:
				s.queuedBytes -= f.bytes
			default:
				return
			}
		}
	}, nil
}

func (s *Session) next(ctx context.Context, ch <-chan Frame) (Frame, error) {
	f, _, err := s.nextOrWake(ctx, ch, nil)
	return f, err
}

func (s *Session) nextOrWake(ctx context.Context, ch <-chan Frame, wake <-chan struct{}) (Frame, bool, error) {
	take := func(f Frame) (Frame, bool, error) {
		s.mu.Lock()
		s.queuedBytes -= f.bytes
		s.mu.Unlock()
		return f, false, nil
	}
	// A frame that was delivered before the session or the caller's context
	// ended still counts. select picks among ready cases at random, so without
	// this a relay that answers and closes at once loses its answer.
	delivered := func(err error) (Frame, bool, error) {
		select {
		case f := <-ch:
			return take(f)
		default:
			return Frame{}, false, err
		}
	}
	select {
	case <-s.ctx.Done():
		return delivered(s.Err())
	case <-ctx.Done():
		return delivered(ctx.Err())
	case <-wake:
		return Frame{}, true, nil
	case f := <-ch:
		return take(f)
	}
}

// Scoped disallows broad reads and non-deterministic search on this transport.
func Scoped(f nostr.Filter) bool {
	if f.Search != "" || (f.IDs != nil && len(f.IDs) == 0) || (f.Kinds != nil && len(f.Kinds) == 0) || (f.Authors != nil && len(f.Authors) == 0) {
		return false
	}
	for k, v := range f.Tags {
		if len(k) != 1 || len(v) == 0 {
			return false
		}
	}
	return len(f.IDs) > 0 || len(f.Kinds) > 0 && (len(f.Authors) > 0 || len(f.Tags) > 0)
}

// referenceScope is an explicit mailbox opt-in, not a generic relay filter.
func referenceScope(f nostr.Filter) bool {
	if f.Search != "" || f.Kinds != nil || f.IDs != nil || f.Authors != nil || len(f.Tags) != 1 {
		return false
	}
	for tag, values := range f.Tags {
		if len(tag) != 1 || !strings.Contains("aAeEq", tag) || len(values) == 0 {
			return false
		}
		for _, value := range values {
			if tag == "e" || tag == "E" || tag == "q" {
				if id, err := nostr.IDFromHex(value); err == nil && id.Hex() == value {
					continue
				}
				if tag != "q" {
					return false
				}
			}
			parts := strings.SplitN(value, ":", 3)
			if len(parts) != 3 {
				return false
			}
			k, err := strconv.ParseUint(parts[0], 10, 16)
			pk, pkErr := nostr.PubKeyFromHex(parts[1])
			if err != nil || !nostr.Kind(k).IsAddressable() || pkErr != nil || pk.Hex() != parts[1] || strconv.FormatUint(k, 10) != parts[0] {
				return false
			}
		}
	}
	return true
}

// Subscription owns one REQ and exposes EVENT, EOSE and CLOSED. The owner
// must close it when finished, even after a deadline or negative response.
type Subscription struct {
	s          *Session
	id         string
	filter     nostr.Filter
	frames     <-chan Frame
	remove     func()
	close      sync.Once
	retried    bool
	authAtEOSE *authExchange
}

func (s *Session) Subscribe(ctx context.Context, f nostr.Filter) (*Subscription, error) {
	if !Scoped(f) {
		return nil, errors.New("unscoped relay filter")
	}
	return s.subscribe(ctx, f)
}

func (s *Session) SubscribeReferences(ctx context.Context, f nostr.Filter) (*Subscription, error) {
	if !referenceScope(f) {
		return nil, errors.New("invalid mailbox reference scope")
	}
	return s.subscribe(ctx, f)
}

func (s *Session) subscribe(ctx context.Context, f nostr.Filter) (*Subscription, error) {
	id, ch, remove, err := s.register("req", "", max(64, min(f.Limit, 500)+3))
	if err != nil {
		return nil, err
	}
	if err = s.write(ctx, "REQ", id, f); err != nil {
		remove()
		return nil, err
	}
	return &Subscription{s: s, id: id, filter: f.Clone(), frames: ch, remove: remove}, nil
}

func (r *Subscription) Next(ctx context.Context) (Frame, error) {
	f, _, err := r.NextOrWake(ctx, nil)
	return f, err
}

// NextOrWake waits for a frame or an admission-change notification without a
// polling timer or a separate reader goroutine.
func (r *Subscription) NextOrWake(ctx context.Context, wake <-chan struct{}) (Frame, bool, error) {
	// A failed session invalidates its queued subscription work. Go select
	// does not prioritize cancellation when the frame (or wake) is also ready.
	// Recheck after dequeue as well: cancellation may have raced that receive.
	if err := r.sessionFailure(); err != nil {
		return Frame{}, false, err
	}
	if err := ctx.Err(); err != nil {
		return Frame{}, false, err
	}
	f, woke, err := r.s.nextOrWake(ctx, r.frames, wake)
	if cause := r.sessionFailure(); cause != nil {
		return Frame{}, false, cause
	}
	if cause := ctx.Err(); cause != nil {
		return Frame{}, false, cause
	}
	if err != nil || woke {
		return f, woke, err
	}
	switch f.Type {
	case "EVENT":
		if !r.filter.Matches(f.Event) {
			return Frame{}, false, errors.New("relay delivered event outside subscription scope")
		}
		if err = nostrverify.ValidateEventIDAndSignature(&f.Event); err != nil {
			return Frame{}, false, errors.New("relay delivered invalid event")
		}
	case "EOSE":
		r.authAtEOSE = f.auth
		r.retried = false
	}
	return f, false, nil
}

func (r *Subscription) sessionFailure() error {
	cause := r.s.Err()
	if cause == nil || errors.Is(cause, context.Canceled) {
		return cause
	}
	r.s.mu.Lock()
	reason, refused := r.s.closedReason["req:"+r.id]
	r.s.mu.Unlock()
	if refused {
		return &Refusal{Reason: reason}
	}
	return cause
}

func (f Frame) WireSize() int { return f.bytes }

// RetryAuth reissues this REQ at most once, after the matching AUTH OK.
func (r *Subscription) RetryAuth(ctx context.Context, reason string) error {
	if r.retried || !strings.HasPrefix(reason, "auth-required:") {
		return &Refusal{Reason: reason}
	}
	r.retried = true
	if err := r.s.awaitAuthAfter(ctx, r.authAtEOSE); err != nil {
		return err
	}
	return r.s.write(ctx, "REQ", r.id, r.filter)
}

func (r *Subscription) Close() {
	r.close.Do(func() {
		r.remove()
		if r.s.ctx.Err() == nil {
			ctx, cancel := context.WithTimeout(r.s.ctx, 2*time.Second)
			defer cancel()
			if err := r.s.write(ctx, "CLOSE", r.id); err != nil {
				// If even CLOSE cannot get onto the wire, do not leave the
				// relay holding an orphaned subscription on this session.
				r.s.cancel(err)
			}
		}
	})
}

// Publish succeeds only after an OK for this exact signed event. A negative
// OK is returned alongside its refusal; retry ownership stays with callers.
func (s *Session) Publish(ctx context.Context, event nostr.Event) (Frame, error) {
	if err := nostrverify.ValidateEventIDAndSignature(&event); err != nil {
		return Frame{}, err
	}
	return s.publish(ctx, event.ID, func(ctx context.Context) error {
		return s.write(ctx, "EVENT", event)
	})
}

// PublishSignedJSON sends persisted signed event bytes verbatim and waits for
// the exact event's OK. It does not reserialize the supplied JSON object.
func (s *Session) PublishSignedJSON(ctx context.Context, raw []byte) (Frame, error) {
	return s.PublishSignedJSONFenced(ctx, raw, nil)
}

// PublishSignedJSONFenced runs fence around each exact wire write, including
// an AUTH retry. The correlated OK is awaited after the fence is released.
func (s *Session) PublishSignedJSONFenced(ctx context.Context, raw []byte, fence func(context.Context, func() error) error) (Frame, error) {

	var event nostr.Event
	if err := json.Unmarshal(raw, &event); err != nil {
		return Frame{}, fmt.Errorf("invalid persisted event JSON: %w", err)
	}
	if err := nostrverify.ValidateEventIDAndSignature(&event); err != nil {
		return Frame{}, err
	}
	frame := make([]byte, 0, len(raw)+10)
	frame = append(frame, `["EVENT",`...)
	frame = append(frame, raw...)
	frame = append(frame, ']')
	return s.publish(ctx, event.ID, func(ctx context.Context) error {
		write := func() error { return s.writeFrame(ctx, frame, false) }
		if fence != nil {
			return fence(ctx, write)
		}
		return write()
	})
}

func (s *Session) publish(ctx context.Context, id nostr.ID, send func(context.Context) error) (Frame, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	_, ch, remove, err := s.register("ok", id.Hex(), 2)
	if err != nil {
		return Frame{}, err
	}
	defer remove()
	for attempt := 0; attempt < 2; attempt++ {
		if err = send(ctx); err != nil {
			return Frame{}, err
		}
		f, err := s.next(ctx, ch)
		if err != nil {
			return Frame{}, err
		}
		if f.OK {
			return f, nil
		}
		if attempt != 0 || !strings.HasPrefix(f.Reason, "auth-required:") {
			return f, &Refusal{Reason: f.Reason}
		}
		if err = s.awaitAuth(ctx); err != nil {
			return f, err
		}
	}
	panic("unreachable publish attempt")
}

// NextAvailable drains a frame already queued at a handoff boundary without
// waiting for another relay message. Like Next, it requires a sole reader.
func (r *Subscription) NextAvailable(ctx context.Context) (Frame, bool, error) {
	if len(r.frames) == 0 {
		return Frame{}, false, nil
	}
	frame, err := r.Next(ctx)
	return frame, err == nil, err
}
