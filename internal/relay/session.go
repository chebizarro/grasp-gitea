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
	http *http.Client
	sign AuthSigner
	now  func() time.Time
}

// NewClient guards the actual dial, with neither a proxy nor redirects.
func NewClient(sign AuthSigner) *Client {
	return &Client{http: &http.Client{Transport: &http.Transport{
		DialContext: safefetch.PublicDialContext, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, IdleConnTimeout: 30 * time.Second,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sign: sign, now: time.Now}
}

type Capabilities struct {
	NIPs       []int    `json:"supported_nips"`
	Profiles   []string `json:"supported_grasps"`
	Limitation struct {
		MaxLimit int `json:"max_limit"`
	} `json:"limitation"`
}

func (c *Client) Probe(ctx context.Context, endpoint string) (Capabilities, error) {
	var caps Capabilities
	endpoint, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return caps, err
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

type Frame struct {
	Type    string
	Event   nostr.Event
	Reason  string
	message string
	OK      bool
	bytes   int
}

type Session struct {
	ctx         context.Context
	cancel      context.CancelCauseFunc
	conn        *websocket.Conn
	endpoint    string
	client      *Client
	mu          sync.Mutex
	routes      map[string]chan Frame
	queuedBytes int
	seq         uint64
	challenges  chan string
	authDone    chan struct{}
	authID      string
	authOK      bool
	authStarted bool
	done        chan struct{}
}

func (c *Client) Connect(ctx context.Context, endpoint string) (*Session, error) {
	endpoint, err := NormalizeEndpoint(endpoint)
	if err != nil {
		return nil, err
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
	s := &Session{ctx: ctx, cancel: cancel, conn: conn, endpoint: endpoint, client: c, routes: make(map[string]chan Frame), challenges: make(chan string, 1), authDone: make(chan struct{}), done: make(chan struct{})}
	conn.SetReadLimit(2 << 20)
	go s.read()
	return s, nil
}

func (s *Session) Close()                    { s.cancel(context.Canceled); <-s.done }
func (s *Session) Done() <-chan struct{}     { return s.ctx.Done() }
func (s *Session) Err() error                { return context.Cause(s.ctx) }
func (s *Session) Challenges() <-chan string { return s.challenges }

func (s *Session) write(ctx context.Context, values ...any) error {
	ctx, stop := context.WithTimeout(ctx, operationTimeout)
	defer stop()
	raw, err := json.Marshal(values)
	if err != nil {
		return err
	}
	if err = s.conn.Write(ctx, websocket.MessageText, raw); err != nil {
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
	if json.Unmarshal(raw, &v) != nil || len(v) < 2 {
		return nil
	}
	var typ, key string
	if json.Unmarshal(v[0], &typ) != nil || json.Unmarshal(v[1], &key) != nil {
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
			s.authOK = f.OK
			close(s.authDone)
			s.mu.Unlock()
			if !f.OK && RateLimited(&Refusal{Reason: f.Reason}) {
				return &Refusal{Reason: f.Reason}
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
		if len(v) != 3 || json.Unmarshal(v[2], &f.Reason) != nil {
			return errors.New("malformed relay refusal")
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
	ch := s.routes[key]
	if ch == nil && typ == "CLOSED" {
		ch = s.routes["neg:"+strings.TrimPrefix(key, "req:")]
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
	if s.authStarted {
		return nil
	}
	s.authStarted = true
	s.challenges <- challenge
	if s.client.sign == nil || !strings.HasPrefix(s.endpoint, "wss:") {
		close(s.authDone)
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

func (s *Session) awaitAuth(ctx context.Context) error {
	ctx, stop := context.WithTimeout(ctx, operationTimeout)
	defer stop()
	select {
	case <-s.authDone:
		if s.authOK {
			return nil
		}
	case <-s.ctx.Done():
		return s.Err()
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
	}
	return &Refusal{Reason: "auth-required: no successful AUTH"}
}

func (s *Session) register(namespace, id string, depth int) (string, chan Frame, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return "", nil, nil, s.Err()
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
	select {
	case <-s.ctx.Done():
		return Frame{}, s.Err()
	case <-ctx.Done():
		return Frame{}, ctx.Err()
	case f := <-ch:
		s.mu.Lock()
		s.queuedBytes -= f.bytes
		s.mu.Unlock()
		return f, nil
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

// Subscription owns one REQ and exposes EVENT, EOSE and CLOSED. The owner
// must close it when finished, even after a deadline or negative response.
type Subscription struct {
	s       *Session
	id      string
	filter  nostr.Filter
	frames  <-chan Frame
	remove  func()
	close   sync.Once
	retried bool
}

func (s *Session) Subscribe(ctx context.Context, f nostr.Filter) (*Subscription, error) {
	if !Scoped(f) {
		return nil, errors.New("unscoped relay filter")
	}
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
	f, err := r.s.next(ctx, r.frames)
	if err != nil {
		return f, err
	}
	if f.Type == "EVENT" {
		if !r.filter.Matches(f.Event) {
			return Frame{}, errors.New("relay delivered event outside subscription scope")
		}
		if err = nostrverify.ValidateEventIDAndSignature(&f.Event); err != nil {
			return Frame{}, errors.New("relay delivered invalid event")
		}
	}
	return f, nil
}

// RetryAuth reissues this REQ at most once, after the matching AUTH OK.
func (r *Subscription) RetryAuth(ctx context.Context, reason string) error {
	if r.retried || !strings.HasPrefix(reason, "auth-required:") {
		return &Refusal{Reason: reason}
	}
	r.retried = true
	if err := r.s.awaitAuth(ctx); err != nil {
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
			_ = r.s.write(ctx, "CLOSE", r.id)
		}
	})
}

// Publish succeeds only after an OK for this exact signed event. A negative
// OK is returned alongside its refusal; retry ownership stays with callers.
func (s *Session) Publish(ctx context.Context, event nostr.Event) (Frame, error) {
	if err := nostrverify.ValidateEventIDAndSignature(&event); err != nil {
		return Frame{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	_, ch, remove, err := s.register("ok", event.ID.Hex(), 2)
	if err != nil {
		return Frame{}, err
	}
	defer remove()
	for attempt := 0; attempt < 2; attempt++ {
		if err = s.write(ctx, "EVENT", event); err != nil {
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
