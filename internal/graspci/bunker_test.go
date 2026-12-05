package graspci

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"fiatjaf.com/nostr/nip46"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type testBunker struct {
	transport, user                nostr.SecretKey
	endpoint                       string
	mode                           atomic.Int32
	decrypts, pairings, identities atomic.Int32
	mu                             sync.Mutex
	clients                        map[nostr.PubKey]bool
	now                            atomic.Int64
	decryptRequests                chan nostr.Event
	decryptWait                    <-chan struct{}
	rejectDecryptPublish           bool
}

func newTestBunker(t *testing.T) (*testBunker, *SecretBunker) {
	t.Helper()
	f := &testBunker{transport: nostr.Generate(), user: nostr.Generate(), clients: map[nostr.PubKey]bool{}}
	f.now.Store(1730000000)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		var frames []json.RawMessage
		var sub, recipient string
		const challenge = "fixture-nip42-challenge"
		var authenticated nostr.PubKey
		for {
			if wsjson.Read(ctx, c, &frames) != nil {
				return
			}
			var label string
			_ = json.Unmarshal(frames[0], &label)
			switch label {
			case "REQ":
				var filter nostr.Filter
				if len(frames) != 3 || json.Unmarshal(frames[1], &sub) != nil || json.Unmarshal(frames[2], &filter) != nil ||
					!slices.Equal(filter.Kinds, []nostr.Kind{nostr.KindNostrConnect}) || !slices.Equal(filter.Authors, []nostr.PubKey{f.transport.Public()}) || len(filter.Tags["p"]) != 1 || !filter.LimitZero {
					t.Error("unscoped bunker subscription")
					return
				}
				recipient = filter.Tags["p"][0]
				if authenticated == (nostr.PubKey{}) {
					if wsjson.Write(ctx, c, []any{"AUTH", challenge}) != nil || wsjson.Write(ctx, c, []any{"CLOSED", sub, "auth-required: fixture"}) != nil {
						return
					}
					continue
				}
				if authenticated.Hex() != recipient {
					t.Error("AUTH key does not own the response mailbox")
					return
				}
				if wsjson.Write(ctx, c, []any{"EOSE", sub}) != nil {
					return
				}
			case "AUTH":
				var auth nostr.Event
				if json.Unmarshal(frames[1], &auth) != nil || auth.Kind != 22242 || !auth.VerifySignature() || auth.PubKey.Hex() != recipient || !slices.ContainsFunc(auth.Tags, func(tag nostr.Tag) bool { return slices.Equal(tag, nostr.Tag{"challenge", challenge}) }) {
					t.Error("invalid NIP-42 authentication")
					return
				}
				authenticated = auth.PubKey
				if wsjson.Write(ctx, c, []any{"OK", auth.ID.Hex(), true, ""}) != nil {
					return
				}
			case "CLOSE":
				return
			case "EVENT":
				var ev nostr.Event
				if sub == "" || json.Unmarshal(frames[1], &ev) != nil || !ev.VerifySignature() || ev.PubKey != authenticated || ev.CreatedAt != nostr.Timestamp(f.now.Load()) || ev.Kind != nostr.KindNostrConnect || len(ev.Tags) != 1 || !slices.Equal(ev.Tags[0], nostr.Tag{"p", f.transport.Public().Hex()}) {
					t.Error("invalid bunker request event")
					return
				}
				key, err := nip44.GenerateConversationKey(ev.PubKey, f.transport)
				if err != nil {
					return
				}
				plain, err := nip44.Decrypt(ev.Content, key)
				var req nip46.Request
				if err != nil || json.Unmarshal([]byte(plain), &req) != nil {
					t.Error("invalid NIP-46 request")
					return
				}
				accepted, reason := true, ""
				if req.Method == "nip44_decrypt" && f.rejectDecryptPublish {
					accepted, reason = false, "restricted: response mailbox is read-only"
				}
				if wsjson.Write(ctx, c, []any{"OK", ev.ID.Hex(), accepted, reason}) != nil {
					return
				}
				response := nip46.Response{ID: req.ID}
				switch req.Method {
				case "connect":
					if len(req.Params) < 3 || req.Params[1] != "one-time-fixture" || req.Params[2] != "get_public_key,nip44_decrypt" {
						response.Error = "refused"
					} else {
						f.pairings.Add(1)
						f.mu.Lock()
						f.clients[ev.PubKey] = true
						f.mu.Unlock()
						response.Result = "ack"
					}
				case "get_public_key":
					f.identities.Add(1)
					f.mu.Lock()
					allowed := f.clients[ev.PubKey]
					f.mu.Unlock()
					if !allowed {
						response.Error = "unknown client"
					} else if f.mode.Load() == 4 {
						response.Result = "bad key"
					} else {
						response.Result = f.user.Public().Hex()
					}
				case "nip44_decrypt":
					f.decrypts.Add(1)
					if f.decryptRequests != nil {
						select {
						case f.decryptRequests <- ev:
						case <-ctx.Done():
							return
						}
						select {
						case <-f.decryptWait:
						case <-ctx.Done():
							return
						}
					}
					f.mu.Lock()
					allowed := f.clients[ev.PubKey]
					f.mu.Unlock()
					switch {
					case !allowed || f.mode.Load() == 1:
						response.Error = "refused: PRIVATE_FIXTURE_MARKER"
					case f.mode.Load() == 2:
						response.Result = nostr.Generate().Hex()
					case f.mode.Load() == 3:
						return
					default:
						from, err := nostr.PubKeyFromHex(req.Params[0])
						if err != nil {
							t.Error("invalid wrap public key")
							return
						}
						shared, err := nip44.GenerateConversationKey(from, f.user)
						if err == nil {
							response.Result, err = nip44.Decrypt(req.Params[1], shared)
						}
						if err != nil {
							response.Error = "key mismatch"
						}
					}
				default:
					t.Error("unexpected NIP-46 method")
					return
				}
				// A signed, correctly routed response with a stale correlation ID
				// must not release a value or conclude the request.
				answers := []nip46.Response{{ID: "unrelated", Result: "ignore"}}
				if req.Method == "nip44_decrypt" && response.Error == "" && f.mode.Load() == 0 {
					answers = append(answers, nip46.Response{ID: req.ID, Result: "invalid matching result"})
				}
				for _, answer := range append(answers, response) {
					raw, _ := json.Marshal(answer)
					ct, err := nip44.Encrypt(string(raw), key)
					if err != nil {
						return
					}
					reply := nostr.Event{Kind: nostr.KindNostrConnect, CreatedAt: ev.CreatedAt, Tags: nostr.Tags{{"p", ev.PubKey.Hex()}}, Content: ct}
					if reply.Sign(f.transport) != nil || wsjson.Write(ctx, c, []any{"EVENT", sub, reply}) != nil {
						return
					}
				}
				if (req.Method == "nip44_decrypt" && f.mode.Load() == 2) || (req.Method == "get_public_key" && f.mode.Load() == 4) {
					if wsjson.Write(ctx, c, []any{"CLOSED", sub, "restricted: no matching key"}) != nil {
						return
					}
				}
			}
		}
	}))
	t.Cleanup(server.Close)
	f.endpoint = "wss" + strings.TrimPrefix(server.URL, "https") + "/"
	client := &SecretBunker{Now: func() nostr.Timestamp { return nostr.Timestamp(f.now.Load()) }, Connect: func(ctx context.Context, ep string, sign relay.AuthSigner) (*relay.Session, error) {
		c, err := relay.NewClientForEndpoint(f.endpoint, server.Client().Transport, sign)
		if err != nil {
			return nil, err
		}
		return c.Connect(ctx, ep)
	}}
	return f, client
}

func (f *testBunker) url() string {
	return "bunker://" + f.transport.Public().Hex() + "?relay=" + url.QueryEscape(f.endpoint) + "&secret=one-time-fixture"
}

func bunkerFrontier(t *testing.T, b *SecretBunker) (SecretFrontier, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ci.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ledger, err := db.ParityCILedger("test")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewSecretKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	return SecretFrontier{Keys: ring, Bunker: b, Store: ledger}, path
}

func bunkerReceipt(at int64) store.CISecretReceipt {
	return store.CISecretReceipt{Coordinate: "scope", EventID: "at-" + time.Unix(at, 0).String(), Author: "author", AdvertisementID: "ad", CreatedAt: at}
}

func bunkerApply(t *testing.T, s SecretFrontier, at int64, set map[string]string, remove ...string) {
	t.Helper()
	if n, err := s.Apply(t.Context(), bunkerReceipt(at), wire.SecretOperations{Set: set, Remove: remove}); err != nil || n != len(set)+len(remove) {
		t.Fatalf("frontier apply n=%d err=%v", n, err)
	}
}

func bunkerBinding(t *testing.T, s SecretFrontier) scopeBinding {
	t.Helper()
	rows, err := s.Store.SecretFrontier(t.Context(), "scope")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Name == bunkerSecret {
			b, err := s.readBinding(row)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatal("missing binding")
	return scopeBinding{}
}

func bunkerRelease(ctx context.Context, s SecretFrontier, names ...string) (map[string][]byte, error) {
	return s.Release(ctx, Trigger{Event: nostr.Event{Kind: 30618}}, []string{"scope"}, names, nil, func(context.Context, Trigger, string) (bool, error) { return true, nil })
}

func TestCIBunkerSealing(t *testing.T) {
	f, client := newTestBunker(t)
	frontier, _ := bunkerFrontier(t, client)
	bunkerApply(t, frontier, 1, map[string]string{"FIRST": "previous value"})
	bunkerApply(t, frontier, 2, map[string]string{bunkerSecret: f.url()})
	binding := bunkerBinding(t, frontier)
	conn, err := parseBunkerConnection(binding.Credential)
	if err != nil || conn.pairing || conn.secret != "" || binding.Key.User != f.user.Public().Hex() {
		t.Fatal("binding not sanitized")
	}
	defer clear(conn.client[:])
	f.now.Add(1)
	offline := frontier
	offline.Bunker = &SecretBunker{Connect: func(context.Context, string, relay.AuthSigner) (*relay.Session, error) {
		t.Error("ordinary bound update contacted bunker")
		return nil, errors.New("offline")
	}}
	bunkerApply(t, offline, 3, map[string]string{"SECOND": "later value"})
	rows, err := frontier.Store.SecretFrontier(t.Context(), "scope")
	if err != nil || len(rows) != 3 {
		t.Fatal("incomplete frontier")
	}
	for _, row := range rows {
		if row.Name == bunkerSecret {
			continue
		}
		var sealed sealedValue
		if !strings.HasPrefix(row.KeyID, sealedKeyPrefix) || frontier.Keys.openSecretJSON(row, &sealed) != nil || sealed.Key != binding.Key {
			t.Fatal("value not stored sealed")
		}
		if row.Name == "FIRST" && row.CreatedAt != 1 {
			t.Fatal("resealing changed the original receipt")
		}
	}
	values, err := bunkerRelease(t.Context(), frontier, "FIRST", "SECOND")
	if err != nil || string(values["FIRST"]) != "previous value" || string(values["SECOND"]) != "later value" || f.decrypts.Load() != 1 {
		t.Fatalf("failed one-unwrap release: %v", err)
	}
	for _, v := range values {
		clear(v)
	}
	values, err = bunkerRelease(t.Context(), frontier, "SECOND")
	if err != nil || len(values) != 1 || string(values["SECOND"]) != "later value" || f.decrypts.Load() != 2 {
		t.Fatalf("failed named release: %v", err)
	}
	clear(values["SECOND"])
	f.mu.Lock()
	expectedClient := len(f.clients) == 1 && f.clients[conn.client.Public()]
	f.mu.Unlock()
	if !expectedClient || f.pairings.Load() != 1 || f.identities.Load() != 1 {
		t.Fatal("did not reuse dedicated established connection")
	}
	for _, mode := range []int32{1, 2, 3} {
		f.mode.Store(mode)
		if values, err := bunkerRelease(t.Context(), frontier, "FIRST", "SECOND"); values != nil || !errors.Is(err, ErrSecretStartupFailure) || err.Error() != ErrSecretStartupFailure.Error() {
			t.Fatal("unsafe release or sensitive diagnostic")
		}
	}
	f.mode.Store(0)
	bunkerApply(t, frontier, 4, map[string]string{"PLAIN": "post-removal value"}, bunkerSecret)
	if values, err := bunkerRelease(t.Context(), frontier, "FIRST"); values != nil || !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatal("binding removal downgraded old ciphertext")
	}
	if values, err := bunkerRelease(t.Context(), frontier, "PLAIN"); err != nil || string(values["PLAIN"]) != "post-removal value" {
		t.Fatal("new values cannot be released after removal")
	} else {
		clear(values["PLAIN"])
	}
	bunkerApply(t, frontier, 5, map[string]string{bunkerSecret: binding.Credential})
	if rebound := bunkerBinding(t, frontier); rebound.Key != binding.Key || f.pairings.Load() != 1 {
		t.Fatal("same-user rebinding did not recover original key")
	}
}

func TestCIBunkerKeyRotation(t *testing.T) {
	first, c1 := newTestBunker(t)
	second, c2 := newTestBunker(t)
	client := *c1
	client.Connect = func(ctx context.Context, ep string, sign relay.AuthSigner) (*relay.Session, error) {
		if ep == second.endpoint {
			return c2.Connect(ctx, ep, sign)
		}
		return c1.Connect(ctx, ep, sign)
	}
	s, _ := bunkerFrontier(t, &client)
	bunkerApply(t, s, 1, map[string]string{bunkerSecret: first.url(), "TOKEN": "retain"})
	before := bunkerBinding(t, s)
	second.mode.Store(4)
	if n, err := s.Apply(t.Context(), bunkerReceipt(2), wire.SecretOperations{Set: map[string]string{bunkerSecret: second.url(), "REJECTED": "must not store"}}); n != 0 || !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatal("unknown bunker user key did not reject whole update")
	}
	if after := bunkerBinding(t, s); after != before {
		t.Fatal("refused binding changed frontier")
	}
	rows, _ := s.Store.SecretFrontier(t.Context(), "scope")
	if len(rows) != 2 {
		t.Fatal("refused update stored a value")
	}
	second.mode.Store(0)
	bunkerApply(t, s, 3, map[string]string{bunkerSecret: second.url(), "NEW": "new value"})
	after := bunkerBinding(t, s)
	if after.Key.Public == before.Key.Public || after.Key.User == before.Key.User || first.decrypts.Load() != 1 {
		t.Fatal("changed bunker user did not rotate and reseal")
	}
	values, err := bunkerRelease(t.Context(), s, "TOKEN", "NEW")
	if err != nil || string(values["TOKEN"]) != "retain" || string(values["NEW"]) != "new value" || second.decrypts.Load() != 1 {
		t.Fatalf("failed to release rotated scope: %v", err)
	}
	for _, v := range values {
		clear(v)
	}
}

func TestCIBunkerResealRollback(t *testing.T) {
	for _, step := range []struct{ name, trigger string }{
		{"first rewrite", `BEFORE UPDATE ON ci_secret_frontier WHEN OLD.name='FIRST'`},
		{"second rewrite", `BEFORE UPDATE ON ci_secret_frontier WHEN OLD.name='SECOND'`},
		{"binding write", `BEFORE INSERT ON ci_secret_frontier WHEN NEW.name='WORKFLOW_SECRETS_DECRYPTION_BUNKER'`},
		{"new value after binding write", `BEFORE INSERT ON ci_secret_frontier WHEN NEW.name='Z_NEW'`},
	} {
		t.Run(step.name, func(t *testing.T) {
			f, b := newTestBunker(t)
			s, path := bunkerFrontier(t, b)
			bunkerApply(t, s, 1, map[string]string{"FIRST": "one", "SECOND": "two"})
			sqlDB, err := sql.Open("sqlite3", path)
			if err != nil {
				t.Fatal(err)
			}
			defer sqlDB.Close()
			if _, err := sqlDB.Exec(`CREATE TRIGGER injected_rollback ` + step.trigger + ` BEGIN SELECT RAISE(ABORT,'injected failure'); END`); err != nil {
				t.Fatal(err)
			}
			n, err := s.Apply(t.Context(), bunkerReceipt(2), wire.SecretOperations{Set: map[string]string{bunkerSecret: f.url(), "Z_NEW": "must not survive"}})
			if n != 0 || err == nil || !strings.Contains(err.Error(), "injected failure") {
				t.Fatalf("did not reach the fault point: %d %v", n, err)
			}
			reopened, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			s.Store, err = reopened.ParityCILedger("test")
			if err != nil {
				t.Fatal(err)
			}
			rows, err := s.Store.SecretFrontier(t.Context(), "scope")
			if err != nil || len(rows) != 2 {
				t.Fatal("partial scope transition survived rollback")
			}
			for _, row := range rows {
				if row.CreatedAt != 1 || row.KeyID != "v1" {
					t.Fatal("partially committed rewrite")
				}
			}
		})
	}
}

func TestCIBunkerFanoutUsesOneSignedRequest(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	f, working := newTestBunker(t)
	f.decryptRequests = make(chan nostr.Event, 1)
	allowReply := make(chan struct{})
	f.decryptWait = allowReply
	// ACK and the signed response come from different relay paths.
	f.rejectDecryptPublish = true
	silentRequests := make(chan nostr.Event, 1)
	silent := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		var frame []json.RawMessage
		for wsjson.Read(ctx, ws, &frame) == nil {
			switch string(frame[0]) {
			case `"REQ"`:
				var id string
				if json.Unmarshal(frame[1], &id) != nil || wsjson.Write(ctx, ws, []any{"EOSE", id}) != nil {
					return
				}
			case `"EVENT"`:
				var ev nostr.Event
				if json.Unmarshal(frame[1], &ev) != nil || wsjson.Write(ctx, ws, []any{"OK", ev.ID.Hex(), true, ""}) != nil {
					return
				}
				key, err := nip44.GenerateConversationKey(ev.PubKey, f.transport)
				if err != nil {
					return
				}
				plain, err := nip44.Decrypt(ev.Content, key)
				var req nip46.Request
				if err != nil || json.Unmarshal([]byte(plain), &req) != nil {
					t.Error("invalid bunker fanout ciphertext")
					return
				}
				if req.Method == "nip44_decrypt" {
					select {
					case silentRequests <- ev:
					case <-ctx.Done():
						return
					}
				}
			case `"CLOSE"`:
				return
			}
		}
	}))
	t.Cleanup(silent.Close)
	silentEndpoint := "wss" + strings.TrimPrefix(silent.URL, "https") + "/"
	const stalled = "wss://stalled.fixture/"
	stalledStarted := make(chan struct{})
	stalledDone := make(chan struct{})
	var trackStalled atomic.Bool
	client := *working
	client.Connect = func(ctx context.Context, ep string, sign relay.AuthSigner) (*relay.Session, error) {
		if ep == stalled {
			if trackStalled.Load() {
				close(stalledStarted)
				defer close(stalledDone)
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if ep == silentEndpoint {
			rel, err := relay.NewClientForEndpoint(ep, silent.Client().Transport, sign)
			if err != nil {
				return nil, err
			}
			return rel.Connect(ctx, ep)
		}
		return working.Connect(ctx, ep, sign)
	}
	s, _ := bunkerFrontier(t, &client)
	binding := "bunker://" + f.transport.Public().Hex() + "?relay=" + url.QueryEscape(silentEndpoint) +
		"&relay=" + url.QueryEscape(f.endpoint) + "&relay=" + url.QueryEscape(stalled) + "&secret=one-time-fixture"
	bunkerApply(t, s, 1, map[string]string{bunkerSecret: binding, "TOKEN": "fanout-value"})
	trackStalled.Store(true)
	type result struct {
		values map[string][]byte
		err    error
	}
	finished := make(chan result, 1)
	go func() {
		values, err := bunkerRelease(ctx, s, "TOKEN")
		finished <- result{values, err}
	}()
	var a, b nostr.Event
	select {
	case a = <-silentRequests:
	case <-ctx.Done():
		t.Fatal("no unwrap was published on the first, silent relay")
	}
	select {
	case b = <-f.decryptRequests:
	case <-ctx.Done():
		t.Fatal("no unwrap was published on the responsive relay")
	}
	select {
	case <-stalledStarted:
	case <-ctx.Done():
		t.Fatal("stalled path was not attempted")
	}
	close(allowReply)
	if a.ID != b.ID || a.Content != b.Content || a.Sig != b.Sig {
		t.Fatal("relay fanout minted a distinct unwrap request")
	}
	select {
	case got := <-finished:
		select {
		case <-stalledDone:
		default:
			t.Fatal("winning RPC returned before cleanup of the stalled path")
		}
		defer clear(got.values["TOKEN"])
		if got.err != nil || string(got.values["TOKEN"]) != "fanout-value" || f.decrypts.Load() != 1 {
			t.Fatalf("responsive relay did not unlock the value: %v", got.err)
		}
	case <-ctx.Done():
		t.Fatal("silent relay suppressed the valid response")
	}
}

func TestCIBoundScopeRejectsOperatorOverride(t *testing.T) {
	f, b := newTestBunker(t)
	s, _ := bunkerFrontier(t, b)
	bunkerApply(t, s, 1, map[string]string{bunkerSecret: f.url(), "TOKEN": "sealed"})
	f.mode.Store(1)
	got, err := s.Release(t.Context(), Trigger{Event: nostr.Event{Kind: 30618}}, []string{"scope"}, []string{"TOKEN"},
		map[string][]byte{"TOKEN": []byte("operator")}, func(context.Context, Trigger, string) (bool, error) { return true, nil })
	if got != nil || !errors.Is(err, ErrSecretStartupFailure) || f.decrypts.Load() != 0 {
		t.Fatal("bound scope allowed an operator override")
	}
}

func TestCIPrivateBunkerRequiresProvisionedCredential(t *testing.T) {
	f, b := newTestBunker(t)
	credential, _, err := b.enroll(t.Context(), f.url())
	if err != nil {
		t.Fatal(err)
	}
	b.EstablishedOnly = true
	if _, _, err := b.enroll(t.Context(), f.url()); !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatal("private mode allowed pairing without an approved client identity")
	}
	if got, _, err := b.enroll(t.Context(), credential); err != nil || got != credential || f.pairings.Load() != 1 {
		t.Fatalf("provisioned credential was not reused: %v", err)
	}
}

func TestCISQLiteResealScrubsLiveFiles(t *testing.T) {
	f, b := newTestBunker(t)
	s, path := bunkerFrontier(t, b)
	bunkerApply(t, s, 1, map[string]string{"TOKEN": "old value"})
	rows, err := s.Store.SecretFrontier(t.Context(), "scope")
	if err != nil || len(rows) != 1 {
		t.Fatal("missing pre-bind ciphertext")
	}
	prior := rows[0].Ciphertext
	if err := s.Store.(*store.ParityCILedger).ScrubCISecretWAL(t.Context()); err != nil {
		t.Fatal(err)
	}
	main, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(main, prior) {
		t.Fatal("fixture did not put the pre-bind ciphertext in the main database")
	}
	bunkerApply(t, s, 2, map[string]string{bunkerSecret: f.url()})
	for _, file := range []string{path, path + "-wal"} {
		raw, err := os.ReadFile(file)
		if err != nil && !(file != path && os.IsNotExist(err)) {
			t.Fatal(err)
		}
		if bytes.Contains(raw, prior) {
			t.Fatalf("superseded ciphertext remains in %s", filepath.Base(file))
		}
		if file != path && len(raw) != 0 {
			t.Fatal("WAL was not truncated")
		}
	}
}

func TestBunkerResponseChecksTypesAndEscapedAuthURL(t *testing.T) {
	check := func([]byte) bool { return true }
	r := bunkerResponse{Result: json.RawMessage(`"valid"`), Error: json.RawMessage(`{"unexpected":"shape"}`)}
	defer r.clear()
	if answered, _ := r.outcome(check); answered {
		t.Fatal("malformed error field became a terminal response")
	}
	r = bunkerResponse{Result: json.RawMessage(`"auth_\u0075rl"`)}
	if answered, refused := r.outcome(check); !answered || !refused {
		t.Fatal("escaped auth_url was accepted as a result")
	}
}
