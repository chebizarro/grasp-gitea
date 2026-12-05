// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"fiatjaf.com/nostr/nip46"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

// SecretBunker uses guarded relay sessions and only the NIP-46 methods
// needed for enrollment and scope-key release.
type SecretBunker struct {
	EstablishedOnly bool
	Connect         func(context.Context, string, relay.AuthSigner) (*relay.Session, error)
	PermitClient    func(nostr.SecretKey) bool
	PermitUser      func(nostr.PubKey) bool
	Now             func() nostr.Timestamp
}

type bunkerConnection struct {
	remote  nostr.PubKey
	client  nostr.SecretKey
	relays  []string
	pairing bool
	secret  string
}

func bunkerPubkey(raw string) (nostr.PubKey, error) {
	pk, err := nostr.PubKeyFromHex(raw)
	if err != nil {
		return nostr.PubKey{}, ErrSecretStartupFailure
	}
	if _, err = schnorr.ParsePubKey(pk[:]); err != nil {
		return nostr.PubKey{}, ErrSecretStartupFailure
	}
	return pk, nil
}

func validBunkerScalar(key nostr.SecretKey) bool {
	var scalar btcec.ModNScalar
	defer scalar.Zero()
	return !scalar.SetByteSlice(key[:]) && !scalar.IsZero()
}

func parseBunkerConnection(raw string) (c bunkerConnection, err error) {
	defer func() {
		if err != nil {
			clear(c.client[:])
		}
	}()
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "bunker://") {
		u, e := url.Parse(raw)
		if e != nil || u.User != nil || u.Path != "" || u.Fragment != "" {
			return c, ErrSecretStartupFailure
		}
		c.remote, err = bunkerPubkey(u.Host)
		if err != nil {
			return c, err
		}
		q, e := url.ParseQuery(u.RawQuery)
		if e != nil || len(q["secret"]) > 1 {
			return c, ErrSecretStartupFailure
		}
		c.client, c.relays, c.pairing, c.secret = nostr.Generate(), q["relay"], true, q.Get("secret")
	} else {
		if len(raw) > 1000 {
			return c, ErrSecretStartupFailure
		}
		hrp, digits, e := bech32.DecodeNoLimit(raw)
		if e != nil || hrp != "nbunksec" {
			return c, ErrSecretStartupFailure
		}
		defer clear(digits)
		data, e := bech32.ConvertBits(digits, 5, 8, false)
		if e != nil {
			return c, ErrSecretStartupFailure
		}
		defer clear(data)
		canonical, e := bech32.EncodeFromBase256(hrp, data)
		if e != nil || !strings.EqualFold(raw, canonical) {
			return c, ErrSecretStartupFailure
		}
		var seen [4]bool
		for rest := data; len(rest) > 0; {
			if len(rest) < 2 || int(rest[1]) > len(rest)-2 {
				return c, ErrSecretStartupFailure
			}
			typ, n := rest[0], int(rest[1])+2
			v := rest[2:n]
			rest = rest[n:]
			if typ < 4 {
				if typ != 2 && seen[typ] {
					return c, ErrSecretStartupFailure
				}
				seen[typ] = true
			}
			switch typ {
			case 0:
				if len(v) != 32 {
					return c, ErrSecretStartupFailure
				}
				copy(c.remote[:], v)
				if _, e = schnorr.ParsePubKey(c.remote[:]); e != nil {
					return c, ErrSecretStartupFailure
				}
			case 1:
				if len(v) != 32 {
					return c, ErrSecretStartupFailure
				}
				copy(c.client[:], v)
			case 2:
				if !utf8.Valid(v) {
					return c, ErrSecretStartupFailure
				}
				c.relays = append(c.relays, string(v))
			case 3:
				if !utf8.Valid(v) {
					return c, ErrSecretStartupFailure
				}
				c.secret, c.pairing = string(v), true
			}
		}
		if !seen[0] || !seen[1] || !validBunkerScalar(c.client) {
			return c, ErrSecretStartupFailure
		}
	}
	if len(c.relays) == 0 {
		return c, ErrSecretStartupFailure
	}
	normalized := make([]string, 0, len(c.relays))
	for _, raw := range c.relays {
		ep, e := relay.NormalizeEndpoint(raw)
		if e != nil || len(ep) > 255 {
			return c, ErrSecretStartupFailure
		}
		if !slices.Contains(normalized, ep) {
			normalized = append(normalized, ep)
		}
	}
	c.relays = normalized
	return c, nil
}

func (c *bunkerConnection) credential() (string, error) {
	data := make([]byte, 0, 625)
	defer func() { clear(data) }()
	data = append(data, 0, 32)
	data = append(data, c.remote[:]...)
	data = append(data, 1, 32)
	data = append(data, c.client[:]...)
	for _, ep := range c.relays {
		if len(ep) > 255 || len(data)+len(ep)+2 > cap(data) {
			return "", ErrSecretStartupFailure
		}
		data = append(data, 2, byte(len(ep)))
		data = append(data, ep...)
	}
	encoded, err := bech32.EncodeFromBase256("nbunksec", data)
	if err != nil || len(encoded) > 1000 {
		return "", ErrSecretStartupFailure
	}
	return encoded, nil
}

func (b *SecretBunker) enroll(ctx context.Context, raw string) (string, nostr.PubKey, error) {
	c, err := parseBunkerConnection(raw)
	if err != nil {
		return "", nostr.PubKey{}, err
	}
	defer clear(c.client[:])
	if b == nil || (b.EstablishedOnly && c.pairing) {
		return "", nostr.PubKey{}, ErrSecretStartupFailure
	}
	durable, err := c.credential()
	if err != nil {
		return "", nostr.PubKey{}, err
	}
	var user nostr.PubKey
	err = b.session(ctx, &c, func(rpc bunkerRPC) error {
		if c.pairing {
			err := rpc("connect", []string{c.remote.Hex(), c.secret, "get_public_key,nip44_decrypt", `{"name":"GRASP CI secrets"}`}, func(ack []byte) bool {
				return bytes.Equal(ack, []byte("ack")) || (c.secret != "" && bytes.Equal(ack, []byte(c.secret)))
			})
			if err != nil {
				return ErrSecretStartupFailure
			}
		}
		err := rpc("get_public_key", []string{}, func(result []byte) bool {
			pk, err := bunkerPubkey(string(result))
			if err != nil || pk == c.client.Public() || (b.PermitUser != nil && !b.PermitUser(pk)) {
				return false
			}
			user = pk
			return true
		})
		return err
	})
	if err != nil {
		return "", nostr.PubKey{}, err
	}
	return durable, user, nil
}

// accept validates a successful result on the caller goroutine. A refusal
// is terminal; a malformed result on one relay need not discard another path.
type bunkerRPC func(method string, params []string, accept func([]byte) bool) error

func (b *SecretBunker) session(ctx context.Context, c *bunkerConnection, run func(bunkerRPC) error) error {
	if b == nil || c.client.Public() == c.remote || (b.PermitClient != nil && !b.PermitClient(c.client)) {
		return ErrSecretStartupFailure
	}
	sign := func(ev *nostr.Event) error { return ev.Sign(c.client) }
	connect := b.Connect
	if connect == nil {
		client := relay.NewClient(sign)
		connect = func(ctx context.Context, ep string, _ relay.AuthSigner) (*relay.Session, error) {
			return client.Connect(ctx, ep)
		}
	}
	local := c.client.Public()
	filter := nostr.Filter{Kinds: []nostr.Kind{nostr.KindNostrConnect}, Authors: []nostr.PubKey{c.remote}, Tags: nostr.TagMap{"p": {local.Hex()}}, LimitZero: true}
	key, err := nip44.GenerateConversationKey(c.remote, c.client)
	if err != nil {
		return ErrSecretStartupFailure
	}
	defer clear(key[:])
	return run(func(method string, params []string, accept func([]byte) bool) error {
		now := b.Now
		if now == nil {
			now = nostr.Now
		}
		var nonce [16]byte
		rand.Read(nonce[:])
		id := hex.EncodeToString(nonce[:])
		raw, err := json.Marshal(nip46.Request{ID: id, Method: method, Params: params})
		if err != nil {
			return ErrSecretStartupFailure
		}
		content, err := nip44.Encrypt(string(raw), key)
		clear(raw)
		if err != nil {
			return ErrSecretStartupFailure
		}
		request := nostr.Event{Kind: nostr.KindNostrConnect, CreatedAt: now(), Tags: nostr.Tags{{"p", c.remote.Hex()}}, Content: content}
		if sign(&request) != nil {
			return ErrSecretStartupFailure
		}

		// Fan out the same signed event and request ID, never distinct
		// unwrap calls. Each path subscribes through EOSE before it sends.
		callCtx, endCall := context.WithTimeout(ctx, 20*time.Second)
		replies := make(chan *bunkerResponse, len(c.relays))
		acks := make(chan bool, len(c.relays))
		var attempts sync.WaitGroup
		// All paths race independently. Once acknowledged and answered,
		// cancel unfinished paths without waiting for their deadlines.
		defer func() {
			endCall()
			attempts.Wait()
			close(replies)
			for response := range replies {
				if response != nil {
					response.clear()
				}
			}
		}()
		emit := func(response *bunkerResponse) {
			select {
			case replies <- response:
			case <-callCtx.Done():
				if response != nil {
					response.clear()
				}
			}
		}
		for _, ep := range c.relays {
			attempts.Go(func() {
				defer emit(nil) // This response path cannot produce any more replies.
				s, err := connect(callCtx, ep, sign)
				if err != nil {
					acks <- false
					return
				}
				defer s.Close()
				sub, err := s.Subscribe(callCtx, filter)
				if err != nil {
					acks <- false
					return
				}
				defer sub.Close()
				if !bunkerReady(callCtx, sub) {
					acks <- false
					return
				}
				published := make(chan struct{})
				go func() {
					defer close(published)
					_, err := s.Publish(callCtx, request)
					acks <- err == nil
				}()
				bunkerReplies(callCtx, sub, id, key, emit)
				<-published
			})
		}
		var answered, refused bool
		acknowledged := false
		for sending, receiving := len(c.relays), len(c.relays); (acknowledged || sending > 0) && (answered || receiving > 0); {
			select {
			case <-callCtx.Done():
				return ErrSecretStartupFailure
			case ok := <-acks:
				sending--
				acknowledged = acknowledged || ok
			case response := <-replies:
				if response == nil {
					receiving--
				} else {
					if !answered {
						answered, refused = response.outcome(accept)
					}
					response.clear()
				}
			}
			if acknowledged && answered {
				if callCtx.Err() != nil || refused {
					return ErrSecretStartupFailure
				}
				return nil
			}
		}
		return ErrSecretStartupFailure
	})
}

type bunkerResponse struct {
	ID     string          `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  json.RawMessage `json:"error"`
}

func (r *bunkerResponse) clear() { clear(r.Result); clear(r.Error) }
func validBunkerResponseField(field []byte) bool {
	return len(field) == 0 || bytes.Equal(field, []byte("null")) || (len(field) >= 2 && field[0] == '"' && field[len(field)-1] == '"')
}

func (r *bunkerResponse) outcome(check func([]byte) bool) (answered, refused bool) {
	if !validBunkerResponseField(r.Error) || !validBunkerResponseField(r.Result) {
		return false, false
	}
	if len(r.Error) > 0 && !bytes.Equal(r.Error, []byte(`""`)) && !bytes.Equal(r.Error, []byte("null")) {
		return true, true
	}
	if len(r.Result) < 3 || r.Result[0] != '"' {
		return false, false
	}
	value := r.Result[1 : len(r.Result)-1]
	if bytes.ContainsRune(value, '\\') {
		// The standard decoder requires a string for escaped JSON. Typical
		// hex keys stay on the mutable fast path.
		var decoded string
		if json.Unmarshal(r.Result, &decoded) != nil {
			return false, false
		}
		value = []byte(decoded)
		defer clear(value)
	}
	if bytes.Equal(value, []byte("auth_url")) {
		return true, true
	}
	return check(value), false
}

func bunkerReplies(ctx context.Context, sub *relay.Subscription, id string, key [32]byte, emit func(*bunkerResponse)) {
	defer clear(key[:])
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			return
		}
		switch frame.Type {
		case "CLOSED":
			if sub.RetryAuth(ctx, frame.Reason) != nil {
				return
			}
		case "EVENT":
			// Session checks signature, event ID, kind, author and #p.
			plain, err := nip44.Decrypt(frame.Event.Content, key)
			if err != nil {
				continue
			}
			// NIP-44 returns an immutable string; wipe every owned JSON
			// buffer and every parsed result, including rejected replies.
			raw := []byte(plain)
			var response bunkerResponse
			err = json.Unmarshal(raw, &response)
			clear(raw)
			if err == nil && response.ID == id {
				emit(&response)
			} else {
				response.clear()
			}
		}
	}
}

func bunkerReady(ctx context.Context, sub *relay.Subscription) bool {
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			return false
		}
		switch frame.Type {
		case "EOSE":
			return true
		case "CLOSED":
			if sub.RetryAuth(ctx, frame.Reason) != nil {
				return false
			}
		}
	}
}
