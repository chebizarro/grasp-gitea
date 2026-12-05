// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const bunkerSecret = "WORKFLOW_SECRETS_DECRYPTION_BUNKER"

// SecretKeyring encrypts ordinary frontier values using an operator-managed
// key unrelated to any identity or auth PAT key. NIP-46 scope sealing and
// job-time release are separate from this local at-rest envelope.
type SecretKeyring struct {
	current string
	keys    map[string]cipher.AEAD
}

func NewSecretKeyring(current string, keys map[string][32]byte) (*SecretKeyring, error) {
	r := &SecretKeyring{current: current, keys: make(map[string]cipher.AEAD, len(keys))}
	for id, key := range keys {
		if id == "" || strings.HasPrefix(id, sealedKeyPrefix) {
			return nil, errors.New("missing CI storage key ID")
		}
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		r.keys[id] = aead
	}
	if r.keys[current] == nil {
		return nil, errors.New("current CI storage key missing")
	}
	return r, nil
}

func secretAAD(receipt store.CISecretReceipt, name, id string) []byte {
	data, _ := json.Marshal(struct {
		SchemaVersion int `json:"schema_version"`
		Receipt       store.CISecretReceipt
		Name, KeyID   string
	}{1, receipt, name, id})
	return data
}

// EncodeOrdinarySecretUpdate is only for authorized unbound scopes. It never
// encodes a bunker credential as an ordinary value. Callers must prove that
// the scope is unbound before using this building block.
func (r *SecretKeyring) EncodeOrdinarySecretUpdate(receipt store.CISecretReceipt, update wire.SecretOperations) ([]store.CISecretOperation, error) {
	ops := make([]store.CISecretOperation, 0, len(update.Set)+len(update.Remove))
	for name, value := range update.Set {
		if name == bunkerSecret {
			return nil, ErrSecretStartupFailure
		}
		plaintext := []byte(value)
		encoded := r.keys[r.current].Seal(nil, nil, plaintext, secretAAD(receipt, name, r.current))
		clear(plaintext)
		ops = append(ops, store.CISecretOperation{Name: name, KeyID: r.current, Ciphertext: encoded})
	}
	for _, name := range update.Remove {
		if name == bunkerSecret {
			return nil, ErrSecretStartupFailure
		}
		ops = append(ops, store.CISecretOperation{Name: name, Remove: true})
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })
	return ops, nil
}

// openOrdinaryValue authenticates storage metadata and ciphertext. It is not
// a job-time release API and must not be exposed without authorization.
func (r *SecretKeyring) openOrdinaryValue(receipt store.CISecretReceipt, op store.CISecretOperation) ([]byte, error) {
	aead := r.keys[op.KeyID]
	if op.Remove || aead == nil || op.Name == bunkerSecret {
		return nil, errors.New("CI secret not available as an ordinary value")
	}
	return aead.Open(nil, nil, op.Ciphertext, secretAAD(receipt, op.Name, op.KeyID))
}

// ErrSecretStartupFailure is terminal for job startup. Do not execute with an
// incomplete or unauthorized secret set after this error.
var ErrInvalidSecretUpdate = errors.New("invalid CI secret update")

var ErrSecretStartupFailure = errors.New("startup_failure: required CI secrets are unavailable")

// SecretFrontier prepares ciphertext against one consistent scope snapshot.
type SecretFrontier struct {
	Keys   *SecretKeyring
	Bunker *SecretBunker
	Store  interface {
		SecretFrontier(context.Context, string) ([]store.CISecretValue, error)
		ApplySealedSecretFrontier(context.Context, store.CISecretReceipt, []store.CISecretOperation, []store.CISecretValue, []store.CISecretOperation) (int, error)
	}
}

func (s SecretFrontier) Apply(ctx context.Context, receipt store.CISecretReceipt, update wire.SecretOperations) (int, error) {
	snapshot, err := s.Store.SecretFrontier(ctx, receipt.Coordinate)
	if err != nil {
		return 0, err
	}
	ops, rewrites, err := s.prepareUpdate(ctx, receipt, update, snapshot)
	if err != nil || len(ops) == 0 {
		return 0, err
	}
	return s.Store.ApplySealedSecretFrontier(ctx, receipt, ops, snapshot, rewrites)
}

// The existing ciphertext column carries these versioned AEAD payloads.
// Sealed rows have their own key-ID namespace so an ordinary row can never
// be mistaken for sealed ciphertext (including after binding removal).
const sealedKeyPrefix = "sealed-v1:"

type scopeSeal struct {
	Public     string `json:"scope_pubkey"`
	User       string `json:"bunker_user_pubkey"`
	Ephemeral  string `json:"ephemeral_pubkey"`
	Ciphertext string `json:"ciphertext"`
}

type scopeBinding struct {
	Credential string    `json:"nbunksec"`
	Key        scopeSeal `json:"wrapped_scope_key"`
}

type sealedValue struct {
	Key        scopeSeal `json:"wrapped_scope_key"`
	Ephemeral  string    `json:"ephemeral_pubkey"`
	Ciphertext string    `json:"ciphertext"`
}

func sealNIP44(target nostr.PubKey, value []byte) (string, string, error) {
	ephemeral := nostr.Generate()
	defer clear(ephemeral[:])
	key, err := nip44.GenerateConversationKey(target, ephemeral)
	if err != nil {
		return "", "", ErrSecretStartupFailure
	}
	defer clear(key[:])
	// The NIP-44 library requires string input; that internal copy is not wipeable here.
	ct, err := nip44.Encrypt(string(value), key)
	if err != nil {
		return "", "", ErrSecretStartupFailure
	}
	return ephemeral.Public().Hex(), ct, nil
}

func newScopeSeal(user nostr.PubKey) (scopeSeal, error) {
	key := nostr.Generate()
	defer clear(key[:])
	var raw [64]byte
	defer clear(raw[:])
	hex.Encode(raw[:], key[:])
	from, ct, err := sealNIP44(user, raw[:])
	return scopeSeal{Public: key.Public().Hex(), User: user.Hex(), Ephemeral: from, Ciphertext: ct}, err
}

func (k scopeSeal) valid() bool {
	for _, raw := range []string{k.Public, k.User, k.Ephemeral} {
		if _, err := bunkerPubkey(raw); err != nil {
			return false
		}
	}
	return k.Ciphertext != ""
}

func (b *SecretBunker) unwrap(ctx context.Context, credential string, k scopeSeal, key *nostr.SecretKey) error {
	c, err := parseBunkerConnection(credential)
	if err != nil {
		return ErrSecretStartupFailure
	}
	defer clear(c.client[:])
	user, err := bunkerPubkey(k.User)
	if b == nil || c.pairing || err != nil || user == c.client.Public() || (b.PermitUser != nil && !b.PermitUser(user)) {
		return ErrSecretStartupFailure
	}
	err = b.session(ctx, &c, func(rpc bunkerRPC) error {
		err := rpc("nip44_decrypt", []string{k.Ephemeral, k.Ciphertext}, func(result []byte) bool {
			if len(result) != 64 {
				return false
			}
			if _, err := hex.Decode(key[:], result); err != nil || !validBunkerScalar(*key) || key.Public().Hex() != k.Public {
				clear(key[:])
				return false
			}
			return true
		})
		return err
	})
	if err != nil {
		clear(key[:])
	}
	return err
}

func (r *SecretKeyring) encodeSecret(receipt store.CISecretReceipt, name string, data []byte, sealed bool) store.CISecretOperation {
	id := r.current
	if sealed {
		id = sealedKeyPrefix + id
	}
	return store.CISecretOperation{Name: name, KeyID: id, Ciphertext: r.keys[r.current].Seal(nil, nil, data, secretAAD(receipt, name, id))}
}

func (r *SecretKeyring) openSecretJSON(row store.CISecretValue, out any) error {
	aead := r.keys[strings.TrimPrefix(row.KeyID, sealedKeyPrefix)]
	if row.Remove || aead == nil {
		return ErrSecretStartupFailure
	}
	raw, err := aead.Open(nil, nil, row.Ciphertext, secretAAD(row.CISecretReceipt, row.Name, row.KeyID))
	if err != nil {
		return ErrSecretStartupFailure
	}
	defer clear(raw)
	if json.Unmarshal(raw, out) != nil {
		return ErrSecretStartupFailure
	}
	return nil
}

func (r *SecretKeyring) writeSealed(receipt store.CISecretReceipt, name string, value []byte, k scopeSeal) (store.CISecretOperation, error) {
	pub, err := bunkerPubkey(k.Public)
	if err != nil {
		return store.CISecretOperation{}, err
	}
	from, ct, err := sealNIP44(pub, value)
	if err != nil {
		return store.CISecretOperation{}, err
	}
	raw, err := json.Marshal(sealedValue{k, from, ct})
	if err != nil {
		return store.CISecretOperation{}, ErrSecretStartupFailure
	}
	return r.encodeSecret(receipt, name, raw, true), nil
}

func (v sealedValue) open(key nostr.SecretKey) ([]byte, error) {
	from, err := bunkerPubkey(v.Ephemeral)
	if err != nil {
		return nil, err
	}
	shared, err := nip44.GenerateConversationKey(from, key)
	if err != nil {
		return nil, ErrSecretStartupFailure
	}
	defer clear(shared[:])
	// NIP-44 returns an immutable string. The caller owns the mutable copy.
	plain, err := nip44.Decrypt(v.Ciphertext, shared)
	if err != nil {
		return nil, ErrSecretStartupFailure
	}
	return []byte(plain), nil
}

func (s SecretFrontier) readBinding(row store.CISecretValue) (scopeBinding, error) {
	var b scopeBinding
	if row.Name == "" || row.Remove {
		return b, nil
	}
	if s.Bunker == nil || strings.HasPrefix(row.KeyID, sealedKeyPrefix) || s.Keys.openSecretJSON(row, &b) != nil || b.Credential == "" || !b.Key.valid() {
		return scopeBinding{}, ErrSecretStartupFailure
	}
	user, err := bunkerPubkey(b.Key.User)
	if err != nil || (s.Bunker.PermitUser != nil && !s.Bunker.PermitUser(user)) {
		return scopeBinding{}, ErrSecretStartupFailure
	}
	return b, nil
}

func (s SecretFrontier) prepareUpdate(ctx context.Context, receipt store.CISecretReceipt, update wire.SecretOperations, snapshot []store.CISecretValue) ([]store.CISecretOperation, []store.CISecretOperation, error) {
	prior := make(map[string]store.CISecretValue, len(snapshot))
	for _, row := range snapshot {
		prior[row.Name] = row
	}
	newer := func(name string) bool {
		row, ok := prior[name]
		return !ok || receipt.CreatedAt > row.CreatedAt || (receipt.CreatedAt == row.CreatedAt && receipt.EventID < row.EventID)
	}
	ops := make([]store.CISecretOperation, 0, len(update.Set)+len(update.Remove))
	mutated := make(map[string]bool, len(update.Set)+len(update.Remove))
	for _, name := range update.Remove {
		if newer(name) {
			ops = append(ops, store.CISecretOperation{Name: name, Remove: true})
			mutated[name] = true
		}
	}
	for name := range update.Set {
		if newer(name) {
			mutated[name] = true
		}
	}
	old, err := s.readBinding(prior[bunkerSecret])
	supplied, adds := update.Set[bunkerSecret]
	adds = adds && mutated[bunkerSecret]
	// A new binding or explicit removal can recover an invalid legacy binding.
	if err != nil && !mutated[bunkerSecret] {
		return nil, nil, err
	}
	current := old
	if adds {
		credential, user, err := s.Bunker.enroll(ctx, supplied)
		if err != nil {
			return nil, nil, err
		}
		current.Credential = credential
		if old.Key.User != user.Hex() {
			current.Key, err = newScopeSeal(user)
			if err != nil {
				return nil, nil, err
			}
		}
		// Reattaching to the same user after removal can recover ciphertext
		// without unwrapping it at enrollment. The credential is not retained
		// after its remove tombstone; neither are old values downgraded.
		if old.Credential == "" {
			for _, row := range snapshot {
				if mutated[row.Name] || row.Remove || !strings.HasPrefix(row.KeyID, sealedKeyPrefix) {
					continue
				}
				var v sealedValue
				if s.Keys.openSecretJSON(row, &v) != nil || !v.Key.valid() || v.Key.User != user.Hex() {
					return nil, nil, ErrSecretStartupFailure
				}
				current.Key = v.Key
				break
			}
		}
		raw, err := json.Marshal(current)
		if err != nil {
			return nil, nil, ErrSecretStartupFailure
		}
		ops = append(ops, s.Keys.encodeSecret(receipt, bunkerSecret, raw, false))
		clear(raw)
	} else if mutated[bunkerSecret] {
		current = scopeBinding{}
	}
	var rewrites []store.CISecretOperation
	if adds {
		rewrites, err = s.reseal(ctx, snapshot, mutated, old, current.Key)
		if err != nil {
			return nil, nil, err
		}
	}
	for name, value := range update.Set {
		if name == bunkerSecret || !mutated[name] {
			continue
		}
		if current.Credential == "" {
			plain := []byte(value)
			ops = append(ops, s.Keys.encodeSecret(receipt, name, plain, false))
			clear(plain)
		} else {
			plain := []byte(value) // Wire JSON decoding exposes its inputs as strings.
			op, err := s.Keys.writeSealed(receipt, name, plain, current.Key)
			clear(plain)
			if err != nil {
				return nil, nil, err
			}
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].Name < ops[j].Name })
	return ops, rewrites, nil
}

func (s SecretFrontier) reseal(ctx context.Context, snapshot []store.CISecretValue, mutated map[string]bool, old scopeBinding, current scopeSeal) ([]store.CISecretOperation, error) {
	var key nostr.SecretKey
	defer clear(key[:])
	var rewrites []store.CISecretOperation
	for _, row := range snapshot {
		if row.Remove || row.Name == bunkerSecret || mutated[row.Name] {
			continue
		}
		var value []byte
		var err error
		if strings.HasPrefix(row.KeyID, sealedKeyPrefix) {
			var v sealedValue
			if s.Keys.openSecretJSON(row, &v) != nil {
				return nil, ErrSecretStartupFailure
			}
			if v.Key == current {
				continue
			}
			if old.Credential == "" || v.Key != old.Key {
				return nil, ErrSecretStartupFailure
			}
			if key == (nostr.SecretKey{}) {
				if err := s.Bunker.unwrap(ctx, old.Credential, old.Key, &key); err != nil {
					return nil, err
				}
			}
			value, err = v.open(key)
		} else {
			value, err = s.Keys.openOrdinaryValue(row.CISecretReceipt, row.CISecretOperation)
		}
		if err != nil {
			return nil, ErrSecretStartupFailure
		}
		op, err := s.Keys.writeSealed(row.CISecretReceipt, row.Name, value, current)
		clear(value)
		if err != nil {
			return nil, err
		}
		rewrites = append(rewrites, op)
	}
	return rewrites, nil
}

// RunSecretKeys is single-owner state, not a cross-run cache. Only the scope
// private key and its public identifier are retained between job handoffs.
// A failed unwrap or changed sealing generation cannot trigger another RPC.
// The owner must Close on every exit, including cancellation and lease loss.
type RunSecretKeys struct {
	scopes    map[string]*runScopeKey
	revisions map[string]string
	closed    bool
}

type runScopeKey struct {
	public string
	secret nostr.SecretKey
}

func (keys *RunSecretKeys) Close() {
	for _, k := range keys.scopes {
		clear(k.secret[:])
	}
	clear(keys.scopes)
	clear(keys.revisions)
	keys.closed = true
}

func (keys *RunSecretKeys) scope(ctx context.Context, s SecretFrontier, coordinate string, binding scopeBinding) (*runScopeKey, error) {
	if keys == nil || keys.closed || ctx.Err() != nil {
		return nil, ErrSecretStartupFailure
	}
	if k := keys.scopes[coordinate]; k != nil {
		if k.public != binding.Key.Public || k.secret == (nostr.SecretKey{}) {
			return nil, ErrSecretStartupFailure
		}
		return k, nil
	}
	if keys.scopes == nil {
		keys.scopes = make(map[string]*runScopeKey)
	}
	k := &runScopeKey{public: binding.Key.Public}
	keys.scopes[coordinate] = k
	if err := s.Bunker.unwrap(ctx, binding.Credential, binding.Key, &k.secret); err != nil || ctx.Err() != nil {
		clear(k.secret[:])
		return nil, ErrSecretStartupFailure
	}
	return k, nil
}

func (s SecretFrontier) releaseScope(ctx context.Context, keys *RunSecretKeys, coordinate string, frontier []store.CISecretValue, names []string, values, operator map[string][]byte) error {
	var binding scopeBinding
	for _, row := range frontier {
		if row.Name != bunkerSecret {
			continue
		}
		var err error
		binding, err = s.readBinding(row)
		if err != nil {
			return err
		}
		break
	}
	if binding.Credential != "" {
		for _, name := range names {
			if len(operator[name]) != 0 {
				return ErrSecretStartupFailure
			}
		}
	}
	var key *runScopeKey
	for _, row := range frontier {
		if row.Remove || row.Name == bunkerSecret || !slices.Contains(names, row.Name) || values[row.Name] != nil || operator[row.Name] != nil {
			continue
		}
		var value []byte
		var err error
		if strings.HasPrefix(row.KeyID, sealedKeyPrefix) {
			var v sealedValue
			if binding.Credential == "" || s.Keys.openSecretJSON(row, &v) != nil || v.Key != binding.Key {
				return ErrSecretStartupFailure
			}
			if key == nil {
				key, err = keys.scope(ctx, s, coordinate, binding)
				if err != nil {
					return err
				}
			}
			value, err = v.open(key.secret)
		} else {
			if binding.Credential != "" {
				return ErrSecretStartupFailure
			}
			value, err = s.Keys.openOrdinaryValue(row.CISecretReceipt, row.CISecretOperation)
		}
		if err != nil {
			return ErrSecretStartupFailure
		}
		values[row.Name] = value
	}
	return nil
}

// Release rechecks authorization against the frozen trigger and every scope
// before decrypting anything. Operator values shadow remote values by name.
// Returned []byte values are owned by the run and must be wiped after use.
func (s SecretFrontier) Release(ctx context.Context, trigger Trigger, scopes, names []string, operator map[string][]byte,
	authorize func(context.Context, Trigger, string) (bool, error),
) (map[string][]byte, error) {
	keys := &RunSecretKeys{}
	defer keys.Close()
	return s.ReleaseForRun(ctx, keys, trigger, scopes, names, operator, authorize)
}

// ReleaseForRun rechecks the frontier and authority on every handoff. Only
// the returned named values are plaintext; their caller owns clearing them.
func (s SecretFrontier) ReleaseForRun(ctx context.Context, keys *RunSecretKeys, trigger Trigger, scopes, names []string, operator map[string][]byte,
	authorize func(context.Context, Trigger, string) (bool, error),
) (map[string][]byte, error) {
	values := make(map[string][]byte, len(names))
	cleanup := func() {
		for _, value := range values {
			clear(value)
		}
	}
	if keys == nil || keys.closed || ctx.Err() != nil || authorize == nil || len(scopes) == 0 || prBound(trigger) {
		return nil, ErrSecretStartupFailure
	}
	for _, scope := range scopes {
		allowed, err := authorize(ctx, trigger, scope)
		if err != nil || !allowed {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
	}
	for _, scope := range scopes {
		frontier, err := s.Store.SecretFrontier(ctx, scope)
		if err != nil {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
		if keys.revisions == nil {
			keys.revisions = make(map[string]string)
		}
		keys.revisions[scope] = store.CISecretRevision(frontier)
		if err := s.releaseScope(ctx, keys, scope, frontier, names, values, operator); err != nil {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
	}
	for _, name := range names {
		if name == bunkerSecret {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
		if value := operator[name]; len(value) > 0 {
			values[name] = append([]byte(nil), value...)
		}
		if len(values[name]) == 0 {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
	}
	return values, nil
}

// AcceptUpdate validates the live event against the exact advertisement and
// author-rooted scope. The recipient key is supplied only by the ephemeral
// generation owner; it is never part of the persisted frontier.
func (s SecretFrontier) AcceptUpdate(ctx context.Context, ev, ad *nostr.Event, recipient nostr.SecretKey, observedRelay string, now nostr.Timestamp,
	authorize func(context.Context, string, nostr.PubKey) (bool, error), reserved func(string) bool,
) (int, error) {
	return s.acceptUpdate(ctx, ev, ad, recipient, observedRelay, now, authorize, reserved, nil)
}

func (s SecretFrontier) acceptUpdate(ctx context.Context, ev, ad *nostr.Event, recipient nostr.SecretKey, observedRelay string, now nostr.Timestamp,
	authorize func(context.Context, string, nostr.PubKey) (bool, error), reserved func(string) bool,
	pair func(string, func() (int, error)) (int, error),
) (int, error) {
	envelope, err := wire.ParseSecretEnvelope(ev, ad, observedRelay, now)
	if err != nil || recipient.Public() != envelope.Recipient || authorize == nil {
		return 0, ErrInvalidSecretUpdate
	}
	allowed, err := authorize(ctx, envelope.Repository, ev.PubKey)
	if err != nil {
		return 0, err
	}
	if !allowed {
		return 0, ErrInvalidSecretUpdate
	}
	key, err := nip44.GenerateConversationKey(envelope.Sender, recipient)
	if err != nil {
		return 0, ErrInvalidSecretUpdate
	}
	// The library owns the immutable decrypted string; wipe our decoded buffer.
	plaintext, err := nip44.Decrypt(ev.Content, key)
	clear(key[:])
	if err != nil {
		return 0, ErrInvalidSecretUpdate
	}
	raw := []byte(plaintext)
	defer clear(raw)
	update, err := wire.ParseSecretPlaintext(raw, ev.PubKey, ev.CreatedAt, reserved)
	if err != nil {
		return 0, ErrInvalidSecretUpdate
	}
	apply := func() (int, error) {
		return s.Apply(ctx, store.CISecretReceipt{Coordinate: envelope.Repository, EventID: ev.ID.Hex(), Author: ev.PubKey.Hex(), AdvertisementID: envelope.AdvertisementID, CreatedAt: int64(ev.CreatedAt) * 1000}, update)
	}
	if _, binding := update.Set[bunkerSecret]; pair != nil && binding {
		return pair(envelope.Repository, apply)
	}
	return apply()
}

// SecretReleasePolicy uses the same current authority view for the selected
// run and the author-rooted scope. Ready must use the current connected
// repository relay that completed scoped EOSE, not an event-supplied hint.
// Acting re-evaluates current execution policy (or the exact manual request).
type SecretReleasePolicy struct {
	Resolve func(context.Context, nostrauthz.RepositoryCoordinate) (Scope, error)
	Acting  func(context.Context, Trigger) (bool, error)
	Ready   func(context.Context, nostrauthz.RepositoryCoordinate) (bool, error)
}

func (p SecretReleasePolicy) Authorize(ctx context.Context, trigger Trigger, scope string) (bool, error) {
	if prBound(trigger) {
		return false, nil
	}
	if p.Resolve == nil || p.Acting == nil || p.Ready == nil || nostrverify.ValidateEventIDAndSignature(&trigger.Event) != nil {
		return false, nil
	}
	secret, err := nostrauthz.ParseRepositoryCoordinate(scope)
	if err != nil || secret.RepoID != trigger.Coordinate.RepoID {
		return false, nil
	}
	ev := trigger.Event
	author := ev.PubKey.Hex()
	view, err := p.Resolve(ctx, trigger.Coordinate)
	if err != nil || !view.Eligible || !view.Maintainers[author] || !view.Maintainers[secret.OwnerPubkey] {
		return false, err
	}
	switch ev.Kind {
	case nostr.KindRepositoryState:
		// The exact selected perspective came from accepted-feed admission.
		if ev.Tags.GetD() != trigger.Coordinate.RepoID {
			return false, nil
		}
	case wire.ManualTrigger:
		if trigger.Manual == nil || !slices.Contains(trigger.Manual.Repositories, trigger.Coordinate.String()) {
			return false, nil
		}
		control, err := wire.ParseControl(&ev)
		if err != nil || !slices.Contains(control.Repositories, trigger.Coordinate.String()) {
			return false, nil
		}
	default:
		// No other trigger family is made secret-capable by this implementation.
		return false, nil
	}
	active, err := p.Acting(ctx, trigger)
	if err != nil || !active {
		return false, err
	}
	return p.Ready(ctx, trigger.Coordinate)
}

func prBound(trigger Trigger) bool {
	switch trigger.Event.Kind {
	case nostr.KindPatch, nostr.KindGitPullRequest, nostr.KindGitPullRequestUpdate:
		return true
	case wire.ManualTrigger:
		if trigger.Manual != nil && trigger.Manual.PRRoot != "" {
			return true
		}
		control, err := wire.ParseControl(&trigger.Event)
		return err != nil || control.PRRoot != ""
	}
	return false
}
