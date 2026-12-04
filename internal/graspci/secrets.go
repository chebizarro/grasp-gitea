// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"slices"
	"sort"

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
		if id == "" {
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

// SecretFrontier handles ordinary encrypted scopes. Scopes with an active
// bunker binding fail closed until the sealing/release adapter is installed.
type SecretFrontier struct {
	Keys  *SecretKeyring
	Store interface {
		SecretFrontier(context.Context, string) ([]store.CISecretValue, error)
		ApplyOrdinarySecretFrontier(context.Context, store.CISecretReceipt, []store.CISecretOperation) (int, error)
	}
}

func (s SecretFrontier) Apply(ctx context.Context, receipt store.CISecretReceipt, update wire.SecretOperations) (int, error) {
	ops, err := s.Keys.EncodeOrdinarySecretUpdate(receipt, update)
	if err != nil {
		return 0, err
	}
	n, err := s.Store.ApplyOrdinarySecretFrontier(ctx, receipt, ops)
	if errors.Is(err, store.ErrCIBoundScope) {
		return 0, ErrSecretStartupFailure
	}
	return n, err
}

func boundSecretScope(values []store.CISecretValue) bool {
	for _, value := range values {
		if value.Name == bunkerSecret && !value.Remove {
			return true
		}
	}
	return false
}

// Release rechecks authorization against the frozen trigger and every scope
// before decrypting anything. Operator values shadow remote values by name.
// Returned []byte values are owned by the run and must be wiped after use.
func (s SecretFrontier) Release(ctx context.Context, trigger Trigger, scopes, names []string, operator map[string][]byte,
	authorize func(context.Context, Trigger, string) (bool, error),
) (map[string][]byte, error) {
	values := make(map[string][]byte, len(names))
	cleanup := func() {
		for _, value := range values {
			clear(value)
		}
	}
	if authorize == nil || len(scopes) == 0 || prBound(trigger) {
		return nil, ErrSecretStartupFailure
	}
	for _, scope := range scopes {
		allowed, err := authorize(ctx, trigger, scope)
		if err != nil || !allowed {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
		frontier, err := s.Store.SecretFrontier(ctx, scope)
		if err != nil || boundSecretScope(frontier) {
			cleanup()
			return nil, ErrSecretStartupFailure
		}
		for _, op := range frontier {
			if op.Remove || op.Name == bunkerSecret || !slices.Contains(names, op.Name) || values[op.Name] != nil || operator[op.Name] != nil {
				continue
			}
			value, err := s.Keys.openOrdinaryValue(op.CISecretReceipt, op.CISecretOperation)
			if err != nil {
				cleanup()
				return nil, ErrSecretStartupFailure
			}
			values[op.Name] = value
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
	return s.Apply(ctx, store.CISecretReceipt{Coordinate: envelope.Repository, EventID: ev.ID.Hex(), Author: ev.PubKey.Hex(), AdvertisementID: envelope.AdvertisementID, CreatedAt: int64(ev.CreatedAt) * 1000}, update)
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
	case 30618:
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
	case 1617, 1618, 1619:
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
