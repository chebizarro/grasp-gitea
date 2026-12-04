// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"sort"

	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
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
			return nil, errors.New("bunker updates require scope sealing")
		}
		plaintext := []byte(value)
		encoded := r.keys[r.current].Seal(nil, nil, plaintext, secretAAD(receipt, name, r.current))
		clear(plaintext)
		ops = append(ops, store.CISecretOperation{Name: name, KeyID: r.current, Ciphertext: encoded})
	}
	for _, name := range update.Remove {
		if name == bunkerSecret {
			return nil, errors.New("bunker updates require scope sealing")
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
