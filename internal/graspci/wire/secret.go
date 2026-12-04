// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"fiatjaf.com/nostr"
)

// SecretEnvelope is an authenticated update bound to the exact signed
// coordinator advertisement. It contains no decrypted secret values.
type SecretEnvelope struct {
	Repository        string
	AdvertisementID   string
	Sender, Recipient nostr.PubKey
}

// ParseSecretEnvelope checks public bindings before attempting NIP-44
// decryption. It does not establish repository authority or key custody.
func ParseSecretEnvelope(ev, ad *nostr.Event, observedRelay string, now nostr.Timestamp) (SecretEnvelope, error) {
	var out SecretEnvelope
	f, err := envelope(ev)
	if err != nil {
		return out, err
	}
	if ev.Kind != SecretUpdate || ev.CreatedAt > now || len(ev.Content) == 0 || len(ev.Content) > 100*1024 {
		return out, fmt.Errorf("invalid secret update envelope")
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(ev.Content)
	if err != nil || len(ciphertext) < 99 || ciphertext[0] != 2 {
		return out, fmt.Errorf("invalid NIP-44 envelope")
	}
	if ad == nil || ad.Kind != CoordinatorAdvertisement {
		return out, fmt.Errorf("missing coordinator advertisement")
	}
	advertisement, err := ParseAdvertisement(ad, ad.CreatedAt)
	if err != nil {
		return out, fmt.Errorf("invalid coordinator advertisement")
	}
	if ev.CreatedAt < ad.CreatedAt || ev.CreatedAt >= advertisement.Expires || !slices.Contains(advertisement.Inboxes, observedRelay) {
		return out, fmt.Errorf("secret update outside advertisement window or inbox")
	}
	a, e1 := f.one("a", 2)
	p, e2 := f.one("p", 2)
	e, e3 := f.one("e", 4)
	s, e4 := f.one("sender", 2)
	r, e5 := f.one("recipient", 2)
	enc, e6 := f.one("encryption", 2)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || !repo(field(a, 1)) || !strings.HasPrefix(a[1], "30617:"+ev.PubKey.Hex()+":") ||
		p[1] != ad.PubKey.Hex() || e[1] != ad.ID.Hex() || e[3] != "secrets-key" || !pubkey(s[1]) || !pubkey(r[1]) || r[1] != advertisement.Recipient || enc[1] != "nip44-v2" {
		return out, fmt.Errorf("invalid secret update binding")
	}
	out.Repository, out.AdvertisementID = a[1], e[1]
	out.Sender, _ = nostr.PubKeyFromHex(s[1])
	out.Recipient, _ = nostr.PubKeyFromHex(r[1])
	return out, nil
}

// SecretOperations contains plaintext. Callers must not log or persist it.
type SecretOperations struct {
	Set    map[string]string
	Remove []string
}

// ParseSecretPlaintext checks the complete decrypted document before exposing
// any operations. reserved reports local runtime names that cannot be set.
func ParseSecretPlaintext(data []byte, author nostr.PubKey, timestamp nostr.Timestamp, reserved func(string) bool) (SecretOperations, error) {
	var out SecretOperations
	if len(data) > 65535 || !utf8.Valid(data) {
		return out, fmt.Errorf("invalid secret plaintext size or encoding")
	}
	fields, ok := secretObject(data)
	if !ok || len(fields) != 4 {
		return out, fmt.Errorf("invalid secret plaintext fields")
	}
	var key string
	if json.Unmarshal(fields["author"], &key) != nil || key != author.Hex() {
		return out, fmt.Errorf("secret plaintext author mismatch")
	}
	ts, ok := uintField(string(fields["created_at"]))
	if !ok || timestamp < 0 || ts != uint64(timestamp) {
		return out, fmt.Errorf("secret plaintext timestamp mismatch")
	}
	set, ok := secretObject(fields["set"])
	if !ok || len(fields["remove"]) == 0 || fields["remove"][0] != '[' || json.Unmarshal(fields["remove"], &out.Remove) != nil || len(set)+len(out.Remove) == 0 || len(set)+len(out.Remove) > 100 {
		return SecretOperations{}, fmt.Errorf("invalid secret operation set")
	}
	nameOK := func(name string) bool { return secretName(name) && (reserved == nil || !reserved(name)) }
	out.Set = make(map[string]string, len(set))
	for name, raw := range set {
		var v string
		if !nameOK(name) || json.Unmarshal(raw, &v) != nil || len(v) == 0 || len(v) > 16384 {
			return SecretOperations{}, fmt.Errorf("invalid secret set operation")
		}
		out.Set[name] = v
	}
	seen := make(map[string]bool)
	for _, name := range out.Remove {
		if !nameOK(name) || seen[name] || out.Set[name] != "" {
			return SecretOperations{}, fmt.Errorf("invalid secret remove operation")
		}
		seen[name] = true
	}
	return out, nil
}

func secretObject(raw []byte) (map[string]json.RawMessage, bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, false
	}
	m := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || m[key] != nil {
			return nil, false
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, false
		}
		m[key] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, false
	}
	_, err := d.Token()
	return m, err == io.EOF
}
