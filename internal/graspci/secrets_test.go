package graspci

import (
	"bytes"
	"context"
	"errors"
	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIOrdinarySecretFrontier(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger, err := db.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][32]byte{"version-1": {1}, "version-2": {2}}
	old, err := NewSecretKeyring("version-1", keys)
	if err != nil {
		t.Fatal(err)
	}
	current, err := NewSecretKeyring("version-2", keys)
	if err != nil {
		t.Fatal(err)
	}
	set := store.CISecretReceipt{Coordinate: "repo", EventID: "b", Author: "author", AdvertisementID: "ad", CreatedAt: 1000}
	const value = "test-only secret value"
	ops, err := old.EncodeOrdinarySecretUpdate(set, wire.SecretOperations{Set: map[string]string{"TOKEN": value}})
	if err != nil || len(ops) != 1 {
		t.Fatalf("encode ordinary update: %v", err)
	}
	if bytes.Contains(ops[0].Ciphertext, []byte(value)) {
		t.Fatal("secret present as plaintext in durable payload")
	}
	plaintext, err := current.openOrdinaryValue(set, ops[0])
	if err != nil || string(plaintext) != value {
		t.Fatal("rotated keyring cannot authenticate old value")
	}
	clear(plaintext)
	forged := set
	forged.Coordinate = "wrong-repository"
	if _, err := current.openOrdinaryValue(forged, ops[0]); err == nil {
		t.Fatal("cross-repository ciphertext substitution accepted")
	}
	if n, err := ledger.ApplySecretFrontier(ctx, set, ops); err != nil || n != 1 {
		t.Fatalf("apply: %d %v", n, err)
	}
	remove := set
	remove.EventID = "a"
	tombstone := []store.CISecretOperation{{Name: "TOKEN", Remove: true}}
	if n, err := ledger.ApplySecretFrontier(ctx, remove, tombstone); err != nil || n != 1 {
		t.Fatalf("same-second lower-ID remove: %d %v", n, err)
	}
	if n, err := ledger.ApplySecretFrontier(ctx, set, ops); err != nil || n != 0 {
		t.Fatalf("replayed set restored tombstone: %d %v", n, err)
	}
	if _, err := current.EncodeOrdinarySecretUpdate(set, wire.SecretOperations{Set: map[string]string{bunkerSecret: "fixture pairing", "TOKEN": value}}); err == nil {
		t.Fatal("ordinary path accepted a bunker update")
	}
}

func TestCISecretFrontier(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger, err := db.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewSecretKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	frontier := SecretFrontier{Keys: ring, Store: ledger}
	intent := store.CISecretReceipt{Coordinate: "repo", EventID: "b", Author: "author", AdvertisementID: "ad", CreatedAt: 1000}
	update := wire.SecretOperations{Set: map[string]string{"TOKEN": "remote-only"}}
	if n, err := frontier.Apply(ctx, intent, update); err != nil || n != 1 {
		t.Fatalf("apply %d %v", n, err)
	}
	run := Trigger{Event: nostr.Event{Kind: 30618}}
	authorized := func(context.Context, Trigger, string) (bool, error) { return true, nil }
	denied := func(context.Context, Trigger, string) (bool, error) { return false, nil }
	release := func(allow func(context.Context, Trigger, string) (bool, error)) (map[string][]byte, error) {
		return frontier.Release(ctx, run, []string{"repo"}, []string{"TOKEN"}, map[string][]byte{"TOKEN": []byte("operator")}, allow)
	}
	if _, err := release(denied); !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatalf("authorization not enforced: %v", err)
	}
	values, err := release(authorized)
	if err != nil || string(values["TOKEN"]) != "operator" {
		t.Fatalf("operator shadow: %v", err)
	}
	clear(values["TOKEN"])
	run.Event.Kind = 1618
	if _, err := release(authorized); !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatalf("PR release: %v", err)
	}
	run.Event.Kind = 30618
	active := intent
	active.EventID = "a"
	if _, err := ledger.ApplySecretFrontier(ctx, active, []store.CISecretOperation{{Name: bunkerSecret, KeyID: "v1", Ciphertext: []byte("opaque-test-bound-scope")}}); err != nil {
		t.Fatal(err)
	}
	if _, err := frontier.Apply(ctx, intent, update); !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatalf("bound scope accepted ordinary update: %v", err)
	}
	if _, err := release(authorized); !errors.Is(err, ErrSecretStartupFailure) {
		t.Fatalf("bound scope released values: %v", err)
	}
}

func TestCISecretAdvertisementOnlyNamesReadyInbox(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	coordinator, owner, sender := nostr.Generate(), nostr.Generate(), nostr.Generate()
	ledger, err := db.ParityCILedger(coordinator.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	ring, err := NewSecretKeyring("v1", map[string][32]byte{"v1": {1}})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "wss://inbox.example/"
	scope := "30617:" + owner.Public().Hex() + ":repo"
	bunker, client := newTestBunker(t)
	inbox := &SecretInbox{Frontier: SecretFrontier{Keys: ring, Store: ledger, Bunker: client}, Relays: []string{endpoint, "wss://not-ready.example/"},
		Authorize: func(_ context.Context, coord string, key nostr.PubKey) (bool, error) {
			return coord == scope && key == owner.Public(), nil
		}}
	defer inbox.Close()
	publisher := Publisher{PublicKey: coordinator.Public(), Queue: ledger, Sign: func(ev *nostr.Event) error { return ev.Sign(coordinator) }}
	now := time.Now().Add(-2 * time.Second)
	if err := inbox.announce(ctx, publisher, now, "automatic", []string{endpoint}); err != nil {
		t.Fatal(err)
	}
	if len(inbox.ads) != 0 {
		t.Fatal("advertised an unready inbox")
	}
	inbox.setReady(endpoint, true)
	now = now.Add(time.Second)
	if err := inbox.announce(ctx, publisher, now, "automatic", []string{endpoint}); err != nil {
		t.Fatal(err)
	}
	var advertised nostr.Event
	for _, a := range inbox.ads {
		advertised = a.event
	}
	ad, err := wire.ParseAdvertisement(&advertised, advertised.CreatedAt)
	if err != nil || len(ad.Inboxes) != 1 || ad.Inboxes[0] != endpoint {
		t.Fatalf("ready inbox mismatch: %v %v", ad.Inboxes, err)
	}
	recipient, err := nostr.PubKeyFromHex(ad.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := nip44.GenerateConversationKey(recipient, sender)
	if err != nil {
		t.Fatal(err)
	}
	ts := advertised.CreatedAt
	plaintext := fmt.Sprintf(`{"author":%q,"created_at":%d,"set":{"TOKEN":"ordinary-value"},"remove":[]}`, owner.Public().Hex(), ts)
	ciphertext, err := nip44.Encrypt(plaintext, conv)
	if err != nil {
		t.Fatal(err)
	}
	ev := nostr.Event{Kind: wire.SecretUpdate, CreatedAt: ts, Content: ciphertext, Tags: nostr.Tags{
		{"a", scope}, {"p", coordinator.Public().Hex()}, {"e", advertised.ID.Hex(), endpoint, "secrets-key"},
		{"sender", sender.Public().Hex()}, {"recipient", ad.Recipient}, {"encryption", "nip44-v2"},
	}}
	if err := ev.Sign(owner); err != nil {
		t.Fatal(err)
	}
	if err := inbox.Receive(ctx, ev, "wss://not-ready.example/"); !errors.Is(err, ErrInvalidSecretUpdate) {
		t.Fatalf("wrong observed inbox: %v", err)
	}
	if err := inbox.Receive(ctx, ev, endpoint); err != nil {
		t.Fatal(err)
	}
	values, err := ledger.SecretFrontier(ctx, scope)
	if err != nil || len(values) != 1 || bytes.Contains(values[0].Ciphertext, []byte("ordinary-value")) {
		t.Fatalf("ordinary frontier storage: %d %v", len(values), err)
	}
	ev.CreatedAt++
	plaintext = fmt.Sprintf(`{"author":%q,"created_at":%d,"set":{%q:%q},"remove":[]}`, owner.Public().Hex(), ev.CreatedAt, bunkerSecret, bunker.url())
	ev.Content, err = nip44.Encrypt(plaintext, conv)
	if err != nil || ev.Sign(owner) != nil {
		t.Fatal("failed to construct binding update")
	}
	if err = inbox.Receive(ctx, ev, endpoint); err != nil {
		t.Fatalf("binding intake: %v", err)
	}
	if err = inbox.Receive(ctx, ev, endpoint); err != nil || bunker.pairings.Load() != 1 {
		t.Fatalf("duplicate intake repeated enrollment: %v", err)
	}
	values, err = ledger.SecretFrontier(ctx, scope)
	if err != nil || len(values) != 2 {
		t.Fatalf("binding frontier storage: %d %v", len(values), err)
	}
	for _, row := range values {
		if row.Name == "TOKEN" && !strings.HasPrefix(row.KeyID, sealedKeyPrefix) {
			t.Fatal("live binding did not seal previously accepted value")
		}
	}
}
