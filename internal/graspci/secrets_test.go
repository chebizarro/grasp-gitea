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
	"sync/atomic"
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

func TestCIBunkerEnrollmentReplayAndBudgets(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	inbox := SecretInbox{ads: map[string]secretAdvertisement{"ad": {}}}
	start := time.Unix(1730000000, 0)
	refused := ErrSecretStartupFailure
	began, finish := make(chan struct{}), make(chan struct{})
	results := make(chan error, 2)
	var calls atomic.Int32
	id := nostr.ID{1}
	go func() {
		_, err := inbox.enroll(ctx, id, "ad", "scope", start, func() (int, error) {
			calls.Add(1)
			close(began)
			<-finish
			return 0, refused
		})
		results <- err
	}()
	select {
	case <-began:
	case <-ctx.Done():
		t.Fatal("enrollment did not start")
	}
	never := func() (int, error) { calls.Add(1); return 0, refused }
	go func() { _, err := inbox.enroll(ctx, id, "ad", "scope", start, never); results <- err }()
	if _, err := inbox.enroll(ctx, nostr.ID{2}, "ad", "scope", start, never); !errors.Is(err, ErrInvalidSecretUpdate) {
		t.Fatal("second in-flight pairing for one scope")
	}
	close(finish)
	for range 2 {
		select {
		case err := <-results:
			if !errors.Is(err, refused) {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal("replay did not coalesce")
		}
	}
	if _, err := inbox.enroll(ctx, id, "ad", "scope", start.Add(2*time.Minute), never); !errors.Is(err, refused) || calls.Load() != 1 {
		t.Fatal("failed event was allowed to pair again")
	}
	if _, err := inbox.enroll(ctx, nostr.ID{2}, "ad", "scope", start, never); !errors.Is(err, refused) {
		t.Fatal(err)
	}
	if _, err := inbox.enroll(ctx, nostr.ID{3}, "ad", "scope", start, never); !errors.Is(err, ErrInvalidSecretUpdate) || calls.Load() != 2 {
		t.Fatal("per-scope budget did not cap pairing")
	}
	active := make(chan struct{}, 4)
	done := make(chan struct{}, 4)
	for i := range 4 {
		go func() {
			_, _ = inbox.enroll(ctx, nostr.ID{10 + byte(i)}, "ad", string(rune('A'+i)), start, func() (int, error) {
				active <- struct{}{}
				<-ctx.Done()
				return 0, refused
			})
			done <- struct{}{}
		}()
	}
	for range 4 {
		select {
		case <-active:
		case <-ctx.Done():
			t.Fatal("fixture failed to fill enrollment budget")
		}
	}
	if _, err := inbox.enroll(ctx, nostr.ID{20}, "ad", "overflow", start, never); !errors.Is(err, ErrInvalidSecretUpdate) || calls.Load() != 2 {
		t.Fatal("global budget did not cap pairing")
	}
	cancel()
	for range 4 {
		<-done
	}
	now := start.Add(3 * time.Minute)
	for i := range 16 {
		if _, err := inbox.enroll(t.Context(), nostr.ID{30 + byte(i)}, "ad", string(rune('A'+i)), now, never); !errors.Is(err, refused) {
			t.Fatalf("rate budget unexpectedly refused enrollment %d: %v", i, err)
		}
	}
	if _, err := inbox.enroll(t.Context(), nostr.ID{100}, "ad", "global-rate", now, never); !errors.Is(err, ErrInvalidSecretUpdate) || calls.Load() != 18 {
		t.Fatal("global rate budget did not cap sequential pairing")
	}
}

func TestCIExpiredAdvertisementDoesNotFreeLiveEnrollmentBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	start := time.Unix(1730000000, 0)
	active := &enrollment{scope: "scope", ad: "old", expired: true, started: start, done: make(chan struct{})}
	inbox := SecretInbox{
		ads:         map[string]secretAdvertisement{"new": {}},
		enrollments: map[nostr.ID]*enrollment{{1}: active},
	}
	never := func() (int, error) { t.Error("still in-flight enrollment stopped counting"); return 0, nil }
	if _, err := inbox.enroll(ctx, nostr.ID{2}, "new", "scope", start.Add(2*time.Minute), never); !errors.Is(err, ErrInvalidSecretUpdate) {
		t.Fatal("concurrent enrollment admitted")
	}
	close(active.done)
	if _, err := inbox.enroll(ctx, nostr.ID{3}, "new", "scope", start.Add(2*time.Minute), func() (int, error) { return 1, nil }); err != nil {
		t.Fatal(err)
	}
	if _, found := inbox.enrollments[nostr.ID{1}]; found {
		t.Fatal("finished expired entry was not pruned")
	}
}
