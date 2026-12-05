package main

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type ciBridgeIdentityFixture struct{ user, client nostr.PubKey }

func (f ciBridgeIdentityFixture) PublicKey() string                             { return f.user.Hex() }
func (f ciBridgeIdentityFixture) ClientPublicKey() nostr.PubKey                 { return f.client }
func (f ciBridgeIdentityFixture) SignEvent(context.Context, *nostr.Event) error { return nil }

func TestCISecretKeysSeparateActiveBridgeAndStorage(t *testing.T) {
	user, client, key := nostr.Generate(), nostr.Generate(), nostr.Generate()
	f := ciBridgeIdentityFixture{user.Public(), client.Public()}
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger, err := db.ParityCILedger("test")
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.GRASPCISecretStorageKeyFile = filepath.Join(t.TempDir(), "storage")
	for _, sk := range []nostr.SecretKey{user, client} {
		if err := os.WriteFile(cfg.GRASPCISecretStorageKeyFile, sk[:], 0600); err != nil {
			t.Fatal(err)
		}
		if inbox, err := openCISecretInbox(t.Context(), cfg, &graspci.Coordinator{}, ledger, f); inbox != nil || err == nil {
			t.Fatal("CI storage reused an active bridge signing identity")
		}
	}
	b, err := openCISecretBunker(cfg, sha256.Sum256(key[:]), key.Public(), f.user, f.client)
	if err != nil {
		t.Fatal(err)
	}
	for _, sk := range []nostr.SecretKey{user, client, key} {
		if b.PermitUser(sk.Public()) || b.PermitClient(sk) {
			t.Fatal("bunker accepted a local signing or storage identity")
		}
	}
	unrelated := nostr.Generate()
	if !b.PermitUser(unrelated.Public()) || !b.PermitClient(unrelated) {
		t.Fatal("unrelated bunker identity denied")
	}
}
