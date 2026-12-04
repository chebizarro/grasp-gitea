package graspci

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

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
