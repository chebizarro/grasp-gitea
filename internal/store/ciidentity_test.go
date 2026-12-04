package store

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
)

func TestCIIdentityFirstStartAndRestart(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "ci.db")
	a, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	actors := CIIdentity{Coordinator: nostr.Generate().Public(), ActPublisher: nostr.Generate().Public(), Service: nostr.Generate().Public()}
	other := actors
	other.Coordinator = nostr.Generate().Public()
	start := make(chan struct{})
	errs := [2]chan error{make(chan error, 1), make(chan error, 1)}
	go func() { <-start; errs[0] <- a.BindCIIdentity(ctx, actors) }()
	go func() { <-start; errs[1] <- b.BindCIIdentity(ctx, other) }()
	close(start)
	first, second := <-errs[0], <-errs[1]
	if (first == nil) == (second == nil) {
		t.Fatalf("exactly one actor set must win: %v / %v", first, second)
	}
	if first != nil {
		actors, other = other, actors
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if err := reopened.BindCIIdentity(ctx, actors); err != nil {
		t.Fatalf("matching restart: %v", err)
	}
	wrongAct, wrongService := actors, actors
	wrongAct.ActPublisher = nostr.PubKey{}
	wrongService.Service = nostr.PubKey{}
	for _, tc := range []struct {
		actorSet CIIdentity
		role     string
	}{{other, "coordinator"}, {wrongAct, "act publisher"}, {wrongService, "service"}} {
		err := reopened.BindCIIdentity(ctx, tc.actorSet)
		if err == nil || !strings.Contains(err.Error(), tc.role+" (") || !strings.Contains(err.Error(), "drain runs and outboxes") {
			t.Fatalf("mismatch %s: %v", tc.role, err)
		}
	}
	if err := reopened.BindCIIdentity(ctx, actors); err != nil {
		t.Fatalf("mismatched boot replaced binding: %v", err)
	}
	if ok, err := reopened.CIClaims().Claim(ctx, CIClaim{RunID: "legacy", Key: "legacy", Backend: "legacy-local"}); err != nil || !ok {
		t.Fatalf("legacy claim affected by identity binding: %t %v", ok, err)
	}
}
