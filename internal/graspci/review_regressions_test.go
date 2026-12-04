package graspci

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIConfirmedMaintainersRejectOneWayInvite(t *testing.T) {
	owner, confirmed, invite, friend := nostr.Generate(), nostr.Generate(), nostr.Generate(), nostr.Generate()
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: owner.Public().Hex(), RepoID: "repo"}
	announce := func(signer nostr.SecretKey, keys ...nostr.SecretKey) nostr.Event {
		ev := nostr.Event{Kind: 30617, CreatedAt: 1, Tags: nostr.Tags{{"d", "repo"}}}
		tag := nostr.Tag{"maintainers"}
		for _, key := range keys {
			tag = append(tag, key.Public().Hex())
		}
		ev.Tags = append(ev.Tags, tag)
		if err := ev.Sign(signer); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	events := []nostr.Event{announce(owner, confirmed, invite), announce(confirmed, owner), announce(invite, friend), announce(friend, invite)}
	got := ConfirmedMaintainers(coord, events)
	if len(got) != 2 || !got[owner.Public().Hex()] || !got[confirmed.Public().Hex()] || got[invite.Public().Hex()] {
		t.Fatalf("incorrect CI closure: %v", got)
	}
	legacy, err := nostrauthz.NewResolver(events).Resolve(coord.String())
	if err != nil || !legacy.IsAuthorized(invite.Public().Hex()) {
		t.Fatalf("legacy authority changed: %v", err)
	}
}

func TestCIManualPRReleaseNeverReadsScope(t *testing.T) {
	author, coordinator := nostr.Generate(), nostr.Generate()
	addr := "30617:" + author.Public().Hex() + ":repo"
	ev := nostr.Event{Kind: wire.ManualTrigger, CreatedAt: 1, Tags: nostr.Tags{
		{"a", addr}, {"p", coordinator.Public().Hex()}, {"c", strings.Repeat("a", 40)}, {"w", "workflow.yml", strings.Repeat("a", 64)},
		{"E", strings.Repeat("1", 64)}, {"K", "1618"}, {"P", author.Public().Hex()},
		{"e", strings.Repeat("1", 64)}, {"k", "1618"},
	}}
	if err := ev.Sign(author); err != nil {
		t.Fatal(err)
	}
	manual, err := wire.ParseControl(&ev)
	if err != nil {
		t.Fatal(err)
	}
	for _, bound := range []*wire.Control{&manual, nil} {
		calls := 0
		_, err := (SecretFrontier{}).Release(t.Context(), Trigger{Event: ev, Manual: bound}, []string{addr}, []string{"TOKEN"}, nil,
			func(context.Context, Trigger, string) (bool, error) { calls++; return false, nil })
		if !errors.Is(err, ErrSecretStartupFailure) || calls != 0 {
			t.Fatalf("PR touched release authorization: calls=%d err=%v", calls, err)
		}
	}
}

func TestCIRestartNeverFallsBackToOrdinaryPlanner(t *testing.T) {
	ordinary := 0
	c := Coordinator{Plan: func(context.Context, Trigger) ([]WorkflowIntent, error) {
		ordinary++
		return nil, nil
	}}
	id := strings.Repeat("1", 64)
	if err := c.queue(t.Context(), Trigger{Manual: &wire.Control{RestartResult: id}}); err != nil {
		t.Fatal(err)
	}
	if ordinary != 0 {
		t.Fatal("restart entered fresh workflow planning")
	}
}

func TestCIRestartPlannerCannotResolveMissingResult(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	ledger, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	called := false
	c := Coordinator{PublicKey: key.Public(), Ledger: ledger, PlanRestart: func(context.Context, Trigger, nostr.Event) ([]WorkflowIntent, error) { called = true; return nil, nil }}
	if err := c.queue(t.Context(), Trigger{Manual: &wire.Control{RestartResult: strings.Repeat("a", 64)}}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("restart planner invoked without a retained source")
	}
}
