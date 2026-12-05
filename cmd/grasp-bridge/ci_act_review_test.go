package main

import (
	"context"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

func TestActReplayUsesPreviouslyAdmittedSignedState(t *testing.T) {
	key, foreign := nostr.Generate(), nostr.Generate()
	old, newer, pr := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	const branch = "refs/heads/main"
	sign := func(commit string, actor nostr.SecretKey) nostr.Event {
		ev := nostr.Event{Kind: 30618, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", "repo"}, {branch, commit}}}
		if err := ev.Sign(actor); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	current, prior, unauthorized := sign(newer, key), sign(old, key), sign(pr, foreign)
	coordinate := nostrauthz.RepositoryCoordinate{OwnerPubkey: key.Public().Hex(), RepoID: "repo"}
	history := func(_ context.Context, c string, match func(nostr.Event) bool) (bool, error) {
		if c != coordinate.String() {
			t.Fatalf("wrong replay scope: %s", c)
		}
		return match(unauthorized) || match(prior), nil
	}
	maintainers := map[string]bool{key.Public().Hex(): true}
	peel := func(oid string) (string, error) { return oid, nil }
	for _, tc := range []struct{ commit, ref, want string }{{old, branch, branch}, {old, "", branch}, {newer, branch, branch}, {pr, branch, ""}, {old, "refs/heads/foreign", ""}} {
		trig := graspci.Trigger{Coordinate: coordinate, Manual: &wire.Control{Ref: tc.ref, Commits: []string{tc.commit}}}
		if got, err := resolveActReplayRef(t.Context(), trig, current, tc.commit, maintainers, peel, history); err != nil || got != tc.want {
			t.Errorf("%+v: ref=%q, err=%v", tc, got, err)
		}
	}
}

func TestActWithdrawalInvalidatesStaleRepositoryStatus(t *testing.T) {
	var generation actStatusGeneration
	stale := generation.read()
	generation.change(func() bool { return true })
	if generation.commit(stale, func() { t.Fatal("stale acting status republished after withdrawal") }) {
		t.Fatal("stale snapshot committed")
	}
	if !generation.commit(generation.read(), func() {}) {
		t.Fatal("current snapshot rejected")
	}
}
