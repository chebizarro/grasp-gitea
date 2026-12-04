//go:build full

package repoadmission

import (
	"context"
	"errors"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
)

func TestHeldSuccessorDoesNotDisableVisibleCloneSources(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, lm := openAdmission(t, dir)
	defer db.Close()
	defer lm.Close()
	clock := func() time.Time { return time.Unix(1000, 0) }
	rules := Rules{Config: config.ParityConfig{GRASP02Enabled: true}, Ledger: db, Listed: func(nostr.Event) bool { return true }}
	visible := signed(t, nostr.KindRepositoryAnnouncement, 900, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://old.test/repo.git"})
	if accepted, err := New(db, lm, rules.Evaluate, nil, WithClock(clock)).Submit(ctx, Input{Event: visible}); err != nil || !accepted {
		t.Fatalf("seed visible: %v %v", accepted, err)
	}
	a := New(db, lm, rules.Evaluate, nil, WithClock(clock), WithHydration(true), WithHydrationStaging(dir))
	newer := signed(t, nostr.KindRepositoryAnnouncement, 950, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"clone", "https://new.test/repo.git"})
	if accepted, err := a.Submit(ctx, Input{Event: newer}); err != nil || accepted {
		t.Fatalf("newer hold: %v %v", accepted, err)
	}
	row, err := db.Admission(ctx, visible.ID.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.CurrentGitDemand(ctx, row); err != nil {
		t.Fatalf("held revision disabled visible clone source: %v", err)
	}
	if err := db.ExpireHydrationHold(ctx, newer.ID.Hex(), clock()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CurrentGitDemand(ctx, row); err != nil {
		t.Fatalf("watermark disabled visible clone source: %v", err)
	}
}

func TestExpiredNewerAnnouncementStillSupersedes(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, lm := openAdmission(t, dir)
	defer db.Close()
	defer lm.Close()
	now := time.Unix(1000, 0)
	rules := Rules{Config: config.ParityConfig{GRASP02Enabled: true}, Ledger: db, Listed: func(nostr.Event) bool { return true }}
	a := New(db, lm, rules.Evaluate, nil, WithClock(func() time.Time { return now }), WithHydration(true), WithHydrationStaging(dir))
	newer := signed(t, nostr.KindRepositoryAnnouncement, 990, 1, nostr.Tag{"d", "repo"})
	older := signed(t, nostr.KindRepositoryAnnouncement, 980, 1, nostr.Tag{"d", "repo"})
	if ok, err := a.Submit(ctx, Input{Event: newer}); ok || err != nil {
		t.Fatalf("newer hold: %v %v", ok, err)
	}
	now = now.Add(24*time.Hour + 30*time.Minute)
	if err := db.ExpireHydrationHold(ctx, newer.ID.Hex(), now); err != nil {
		t.Fatal(err)
	}
	for _, elapsed := range []time.Duration{0, 8 * 24 * time.Hour} {
		now = now.Add(elapsed)
		if err := db.ReapHydrationExpirations(ctx, now); err != nil {
			t.Fatal(err)
		}
		if ok, err := a.Submit(ctx, Input{Event: older}); ok || !errors.Is(err, ErrRejected) {
			t.Fatalf("older revision revived: %v %v", ok, err)
		}
		if scopes, err := a.HeldStateScopes(ctx); err != nil || len(scopes) != 0 {
			t.Fatalf("stale scopes: %v %v", scopes, err)
		}
	}
}

func TestHeldStateScopesRecheckNonGitAdmission(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, lm := openAdmission(t, dir)
	defer db.Close()
	defer lm.Close()
	now := time.Unix(1000, 0)
	listed := true
	allowed := true
	rules := Rules{Config: config.ParityConfig{GRASP02Enabled: true}, Ledger: db, Listed: func(nostr.Event) bool { return listed }, Allowed: func(nostrauthz.RepositoryCoordinate) bool { return allowed }}
	admission := New(db, lm, func(ctx context.Context, in Input) (Decision, error) { return rules.Evaluate(ctx, in) }, nil, WithClock(func() time.Time { return now }), WithHydration(true), WithHydrationStaging(dir))
	ev := signed(t, nostr.KindRepositoryAnnouncement, 999, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"relays", "wss://peer.test"})
	scopeCount := func(want int) {
		t.Helper()
		scopes, err := admission.HeldStateScopes(ctx)
		if err != nil || len(scopes) != want {
			t.Fatalf("held scopes=%v want=%d err=%v", scopes, want, err)
		}
	}
	// Non-listed or policy-rejected input never creates a hold.
	listed = false
	if accepted, err := admission.Submit(ctx, Input{Event: ev}); accepted || err == nil {
		t.Fatalf("unlisted: accepted=%v err=%v", accepted, err)
	}
	scopeCount(0)
	listed = true
	allowed = false
	if accepted, err := admission.Submit(ctx, Input{Event: ev}); accepted || err == nil {
		t.Fatalf("policy denied: accepted=%v err=%v", accepted, err)
	}
	scopeCount(0)
	allowed = true
	if accepted, err := admission.Submit(ctx, Input{Event: ev}); accepted || err != nil {
		t.Fatalf("expected Git hold: accepted=%v err=%v", accepted, err)
	}
	scopeCount(1)
	if _, visible, err := admission.Visible(ctx, ev); visible || err != nil {
		t.Fatalf("held visible=%v err=%v", visible, err)
	}
	queryIDs(t, admission, nostr.Filter{IDs: []nostr.ID{ev.ID}})
	rules.Config.GRASPRepoBlacklist = []string{"repo"}
	scopeCount(0)
	rules.Config.GRASPRepoBlacklist = nil
	scopeCount(1)
	allowed = false
	scopeCount(0)
	allowed = true
	scopeCount(1)
	now = now.Add(30 * time.Minute)
	scopeCount(1)
	now = now.Add(24 * time.Hour)
	scopeCount(0)
}
