//go:build full

package repoadmission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/purgatory"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestMaintainerDiscoveryDoesNotHostOrGrantAutomation(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	db, lm := openAdmission(t, dir)
	defer db.Close()
	defer lm.Close()
	member := signed(t, nostr.KindRepositoryAnnouncement, 991, 2, nostr.Tag{"d", "repo"})
	recursive := signed(t, nostr.KindRepositoryAnnouncement, 992, 3, nostr.Tag{"d", "repo"})
	member = signed(t, member.Kind, member.CreatedAt, 2, nostr.Tag{"d", "repo"}, nostr.Tag{"maintainers", recursive.PubKey.Hex()})
	root := signed(t, member.Kind, 990, 1, nostr.Tag{"d", "repo"}, nostr.Tag{"M", member.PubKey.Hex()})
	outsider := signed(t, root.Kind, 993, 4, nostr.Tag{"d", "repo"}, nostr.Tag{"maintainers", root.PubKey.Hex()})
	wrongID := signed(t, root.Kind, 994, 2, nostr.Tag{"d", "other"})
	rules := Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true}, Listed: func(ev nostr.Event) bool { return ev.ID == root.ID }}
	a := New(db, lm, func(ctx context.Context, in Input) (Decision, error) { return rules.Evaluate(ctx, in) }, nil, WithClock(func() time.Time { return time.Unix(1000, 0) }), WithHydration(true), WithHydrationStaging(dir))
	rules.Query, rules.HeldDiscovery = a.Query, a.HeldListedAnnouncements
	if ok, err := a.Submit(ctx, Input{Event: root}); err != nil || ok {
		t.Fatalf("listed root should be held: %v %v", ok, err)
	}
	for _, ev := range []nostr.Event{outsider, wrongID} {
		if ok, err := a.Submit(ctx, Input{Event: ev}); ok || !errors.Is(err, ErrRejected) {
			t.Fatalf("self-invitation or cross-identifier admission: %v %v", ok, err)
		}
	}
	for _, ev := range []nostr.Event{member, recursive} {
		if ok, err := a.Submit(ctx, Input{Event: ev}); err != nil || !ok {
			t.Fatalf("discovery not accepted: %v %v", ok, err)
		}
		c, visible, err := a.Visible(ctx, ev)
		if err != nil || !visible {
			t.Fatalf("discovery missing from accepted relay data: %v %v", visible, err)
		}
		if _, read, write, err := db.RepositoryAccess(ctx, c); err != nil || read || write {
			t.Fatalf("discovery enabled Git: %v %v %v", read, write, err)
		}
		if rules.MailboxRepositoryEligible(ctx, coordinate(ev.PubKey, "repo")) {
			t.Fatal("discovery seeded mailbox identity authority")
		}
		if ok, err := db.RepositoryAutomationEligible(ctx, c); err != nil || ok {
			t.Fatalf("discovery enabled automation: %v %v", ok, err)
		}
	}
	if _, visible, err := a.Visible(ctx, root); err != nil || visible {
		t.Fatalf("held root leaked via discovery: %v %v", visible, err)
	}
	rules.Config.GRASPRepoBlacklist = []string{"repo"}
	replacement := signed(t, root.Kind, 995, 2, nostr.Tag{"d", "repo"})
	if ok, err := a.Submit(ctx, Input{Event: replacement}); ok || !errors.Is(err, ErrRejected) {
		t.Fatalf("blacklist lost to discovery: %v %v", ok, err)
	}
	rules.Config.GRASPRepoBlacklist = nil
	if err := db.ExpireHydrationHold(ctx, root.ID.Hex(), time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	for _, ev := range []nostr.Event{replacement, signed(t, root.Kind, 996, 3, nostr.Tag{"d", "repo"})} {
		if ok, err := a.Submit(ctx, Input{Event: ev}); ok || !errors.Is(err, ErrRejected) {
			t.Fatalf("revoked discovery retained new authority: %v %v", ok, err)
		}
	}
	unavailable := errors.New("discovery ledger unavailable")
	rules.HeldDiscovery = func(context.Context, string, func(nostr.Event) bool) ([]nostr.Event, error) { return nil, unavailable }
	if ok, err := a.Submit(ctx, Input{Event: outsider}); ok || !errors.Is(err, unavailable) {
		t.Fatalf("lookup failure mistaken for a discovery decision: %v %v", ok, err)
	}
}

func TestAbbreviatedStateIsInertAndHookUsesCoordinate(t *testing.T) {
	ctx, dir := t.Context(), t.TempDir()
	db, lm := openAdmission(t, dir)
	defer db.Close()
	defer lm.Close()
	held := signed(t, nostr.KindRepositoryState, 991, 2, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", "abc123"})
	full := signed(t, held.Kind, 990, 2, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", strings.Repeat("a", 40)})
	owner := signed(t, nostr.KindRepositoryAnnouncement, 989, 1, nostr.Tag{"d", "repo"})
	c := coordinate(owner.PubKey, "repo")
	allowed := true
	rules := Rules{Ledger: db, Config: config.ParityConfig{GRASP02Enabled: true}, RepositoriesDir: dir, ResolveState: func(_ context.Context, ev *nostr.Event) (store.Mapping, error) {
		if !allowed || ev.PubKey != held.PubKey {
			return store.Mapping{}, nostrauthz.ErrUnauthorized
		}
		return store.Mapping{Pubkey: c.OwnerPubkey, RepoID: c.RepoID, Owner: "org", RepoName: "repo"}, nil
	}}
	now := time.Unix(1000, 0)
	a := New(db, lm, rules.Evaluate, nil, WithClock(func() time.Time { return now }), WithHydration(true), WithHydrationStaging(dir))
	a.objectType = func(_ context.Context, _, oid string) string {
		if oid == "abc123" {
			t.Fatal("abbreviated state reached an object lookup")
		}
		return ""
	}
	if ok, err := a.Submit(ctx, Input{Event: held}); ok || err != nil {
		t.Fatalf("abbreviated state not held: %v %v", ok, err)
	}
	record, err := db.Admission(ctx, held.ID.Hex())
	if err != nil || record.Phase != "held" {
		t.Fatalf("missing hold: %s %v", record.Phase, err)
	}
	if _, err := a.CurrentGitDemand(ctx, record); !errors.Is(err, ErrInertState) {
		t.Fatalf("abbreviated state became Git demand: %v", err)
	}
	if err := a.PromoteGitDemand(ctx, held.ID.Hex()); !errors.Is(err, ErrInertState) {
		t.Fatalf("abbreviated state did not remain inert: %v", err)
	}
	if _, err := a.ProposedState(ctx, c); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("abbreviated state reached Git hook: %v", err)
	}
	if _, _, offer, err := a.PendingGitOffer(ctx, c); err != nil || offer {
		t.Fatalf("abbreviated state authorized receive: %v %v", offer, err)
	}
	if ok, err := a.Submit(ctx, Input{Event: full}); ok || err != nil {
		t.Fatalf("full state should wait for data: %v %v", ok, err)
	}
	if ev, err := a.ProposedState(ctx, c); err != nil || ev.ID != full.ID || ev.PubKey.Hex() == c.OwnerPubkey {
		t.Fatalf("coordinate lookup lost the authorized maintainer proposal: %v %v", ev, err)
	}
	if _, err := a.ProposedState(ctx, coordinate(held.PubKey, "repo")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("cross-coordinate proposal: %v", err)
	}
	a.objectType = func(context.Context, string, string) string { return "commit" }
	if ok, err := a.Submit(ctx, Input{Event: full}); !ok || err != nil {
		t.Fatalf("full state did not become accepted: %v %v", ok, err)
	}
	if ev, err := a.GitPushState(ctx, c); err != nil || ev.ID != full.ID {
		t.Fatalf("exact coordinate lost its accepted Git proof: %v %v", ev, err)
	}
	if _, err := a.GitPushState(ctx, coordinate(held.PubKey, "repo")); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("accepted proof crossed repository coordinates: %v", err)
	}
	allowed = false
	if _, err := a.ProposedState(ctx, c); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked maintainer got a hook proposal: %v", err)
	}
	now = now.Add(purgatory.DefaultTTL)
	if err := a.Promote(ctx, func(ev nostr.Event) { t.Fatalf("expired hold broadcast: %s", ev.ID) }); err != nil {
		t.Fatal(err)
	}
	if row, err := db.Admission(ctx, held.ID.Hex()); err != nil || row.Phase != "expired" {
		t.Fatalf("inert hold did not expire: %s %v", row.Phase, err)
	}
}
