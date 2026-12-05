//go:build full

package main

import (
	"context"
	"encoding/json"
	"iter"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const embeddedRelayTestSecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func embeddedPolicyStore(t *testing.T) *store.SQLiteStore {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "policy.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestEmbeddedRelayPolicyAcceptsCollaborationKindsReferencingHostedRepo(t *testing.T) {
	pubkey, err := derivePubHex(embeddedRelayTestSecretKey)
	if err != nil {
		t.Fatalf("derive pubkey: %v", err)
	}
	pk, err := nostr.PubKeyFromHex(pubkey)
	if err != nil {
		t.Fatalf("owner pubkey: %v", err)
	}
	npub := nip19.EncodeNpub(pk)
	s := embeddedPolicyStore(t)
	if err := s.UpsertMapping(context.Background(), store.Mapping{Npub: npub, Pubkey: pubkey, RepoID: "repo1", Owner: "org", RepoName: "repo1"}); err != nil {
		t.Fatal(err)
	}
	policy := repoadmission.Rules{Ledger: s}

	kinds := []nostr.Kind{
		relay.KindPatch,
		relay.KindPROpen,
		relay.KindPRUpdate,
		relay.KindIssue,
		relay.KindStatusOpen,
		relay.KindStatusApplied,
		relay.KindStatusClosed,
		relay.KindStatusDraft,
		relay.KindNIP22Comment,
	}
	for _, kind := range kinds {
		t.Run(kind.String(), func(t *testing.T) {
			ev := &nostr.Event{
				Kind: kind,
				Tags: nostr.Tags{{"a", "30617:" + pubkey + ":repo1"}},
			}
			if _, err := policy.Evaluate(context.Background(), repoadmission.Input{Event: *ev}); err != nil {
				t.Fatalf("expected kind %d referencing hosted repo to be accepted: %v", kind, err)
			}
		})
	}
}

func TestEmbeddedRelayPolicyRejectsIssueWithoutHostedRepoReference(t *testing.T) {
	pubkey, err := derivePubHex(embeddedRelayTestSecretKey)
	if err != nil {
		t.Fatalf("derive pubkey: %v", err)
	}

	policy := repoadmission.Rules{Ledger: embeddedPolicyStore(t)}
	ev := &nostr.Event{
		Kind: relay.KindIssue,
		Tags: nostr.Tags{{"a", "30617:" + pubkey + ":unknown"}},
	}
	if _, err := policy.Evaluate(context.Background(), repoadmission.Input{Event: *ev}); err == nil {
		t.Fatal("expected issue without hosted repo reference to be rejected")
	}
}

func TestEmbeddedRelayPolicyAcceptsStatusReferencingStoredPatch(t *testing.T) {
	patch := nostr.Event{ID: nostr.ID{1}, Kind: relay.KindPatch}
	policy := repoadmission.Rules{Query: func(_ context.Context, f nostr.Filter, _ int) iter.Seq[nostr.Event] {
		return func(yield func(nostr.Event) bool) {
			if f.Matches(patch) {
				yield(patch)
			}
		}
	}}
	ev := nostr.Event{Kind: relay.KindStatusApplied, Tags: nostr.Tags{{"e", patch.ID.Hex()}}}
	if _, err := policy.Evaluate(context.Background(), repoadmission.Input{Event: ev}); err != nil {
		t.Fatalf("expected status referencing stored patch to be accepted: %v", err)
	}
}

func TestEmbeddedStateResolvesCanonicalTenantNotSigner(t *testing.T) {
	ctx := context.Background()
	st := embeddedPolicyStore(t)
	ownerA, ownerB := nostr.SecretKey{31: 1}, nostr.SecretKey{31: 2}
	pkA, pkB := ownerA.Public(), ownerB.Public()
	for _, item := range []struct {
		pk       nostr.PubKey
		physical string
	}{{pkA, "org-a"}, {pkB, "org-b"}} {
		if err := st.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(item.pk), Pubkey: item.pk.Hex(), RepoID: "same", Owner: item.physical, RepoName: "same"}); err != nil {
			t.Fatal(err)
		}
	}
	annA := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: 1, Tags: nostr.Tags{{"d", "same"}, {"maintainers", pkB.Hex()}}}
	annB := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: 1, Tags: nostr.Tags{{"d", "same"}}}
	if err := annA.Sign(ownerA); err != nil {
		t.Fatal(err)
	}
	if err := annB.Sign(ownerB); err != nil {
		t.Fatal(err)
	}
	resolve := makeStateEventResolver(st, func(_ context.Context, id string) ([]nostr.Event, error) {
		if id != "same" {
			t.Fatal(id)
		}
		return []nostr.Event{annA, annB}, nil
	}, "", true)
	state := nostr.Event{Kind: nostr.KindRepositoryState, CreatedAt: 2, Tags: nostr.Tags{{"d", "same"}}}
	if err := state.Sign(ownerB); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(ctx, &state); err == nil {
		t.Fatal("unhinted state ambiguously authorized for two tenants")
	}
	state.Tags = append(state.Tags, nostr.Tag{"a", "30617:" + pkA.Hex() + ":same"})
	if err := state.Sign(ownerB); err != nil {
		t.Fatal(err)
	}
	rules := repoadmission.Rules{Ledger: st, ResolveState: resolve}
	d, err := rules.Evaluate(ctx, repoadmission.Input{Event: state})
	if err != nil || d.Coordinate.OwnerPubkey != pkA.Hex() || d.Coordinate.RepoID != "same" || d.RepoPath != filepath.Join("org-a", "same.git") {
		t.Fatalf("resolved signer rather than hinted owner: %+v %v", d, err)
	}
}

func TestGitStateResolverUsesOnlyReciprocalHeldLinks(t *testing.T) {
	ctx, st := t.Context(), embeddedPolicyStore(t)
	owner, mid, leaf := nostr.SecretKey{31: 1}, nostr.SecretKey{31: 2}, nostr.SecretKey{31: 3}
	pk := owner.Public()
	if err := st.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(pk), Pubkey: pk.Hex(), RepoID: "repo", Owner: "org", RepoName: "repo"}); err != nil {
		t.Fatal(err)
	}
	ann := func(key nostr.SecretKey, members ...nostr.PubKey) nostr.Event {
		t.Helper()
		tag := nostr.Tag{"maintainers"}
		for _, member := range members {
			tag = append(tag, member.Hex())
		}
		ev := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: 1, Tags: nostr.Tags{{"d", "repo"}, tag}}
		if err := ev.Sign(key); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	ownerAnn, leafAnn := ann(owner, mid.Public()), ann(leaf, mid.Public())
	visible := []nostr.Event{ownerAnn, leafAnn}
	held := []nostr.Event{ann(mid, leaf.Public())}
	resolve := makeStateEventResolver(st, func(context.Context, string) ([]nostr.Event, error) {
		return visible, nil
	}, "", true, func(context.Context, string) ([]nostr.Event, error) { return held, nil })
	ev := nostr.Event{Kind: nostr.KindRepositoryState, CreatedAt: 2, Tags: nostr.Tags{{"d", "repo"}}}
	if err := ev.Sign(leaf); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(ctx, &ev); err == nil {
		t.Fatal("one-way held link conferred Git authority")
	}
	held = []nostr.Event{ann(mid, leaf.Public(), pk)}
	if m, err := resolve(ctx, &ev); err != nil || m.Pubkey != pk.Hex() {
		t.Fatalf("reciprocal held link lost the hosted owner: %+v %v", m, err)
	}
	visible = []nostr.Event{leafAnn}
	held = append(held, ownerAnn)
	if _, err := resolve(ctx, &ev); err == nil {
		t.Fatal("held owner was used in place of a visible owner anchor")
	}
}

func TestEmbeddedRelayNIP11AdvertisesGRASPFields(t *testing.T) {
	rl := khatru.NewRelay()
	rl.Info.Name = "test relay"

	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept", "application/nostr+json")
	rec := httptest.NewRecorder()
	graspNIP11Handler(rl, config.Config{}, nil).ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode NIP-11: %v", err)
	}
	if got := doc["repo_acceptance_criteria"]; got == "" || got == nil {
		t.Fatalf("expected repo_acceptance_criteria, got %#v", got)
	}
	if _, ok := doc["curation"]; ok {
		t.Fatalf("curation should be omitted when not curated: %#v", doc["curation"])
	}

	supported, ok := doc["supported_grasps"].([]any)
	if !ok {
		t.Fatalf("supported_grasps has unexpected type/value: %#v", doc["supported_grasps"])
	}
	seen := map[string]bool{}
	for _, value := range supported {
		if s, ok := value.(string); ok {
			seen[s] = true
		}
	}
	if !seen["GRASP-01"] {
		t.Fatalf("expected GRASP-01 in supported_grasps, got %#v", supported)
	}
	// GRASP-02 must not be advertised until validated (beads phase1-t7j).
	if seen["GRASP-02"] {
		t.Fatalf("GRASP-02 must not be advertised before validation, got %#v", supported)
	}
}

func TestEmbeddedRelayNIP11IncludesCurationWhenAllowlisted(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Accept", "application/nostr+json")
	rec := httptest.NewRecorder()
	graspNIP11Handler(khatru.NewRelay(), config.Config{PubkeyAllowlist: map[string]struct{}{"pk": {}}}, nil).ServeHTTP(rec, req)

	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("decode NIP-11: %v", err)
	}
	if got := doc["curation"]; got == "" || got == nil {
		t.Fatalf("expected curation for allowlisted relay, got %#v", got)
	}
}
