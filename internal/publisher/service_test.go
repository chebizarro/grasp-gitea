// Copyright 2026 The Grasp Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package publisher

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/nostrstate"
)

func genNsec(t *testing.T) string {
	t.Helper()
	return nip19.EncodeNsec(nostr.Generate())
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func firstVal(ev *nostr.Event, key string) (string, bool) {
	for _, tag := range ev.Tags {
		if len(tag) >= 2 && tag[0] == key {
			return tag[1], true
		}
	}
	return "", false
}

func tagIndex(ev *nostr.Event, key string) int {
	for i, tag := range ev.Tags {
		if len(tag) >= 2 && tag[0] == key {
			return i
		}
	}
	return -1
}

func TestRepositoryStateDigestDeterministic(t *testing.T) {
	branches := map[string]string{
		"main":    "abc123",
		"develop": "def456",
	}
	tags := map[string]string{
		"v1.0": "111aaa",
		"v2.0": "222bbb",
	}

	d1 := nostrstate.RepositoryStateDigest("main", branches, tags)
	d2 := nostrstate.RepositoryStateDigest("main", branches, tags)
	if d1 != d2 {
		t.Fatalf("digest not deterministic: %s != %s", d1, d2)
	}
	if d1 == "" {
		t.Fatal("digest should not be empty")
	}
}

func TestRepositoryStateDigestChangesOnDifferentInput(t *testing.T) {
	b1 := map[string]string{"main": "abc123"}
	b2 := map[string]string{"main": "abc124"}

	d1 := nostrstate.RepositoryStateDigest("main", b1, nil)
	d2 := nostrstate.RepositoryStateDigest("main", b2, nil)
	if d1 == d2 {
		t.Fatal("different branches should produce different digests")
	}
}

func TestRepositoryStateDigestChangesOnDifferentHead(t *testing.T) {
	branches := map[string]string{"main": "abc123", "develop": "def456"}

	d1 := nostrstate.RepositoryStateDigest("main", branches, nil)
	d2 := nostrstate.RepositoryStateDigest("develop", branches, nil)
	if d1 == d2 {
		t.Fatal("different HEAD should produce different digests")
	}
}

func TestRepositoryStateDigestEmptyRepo(t *testing.T) {
	d := nostrstate.RepositoryStateDigest("", nil, nil)
	if d == "" {
		t.Fatal("digest should not be empty even for empty repo")
	}
}

func TestValidateProposedState(t *testing.T) {
	valid := ProposedRepositoryState{
		ExpectedCurrentDigest: strings.Repeat("a", 64),
		Head:                  "master",
		Branches:              map[string]string{"master": strings.Repeat("b", 40)},
		Tags:                  map[string]string{"v1.0.0": strings.Repeat("c", 40)},
	}
	if err := validateProposedState(valid); err != nil {
		t.Fatalf("valid proposed state rejected: %v", err)
	}
	tests := []ProposedRepositoryState{
		{ExpectedCurrentDigest: "bad", Head: "master", Branches: valid.Branches},
		{ExpectedCurrentDigest: valid.ExpectedCurrentDigest, Head: "../master", Branches: valid.Branches},
		{ExpectedCurrentDigest: valid.ExpectedCurrentDigest, Head: "master", Branches: map[string]string{"other": strings.Repeat("b", 40)}},
		{ExpectedCurrentDigest: valid.ExpectedCurrentDigest, Head: "master", Branches: map[string]string{"master": "bad"}},
	}
	for i, proposed := range tests {
		if err := validateProposedState(proposed); err == nil {
			t.Fatalf("invalid proposed state %d accepted", i)
		}
	}
}

func TestNewServiceNoNsec(t *testing.T) {
	svc, err := New("", nil, nil, "/tmp", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if svc.Enabled() {
		t.Fatal("service should not be enabled without nsec")
	}
}

func TestNewServiceInvalidNsec(t *testing.T) {
	_, err := New("not-an-nsec", nil, nil, "/tmp", nil)
	if err == nil {
		t.Fatal("expected error for invalid nsec")
	}
}

func TestBuildStateEventSignedAndStructured(t *testing.T) {
	svc, err := New(genNsec(t), nil, nil, "/tmp", discardLogger())
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	owner := "82341f882b6eabcd2ba7f1ef90aad961cf074af15b9ef44a09f9d2a8fbfbe6a2"
	branches := map[string]string{
		"main": "1111111111111111111111111111111111111111",
		"dev":  "2222222222222222222222222222222222222222",
	}
	tags := map[string]string{"v1.0": "3333333333333333333333333333333333333333"}

	ev, err := svc.buildStateEvent(owner, "myrepo", "main", branches, tags)
	if err != nil {
		t.Fatalf("buildStateEvent: %v", err)
	}

	if ev.Kind != nostr.KindRepositoryState {
		t.Errorf("kind = %d, want %d", ev.Kind, nostr.KindRepositoryState)
	}
	// State events are owner-authored templates. They stay unsigned here so the
	// outbox can sign them with the owner's grant; bridge signing is only a
	// transition fallback in RepublishForGiteaRepo.
	if ev.PubKey.Hex() != owner {
		t.Errorf("state event pubkey = %q, want owner pubkey %q", ev.PubKey, owner)
	}
	if ev.ID != (nostr.ID{}) || ev.Sig != [64]byte{} {
		t.Errorf("state event should be unsigned, got id=%q sig=%q", ev.ID, ev.Sig)
	}

	want := map[string]string{
		"d":               "myrepo",
		"p":               owner,
		"refs/heads/main": branches["main"],
		"refs/heads/dev":  branches["dev"],
		"refs/tags/v1.0":  tags["v1.0"],
		"HEAD":            "ref: refs/heads/main",
	}
	for k, v := range want {
		got, ok := firstVal(ev, k)
		if !ok {
			t.Errorf("missing tag %q", k)
			continue
		}
		if got != v {
			t.Errorf("tag %q = %q, want %q", k, got, v)
		}
	}

	// Branch tags must be emitted in deterministic (sorted) order so the digest
	// and event content are stable across runs: dev before main.
	if di, mi := tagIndex(ev, "refs/heads/dev"), tagIndex(ev, "refs/heads/main"); di == -1 || mi == -1 || di > mi {
		t.Errorf("branch tags not in sorted order: dev@%d main@%d", di, mi)
	}
}

func TestBuildStateEventOmitsEmptyOwnerAndHead(t *testing.T) {
	svc, err := New(genNsec(t), nil, nil, "/tmp", discardLogger())
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	ev, err := svc.buildStateEvent("", "repo", "", map[string]string{}, map[string]string{})
	if err != nil {
		t.Fatalf("buildStateEvent: %v", err)
	}

	if _, ok := firstVal(ev, "p"); ok {
		t.Error("empty owner pubkey should omit the 'p' tag")
	}
	if _, ok := firstVal(ev, "HEAD"); ok {
		t.Error("empty head should omit the 'HEAD' tag")
	}
	if v, _ := firstVal(ev, "d"); v != "repo" {
		t.Errorf("d tag = %q, want repo", v)
	}
	if ev.PubKey != (nostr.PubKey{}) {
		t.Errorf("empty owner pubkey should leave event pubkey empty, got %q", ev.PubKey)
	}
	if ev.ID != (nostr.ID{}) || ev.Sig != [64]byte{} {
		t.Errorf("state event should be unsigned, got id=%q sig=%q", ev.ID, ev.Sig)
	}
}

func TestFetchEventNoRelays(t *testing.T) {
	svc, err := New("", nil, nil, "/tmp", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// With no relay URLs configured, FetchEvent cannot query anything and
	// must surface an error rather than silently returning a nil event.
	ev, err := svc.FetchEvent(context.Background(), "deadbeef")
	if err == nil {
		t.Fatal("expected error when no relay URLs are configured")
	}
	if ev != nil {
		t.Fatalf("expected nil event on error, got %v", ev)
	}
}

// The bridge recognises its own snapshots by digest when they come back
// through admission, so the digest of the built event must equal the digest
// of the refs it was built from.
func TestBuiltStateEventHasTheDigestOfItsSnapshot(t *testing.T) {
	svc := &Service{}
	owner := nostr.Generate().Public().Hex()
	oid := func(c string) string { return strings.Repeat(c, 40) }
	for _, head := range []string{"main", ""} {
		branches := map[string]string{"main": oid("a"), "task/x-1": oid("b")}
		tags := map[string]string{"v1.0.0": oid("c")}
		ev, err := svc.buildStateEvent(owner, "repo", head, branches, tags)
		if err != nil {
			t.Fatal(err)
		}
		got, err := nostrstate.EventStateDigest(ev)
		if err != nil {
			t.Fatal(err)
		}
		if want := nostrstate.RepositoryStateDigest(head, branches, tags); got != want {
			t.Fatalf("head %q: event digest %s, snapshot digest %s", head, got, want)
		}
	}
}
