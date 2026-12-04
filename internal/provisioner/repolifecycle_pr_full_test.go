//go:build full

package provisioner

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/hooks"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestLifecycleDeletionRetiresPRRef(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	repo := filepath.Join(root, "tenant", "repo.git")
	if err := os.MkdirAll(repo, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		raw, err := exec.CommandContext(ctx, "git", append([]string{"--git-dir", repo}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %s %v", args, raw, err)
		}
		return strings.TrimSpace(string(raw))
	}
	git("init", "--bare")
	tree := git("mktree")
	commit := func(message string) string {
		return git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree, "-m", message)
	}
	prOID, extra := commit("PR"), commit("unreferenced unrelated work")
	ancestor := commit("ancestor")
	otherOID := git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit-tree", tree, "-p", ancestor, "-m", "main")
	git("update-ref", "refs/heads/main", otherOID)
	git("config", "uploadpack.allowAnySHA1InWant", "true")
	path := filepath.Join(root, "ledger.db")
	ledger, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	key := nostr.SecretKey{31: 1}
	pk := key.Public()
	coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: pk.Hex(), RepoID: "repo"}
	if err := ledger.UpsertMapping(ctx, store.Mapping{Npub: nip19.EncodeNpub(pk), Pubkey: pk.Hex(), RepoID: "repo", Owner: "tenant", RepoName: "repo", GiteaRepoID: 1, HookInstalled: true}); err != nil {
		t.Fatal(err)
	}
	raw := &lmdb.LMDBBackend{Path: filepath.Join(root, "relay")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	installer := hooks.NewInstaller(root, "/bin/true", "wss://relay.example")
	svc := &Service{cfg: config.Config{GiteaRepositoriesDir: root}, store: ledger, installer: installer}
	life, err := repolifecycle.New("wss://relay.example", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	admission := repoadmission.New(ledger, raw, func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		if in.Event.Kind == nostr.KindGitPullRequest {
			return repoadmission.Decision{Coordinate: coord}, nil
		}
		return repoadmission.Decision{}, nil
	}, nil, repoadmission.WithLifecycle(life, 90*24*time.Hour), repoadmission.WithLifecyclePRRetirement(svc.RetireLifecyclePR))
	pr := nostr.Event{Kind: nostr.KindGitPullRequest, CreatedAt: 1, Tags: nostr.Tags{{"c", prOID}, {"a", coord.String()}}}
	if err := pr.Sign(key); err != nil {
		t.Fatal(err)
	}
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: pr}); err != nil || !ok {
		t.Fatalf("PR admission: %v %v", ok, err)
	}
	ref := "refs/nostr/" + pr.ID.Hex()
	git("update-ref", ref, prOID)
	request := nostr.Event{Kind: 5, CreatedAt: 2, Tags: nostr.Tags{{"e", pr.ID.Hex()}}}
	if err := request.Sign(key); err != nil {
		t.Fatal(err)
	}
	if ok, err := admission.Submit(ctx, repoadmission.Input{Event: request}); err == nil || ok {
		t.Fatalf("PR deletion should await background object cleanup: %v %v", ok, err)
	}
	if _, visible, _, err := ledger.RepositoryAccess(ctx, coord.String()); err != nil || visible {
		t.Fatalf("pending prune did not fence Git access: %v %v", visible, err)
	}
	if parked, err := ledger.IsCoordinateParked(ctx, coord.String()); err != nil || parked {
		t.Fatalf("PR deletion parked the coordinate: %v %v", parked, err)
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, visible, _, err := ledger.RepositoryAccess(ctx, coord.String()); err != nil || !visible {
		t.Fatalf("finished prune left Git access fenced: %v %v", visible, err)
	}
	client := t.TempDir()
	if err := exec.CommandContext(ctx, "git", "-C", client, "init", "--bare").Run(); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "git", "-C", client, "-c", "protocol.version=2", "fetch", "--no-tags", "file://"+repo, prOID).CombinedOutput(); err == nil {
		t.Fatalf("PR object still fetchable by SHA: %s", out)
	}
	if out, err := exec.CommandContext(ctx, "git", "-C", client, "-c", "protocol.version=0", "fetch", "--no-tags", "file://"+repo, ancestor).CombinedOutput(); err != nil {
		t.Fatalf("reachable fetch failed: %s %v", out, err)
	}
	if got := git("for-each-ref", "--format=%(refname)", "refs/nostr/"); got != "" {
		t.Fatalf("PR ref remains exposed: %s", got)
	}
	if got := git("cat-file", "-t", extra); got != "commit" {
		t.Fatalf("unrelated unreferenced object was pruned: %s", got)
	}
	if got := git("rev-parse", "refs/heads/main"); got != otherOID {
		t.Fatalf("unrelated branch changed: %s", got)
	}
	if got := git("config", "--get", "uploadpack.allowAnySHA1InWant"); got != "false" {
		t.Fatalf("unreachable content fetch still enabled: %s", got)
	}
	if got := git("config", "--get", "uploadpack.allowReachableSHA1InWant"); got != "true" {
		t.Fatalf("GRASP-01 reachable wants disabled: %s", got)
	}

	// Restart after GC removed the deleted tip but before recovery cleared
	// its temporary preservation pins.
	git("update-ref", prPrunePins+extra, extra)
	if err := pruneLifecyclePR(ctx, repo, prOID, nil); err != nil {
		t.Fatal(err)
	}
	if got := git("for-each-ref", "--format=%(refname)", prPrunePins); got != "" {
		t.Fatalf("temporary pins survived recovery: %s", got)
	}

	// An independently accepted feed item can still need the same object
	// before its Git ref is installed. Retirement must not fence it forever.
	demand := func(signer nostr.SecretKey) nostr.Event {
		ev := nostr.Event{Kind: nostr.KindGitPullRequest, CreatedAt: 3, Tags: nostr.Tags{{"c", extra}, {"a", coord.String()}}}
		if err := ev.Sign(signer); err != nil {
			t.Fatal(err)
		}
		if ok, err := admission.Submit(ctx, repoadmission.Input{Event: ev}); !ok || err != nil {
			t.Fatalf("shared Git demand: %v %v", ok, err)
		}
		return ev
	}
	otherDemand := demand(nostr.SecretKey{31: 2})
	retiredDemand := demand(key)
	git("update-ref", "refs/nostr/"+retiredDemand.ID.Hex(), extra)
	remove := nostr.Event{Kind: 5, CreatedAt: 4, Tags: nostr.Tags{{"e", retiredDemand.ID.Hex()}}}
	if err := remove.Sign(key); err != nil {
		t.Fatal(err)
	}
	if _, err := admission.Submit(ctx, repoadmission.Input{Event: remove}); err == nil {
		t.Fatal("expected a pending retirement receipt")
	}
	if err := admission.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, visible, _, err := ledger.RepositoryAccess(ctx, coord.String()); err != nil || !visible {
		t.Fatalf("independent demand left placement fenced: %v %v", visible, err)
	}
	if _, visible, err := admission.Visible(ctx, otherDemand); err != nil || !visible {
		t.Fatalf("retirement affected other demand: %v %v", visible, err)
	}
	if got := git("for-each-ref", "--format=%(refname)", "refs/nostr/"); got != "" {
		t.Fatalf("retired ref remains: %s", got)
	}
	git("cat-file", "-e", extra+"^{commit}")
}
