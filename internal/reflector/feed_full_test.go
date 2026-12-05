//go:build full

package reflector

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"github.com/sharegap/grasp-gitea/internal/gitea"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestPermanentNativePullRefusalDoesNotBlockAnotherRepository(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, mapping, addr := newReflectorTestStore(t)
	repo := setupReflectorGitRepo(t)
	reflectorGit(t, "", "--git-dir", repo.repoPath, "fetch", "--no-write-fetch-head", repo.workDir, repo.tip)
	other := nostr.Generate()
	second := store.Mapping{Npub: "npub1second", Pubkey: other.Public().Hex(), RepoID: "other", Owner: "org2", RepoName: "repo2", GiteaRepoID: 43, HookInstalled: true}
	if err := db.UpsertMapping(ctx, second); err != nil {
		t.Fatal(err)
	}
	raw := &lmdb.LMDBBackend{Path: filepath.Join(t.TempDir(), "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	admission := repoadmission.New(db, raw, func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		coord, err := nostrauthz.ParseRepositoryCoordinate(tagValue(in.Event.Tags, "a"))
		return repoadmission.Decision{Coordinate: coord}, err
	}, nil)
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repositories/42":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "name": "repo1", "owner": map[string]string{"username": "org1"}, "archived": true})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/org2/repo2/issues":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(gitea.Issue{ID: 1, Index: 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer forge.Close()
	r := New(db, gitea.NewClient(forge.URL, "tok"), repo.repositoriesDir, nil)
	r.SetParityGitGate(admission.WithCurrentReflection)
	pr := signedEvent(t, nostr.Generate().Hex(), relay.KindPROpen, nostr.Tags{{"a", addr}, {"c", repo.tip}}, "refused")
	issue := signedEvent(t, other.Hex(), relay.KindIssue, nostr.Tags{{"a", "30617:" + second.Pubkey + ":" + second.RepoID}, {"subject", "independent"}}, "work")
	for _, event := range []*nostr.Event{pr, issue} {
		if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: *event}); err != nil || !accepted {
			t.Fatalf("admit %d %v: %v", event.Kind, accepted, err)
		}
	}
	progressed := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		admission.RunRepositoryConsumer(ctx, "test-reflector", slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			err := r.HandleAcceptedEvent(ctx, &item.Event, item.SourceRelay, item.Coordinate)
			if err == nil && item.Event.ID == issue.ID {
				progressed <- struct{}{}
			}
			return err
		})
	}()
	defer func() { cancel(); <-done }()
	select {
	case <-progressed:
	case <-ctx.Done():
		t.Fatal("later repository never reached reflection")
	}
	skip, err := db.GetReflectedEvent(ctx, pr.ID.Hex())
	if err != nil || skip.GiteaRepoID != mapping.GiteaRepoID || skip.GiteaIndex != 0 {
		t.Fatalf("permanent refusal was not recorded: %+v %v", skip, err)
	}
}
