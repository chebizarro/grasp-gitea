//go:build full

package reflector

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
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
	testNativePullFeed(t, false)
}

func TestNativePullCompare500IsDurablyDeferred(t *testing.T) {
	testNativePullFeed(t, true)
}

func testNativePullFeed(t *testing.T, compareFailure bool) {
	t.Helper()
	const consumer = "test-reflector"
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
	pr := signedEvent(t, nostr.Generate().Hex(), relay.KindPROpen, nostr.Tags{{"a", addr}, {"c", repo.tip}}, "pull request")
	var posts atomic.Int32
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repositories/42":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "name": "repo1", "owner": map[string]string{"username": "org1"}, "archived": !compareFailure})
		case compareFailure && r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/org1/repo1/pulls":
			switch posts.Add(1) {
			case 1:
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]string{"message": "exit status 129: Not a git repository"})
			case 2:
				if deferred, err := db.HasDeferredAdmission(ctx, consumer, addr); err != nil || !deferred {
					t.Errorf("POST replay without durable deferral: %v, %v", deferred, err)
				}
				if row, err := db.GetReflectedEvent(ctx, pr.ID.Hex()); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("HTTP 500 recorded a reflected row: %+v, %v", row, err)
				}
				w.WriteHeader(http.StatusCreated)
				_ = json.NewEncoder(w).Encode(gitea.PullRequest{Index: 3})
			default:
				t.Error("extra native PR POST")
				http.Error(w, "extra POST", http.StatusBadRequest)
			}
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
	issue := signedEvent(t, other.Hex(), relay.KindIssue, nostr.Tags{{"a", "30617:" + second.Pubkey + ":" + second.RepoID}, {"subject", "independent"}}, "work")
	for _, event := range []*nostr.Event{pr, issue} {
		if accepted, err := admission.Submit(ctx, repoadmission.Input{Event: *event}); err != nil || !accepted {
			t.Fatalf("admit %d %v: %v", event.Kind, accepted, err)
		}
	}
	progressed := make(chan struct{}, 1)
	prHandled := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		admission.RunRepositoryConsumer(ctx, consumer, slog.Default(), func(ctx context.Context, item repoadmission.FeedItem) error {
			err := r.HandleAcceptedEvent(ctx, &item.Event, item.SourceRelay, item.Coordinate)
			if err == nil {
				switch item.Event.ID {
				case issue.ID:
					progressed <- struct{}{}
				case pr.ID:
					prHandled <- struct{}{}
				}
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
	var wantIndex int64
	if compareFailure {
		select {
		case <-prHandled:
		case <-ctx.Done():
			t.Fatal("deferred pull request was never replayed")
		}
		wantIndex = 3
		if got := posts.Load(); got != 2 {
			t.Fatalf("native PR POST count = %d, want initial failure and deferred replay", got)
		}
	}
	row, err := db.GetReflectedEvent(ctx, pr.ID.Hex())
	if err != nil || row.GiteaRepoID != mapping.GiteaRepoID || row.GiteaIndex != wantIndex {
		t.Fatalf("reflected row = %+v, %v; want repo %d, index %d", row, err, mapping.GiteaRepoID, wantIndex)
	}
}
