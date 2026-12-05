package gitea

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestNativePullRepairOncePerObservedEmptyTransition(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var empty, wrong atomic.Bool
	var repair atomic.Int32
	empty.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/repositories/42":
			id := 42
			if wrong.Load() {
				id = 43
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "owner": map[string]string{"username": "owner"}, "name": "repo", "empty": empty.Load()})
		case "/owner/repo":
			if r.Header.Get("Authorization") != "" {
				t.Error("backend received an admin token on the public repair path")
			}
			repair.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	call := func() error {
		return NewClient(server.URL, "token").WithNativePullRepairState(st).ReconcilePullRepository(ctx, "owner", "repo", 42, nil)
	}
	wrong.Store(true)
	if err := call(); err == nil || repair.Load() != 0 {
		t.Fatalf("wrong repository identity: %v %d", err, repair.Load())
	}
	wrong.Store(false)
	for range 3 {
		if err := call(); !errors.Is(err, ErrNativePullUnavailable) {
			t.Fatalf("expected permanent refusal: %v", err)
		}
	}
	if repair.Load() != 1 {
		t.Fatalf("repeated repair of empty repository: %d", repair.Load())
	}
	empty.Store(false)
	if err := call(); err != nil {
		t.Fatal(err)
	}
	empty.Store(true)
	if err := call(); !errors.Is(err, ErrNativePullUnavailable) || repair.Load() != 2 {
		t.Fatalf("second empty transition: %v %d", err, repair.Load())
	}
}
