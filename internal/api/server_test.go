// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/auth"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestHeldPRTipRequiresHookCredential(t *testing.T) {
	server := New(config.Config{AdminAPIToken: "secret"}, nil, nil, nil, nil)
	owner, id, tip := nostr.Generate().Public().Hex(), strings.Repeat("b", 64), strings.Repeat("c", 40)
	calls := 0
	server.SetHeldPRTip(func(_ context.Context, c nostrauthz.RepositoryCoordinate, eventID nostr.ID) (string, error) {
		calls++
		if c.OwnerPubkey != owner || c.RepoID != "demo" || eventID.Hex() != id {
			t.Fatal("admission lookup was not scoped to the hook coordinate and event")
		}
		return tip, nil
	})
	h := server.GitHookHandler()
	public := httptest.NewRecorder()
	publicReq := httptest.NewRequest(http.MethodGet, "/repository-state/held-pr-tip", nil)
	publicReq.Header.Set("Authorization", "Bearer "+auth.HeldPRHookToken("secret"))
	server.Handler().ServeHTTP(public, publicReq)
	if public.Code != http.StatusNotFound || calls != 0 {
		t.Fatal("public ingress routed the hook lookup")
	}
	scoped := auth.HeldPRHookToken("secret")
	for _, token := range []string{"", "secret", scoped} {
		r := httptest.NewRequest(http.MethodGet, "/repository-state/held-pr-tip?pubkey="+owner+"&repo_id=demo&id="+id, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if token != scoped {
			if w.Code != http.StatusUnauthorized || calls != 0 || strings.Contains(w.Body.String(), tip) {
				t.Fatalf("public PR proof leakage: %d %q, calls=%d", w.Code, w.Body.String(), calls)
			}
		} else if w.Code != http.StatusOK || calls != 1 || !strings.Contains(w.Body.String(), tip) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("hook asked for PR proof: %d %q, calls=%d", w.Code, w.Body.String(), calls)
		}
	}
}

func TestProposedRepositoryStateReturnsAuthenticatedHeldEvent(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := nostr.Generate()
	event := nostr.Event{
		Kind:      nostr.KindRepositoryState,
		CreatedAt: nostr.Timestamp(time.Now().Unix()),
		Tags:      nostr.Tags{{"d", "demo"}},
	}
	if err := event.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPurgatoryEvent(t.Context(), store.PurgatoryEvent{
		EventID: event.ID.Hex(), Pubkey: key.Public().Hex(), Kind: int(event.Kind),
		DTag: "demo", EventJSON: string(raw), AcceptedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	handler := New(config.Config{AdminAPIToken: "secret"}, nil, nil, st, nil).Handler()
	req := httptest.NewRequest(http.MethodGet, "/repository-state/proposed?pubkey="+key.Public().Hex()+"&repo_id=demo", nil)
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), event.ID.Hex()) {
		t.Fatalf("response = %d %s", w.Code, w.Body.String())
	}
}

func TestHealthEndpointNoAuth(t *testing.T) {
	cfg := config.Config{AdminAPIToken: "secret"}
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(cfg, nil, nil, st, nil)
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestAuthRequiredWhenTokenConfigured(t *testing.T) {
	cfg := config.Config{AdminAPIToken: "my-secret-token"}
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(cfg, nil, nil, st, nil)
	handler := srv.Handler()

	// Request without auth header should be rejected.
	req := httptest.NewRequest(http.MethodGet, "/mappings", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", w.Code)
	}

	// Request with wrong token should be rejected.
	req = httptest.NewRequest(http.MethodGet, "/mappings", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong token, got %d", w.Code)
	}

	// Request with correct token should succeed.
	req = httptest.NewRequest(http.MethodGet, "/mappings", nil)
	req.Header.Set("Authorization", "Bearer my-secret-token")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 with correct token, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/repository-state/propose", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected proposed-state endpoint to require auth, got %d", w.Code)
	}
}

func TestAdminAPIFailsClosedWhenTokenEmpty(t *testing.T) {
	cfg := config.Config{AdminAPIToken: ""}
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(cfg, nil, nil, st, nil)
	handler := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/mappings", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 with no token configured, got %d", w.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/repository-state/propose", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected proposed-state endpoint to fail closed without configured auth, got %d", w.Code)
	}
}

func TestProvisionBodySizeLimit(t *testing.T) {
	cfg := config.Config{AdminAPIToken: "secret"}
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	srv := New(cfg, nil, nil, st, nil)
	handler := srv.Handler()

	// Send a body larger than maxRequestBodySize (1MB).
	bigBody := strings.Repeat("x", maxRequestBodySize+1)
	req := httptest.NewRequest(http.MethodPost, "/provision", strings.NewReader(bigBody))
	req.Header.Set("Authorization", "Bearer secret")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized body, got %d", w.Code)
	}
}

func TestAdoptRepositoryRouteRequiresAuthAndAllFields(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	handler := New(config.Config{AdminAPIToken: "secret"}, nil, nil, st, nil).Handler()

	for _, tc := range []struct {
		method, token, body string
		want                int
	}{
		{http.MethodPost, "", `{"npub":"n","repo_id":"r","owner":"o","repo":"r"}`, http.StatusUnauthorized},
		{http.MethodGet, "secret", "", http.StatusMethodNotAllowed},
		{http.MethodPost, "secret", `{"npub":"n","repo_id":"r","owner":"o"}`, http.StatusBadRequest},
		{http.MethodPost, "secret", `{"npub":"n","repo_id":"r","owner":"o","repo":"r","extra":1}`, http.StatusBadRequest},
		{http.MethodPost, "secret", `{"npub":"n","repo_id":"r","owner":"o","repo":"r"}`, http.StatusServiceUnavailable},
	} {
		req := httptest.NewRequest(tc.method, "/admin/repositories/adopt", strings.NewReader(tc.body))
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s token=%q body=%s: got %d, want %d", tc.method, tc.token, tc.body, w.Code, tc.want)
		}
	}
}
