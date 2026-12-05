package api

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/auth"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/publisher"
)

type proposedRepositoryStateRequest struct {
	GiteaRepoID           int64             `json:"gitea_repo_id"`
	ExpectedCurrentDigest string            `json:"expected_current_digest"`
	Head                  string            `json:"head"`
	Branches              map[string]string `json:"branches"`
	Tags                  map[string]string `json:"tags,omitempty"`
}

func (s *Server) proposeRepositoryState(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)
	var request proposedRepositoryStateRequest
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid json"})
		return
	}
	if s.publisher == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "publisher unavailable"})
		return
	}
	digest, err := s.publisher.EnqueueProposedState(r.Context(), request.GiteaRepoID, publisher.ProposedRepositoryState{
		ExpectedCurrentDigest: request.ExpectedCurrentDigest,
		Head:                  request.Head,
		Branches:              request.Branches,
		Tags:                  request.Tags,
	})
	if err != nil {
		s.logger.Warn("proposed repository state rejected", "repo_id", request.GiteaRepoID, "error", err)
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "queued", "digest": digest})
}

func (s *Server) SetHeldPRTip(fn func(context.Context, nostrauthz.RepositoryCoordinate, nostr.ID) (string, error)) {
	s.heldPRTip = fn
}

func (s *Server) heldPullRequestTip(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.apiToken == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+auth.HeldPRHookToken(s.apiToken))) != 1 {
		http.Error(w, "invalid Git hook credential", http.StatusUnauthorized)
		return
	}
	q := r.URL.Query()
	c, err := nostrauthz.ParseRepositoryCoordinate("30617:" + q.Get("pubkey") + ":" + q.Get("repo_id"))
	id, idErr := nostr.IDFromHex(q.Get("id"))
	if err != nil || idErr != nil {
		http.Error(w, "invalid Git hook coordinate or event ID", http.StatusBadRequest)
		return
	}
	tip, err := s.heldPRTip(r.Context(), c, id)
	if err != nil {
		http.Error(w, "PR tip unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"commit": tip})
}

// GitHookHandler is served only on the dedicated internal hook listener.
func (s *Server) GitHookHandler() http.Handler {
	mux := http.NewServeMux()
	if s.stateProposal != nil {
		mux.HandleFunc("/repository-state/push-access", method(http.MethodGet, s.requireAuth(s.repositoryPushAccess)))
		mux.HandleFunc("/repository-state/proposed", method(http.MethodGet, s.requireAuth(s.proposedRepositoryState)))
	}
	if s.heldPRTip != nil {
		mux.HandleFunc("/repository-state/held-pr-tip", method(http.MethodGet, s.heldPullRequestTip))
	}
	return mux
}

func (s *Server) SetStateProposal(fn func(context.Context, nostrauthz.RepositoryCoordinate) (*nostr.Event, error)) {
	s.stateProposal = fn
}

func (s *Server) proposedRepositoryState(w http.ResponseWriter, r *http.Request) {
	pubkey := strings.TrimSpace(r.URL.Query().Get("pubkey"))
	repoID := strings.TrimSpace(r.URL.Query().Get("repo_id"))
	if !nostr.IsValid32ByteHex(pubkey) || repoID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid pubkey and repo_id are required"})
		return
	}
	if s.stateProposal != nil {
		w.Header().Set("Cache-Control", "no-store")
		c, err := nostrauthz.ParseRepositoryCoordinate("30617:" + pubkey + ":" + repoID)
		if err != nil {
			http.Error(w, "invalid repository coordinate", http.StatusBadRequest)
			return
		}
		ev, err := s.stateProposal(r.Context(), c)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "repository state unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"event": ev, "coordinate": c.String()})
		return
	}
	held, err := s.store.LatestPurgatoryEvent(r.Context(), pubkey, int(nostr.KindRepositoryState), repoID)
	if err == sql.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no proposed repository state found"})
		return
	}
	if err != nil {
		s.logger.Error("read proposed repository state", "pubkey", pubkey, "repo_id", repoID, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read proposed repository state"})
		return
	}
	var event nostr.Event
	if err := json.Unmarshal([]byte(held.EventJSON), &event); err != nil {
		s.logger.Error("decode proposed repository state", "event_id", held.EventID, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to decode proposed repository state"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"event": event})
}
