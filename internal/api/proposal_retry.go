// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func (s *Server) SetProposalRetrier(fn func(context.Context, json.RawMessage, string) (any, error)) {
	s.retryProposal = fn
}

func (s *Server) retryPatchProposal(w http.ResponseWriter, r *http.Request) {
	if s.retryProposal == nil {
		http.NotFound(w, r)
		return
	}
	// JSON escaping can expand an accepted 8 MiB patch by up to 6x.
	const proposalRetryBodyLimit = 50 << 20
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, proposalRetryBodyLimit))
	if err != nil || !json.Valid(body) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expected a bounded signed event JSON body"})
		return
	}
	actor := strings.TrimSpace(r.Header.Get("X-Grasp-Operator"))
	if len(actor) > 128 {
		actor = actor[:128]
	}
	if actor == "" {
		actor = "admin-token"
	}
	result, err := s.retryProposal(r.Context(), body, actor)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "proposal retry failed; see bridge log"})
		return
	}
	writeJSON(w, http.StatusOK, result)
}
