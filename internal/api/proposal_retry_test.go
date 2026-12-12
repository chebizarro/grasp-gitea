package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProposalRetryRequiresAdminAndPassesOperator(t *testing.T) {
	s := &Server{apiToken: "operator-secret"}
	calls := 0
	s.SetProposalRetrier(func(_ context.Context, raw json.RawMessage, operator string) (any, error) {
		calls++
		if string(raw) != `{"kind":1617}` || operator != "on-call" {
			t.Errorf("unexpected input: %s %q", raw, operator)
		}
		return map[string]int{"pr_number": 12}, nil
	})
	handler := s.Handler()
	for _, tc := range []struct {
		auth, body string
		status     int
	}{{"", "{}", http.StatusUnauthorized}, {"Bearer wrong", "{}", http.StatusForbidden}, {"Bearer operator-secret", "{", http.StatusBadRequest}, {"Bearer operator-secret", `{"kind":1617}`, http.StatusOK}} {
		req := httptest.NewRequest(http.MethodPost, "/admin/proposals/retry", strings.NewReader(tc.body))
		req.Header.Set("Authorization", tc.auth)
		req.Header.Set("X-Grasp-Operator", "on-call")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Errorf("status=%d, want %d (%s)", w.Code, tc.status, w.Body)
		}
	}
	if calls != 1 {
		t.Fatalf("retry invoked %d times", calls)
	}
}
