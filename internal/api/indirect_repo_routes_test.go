package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRepositoryAttachmentAliasesWithoutIndirectGuard(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/owner/repo/attachments/uuid", false},
		{"/owner/repo/releases/attachments/uuid", false},
		{"/attachments/uuid", true},
		{"/owner/repo/releases/download/v1/file", true},
	} {
		w := httptest.NewRecorder()
		if got := s.allowPhysicalRepository(w, httptest.NewRequest(http.MethodGet, tc.path, nil)); got != tc.want {
			t.Errorf("%s: allowed=%t, want %t", tc.path, got, tc.want)
		}
	}
}
