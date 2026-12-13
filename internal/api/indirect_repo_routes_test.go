package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUnboundAPIRoutesRequireIndirectGuardDisabled(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		unbound      bool
	}{
		{http.MethodGet, "/api/v1/user/projects/1/columns/2/issues", true},
		{http.MethodPost, "/api/v1/orgs/o/projects/1/issues/3/move", true},
		{http.MethodGet, "/api/v1/users/o/projects", true},
		{http.MethodGet, "/api/v1/repos/o/r/projects/1/columns/2/issues", false},
		{http.MethodDelete, "/api/v1/orgs/o/repos/", true},
		{http.MethodGet, "/api/v1/orgs/o/repos", false},
		{http.MethodPost, "/api/v1/orgs/o/repos", false},
		{http.MethodPost, "/api/v1/user/projects/1/columns/2/issues/3", true},
		{http.MethodGet, "/twirp/github.actions.results.api.v1.ArtifactService/DownloadArtifact", true},
		{http.MethodPut, "/twirp/github.actions.results.api.v1.ArtifactService/UploadArtifact", true},
		{http.MethodPost, "/twirp/github.actions.results.api.v1.ArtifactService/GetSignedArtifactURL", true},
		{http.MethodGet, "/twirp/other-service", false},
	} {
		for _, guard := range []bool{false, true} {
			s := &Server{guardIndirectRepo: guard}
			w := httptest.NewRecorder()
			want := !(guard && tc.unbound)
			if got := s.allowPhysicalRepository(w, httptest.NewRequest(tc.method, tc.path, nil)); got != want || (!want && w.Code != http.StatusNotFound) {
				t.Errorf("%s %s guard=%t: allowed=%t status=%d, want allowed=%t", tc.method, tc.path, guard, got, w.Code, want)
			}
		}
	}
}

func TestRepositoryAttachmentAliasesWithoutIndirectGuard(t *testing.T) {
	s := &Server{}
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/owner/repo/attachments/uuid", false},
		{"/owner/repo/releases/attachments/uuid", false},
		{"/owner/repo/issues/1/attachments/uuid", false},
		{"/owner/repo/pulls/1/attachments/uuid", false},
		{"/owner/repo/issues/1/attachments", true},
		{"/owner/repo/pulls/1/attachments", true},
		{"/attachments/uuid", true},
		{"/owner/repo/releases/download/v1/file", true},
	} {
		w := httptest.NewRecorder()
		if got := s.allowPhysicalRepository(w, httptest.NewRequest(http.MethodGet, tc.path, nil)); got != tc.want {
			t.Errorf("%s: allowed=%t, want %t", tc.path, got, tc.want)
		}
	}
}
