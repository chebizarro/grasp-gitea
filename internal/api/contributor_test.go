package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestContributorRouteReserved(t *testing.T) {
	var s Server
	path := "/prs/npub/test.git/info/refs?service=git-upload-pack"
	request := func(url string) int {
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, url, nil))
		return w.Code
	}
	for _, u := range []string{path, "/prs", "/prs/../api/v1/version", "/pr%73/npub/test.git/info/refs"} {
		if got := request(u); got != 404 {
			t.Fatalf("unadvertised %s: %d", u, got)
		}
	}
	s.SetContributorGit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if got := request(path); got != 204 {
		t.Fatalf("contributor service not routed: %d", got)
	}
}
