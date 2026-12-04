package main

import (
	"net/http/httptest"
	"slices"
	"testing"
)

func TestContributorProfileReadiness(t *testing.T) {
	reg := &profileRegistry{}
	rs := []*profileRegistry{reg}
	advertised := func(enabled bool) bool {
		return slices.Contains(appendContributorProfile(enabled, supportedProfiles(true, rs), rs), "GRASP-06")
	}
	if advertised(true) {
		t.Fatal("advertised before GRASP-02")
	}
	reg.git.Store(true)
	reg.relayReady(true, true)
	if advertised(true) {
		t.Fatal("advertised before contributor startup")
	}
	w := httptest.NewRecorder()
	reg.serveContributor(w, httptest.NewRequest("GET", "/prs/npub/repo.git/info/refs", nil))
	if w.Code != 404 {
		t.Fatalf("unadvertised route: %d", w.Code)
	}
	reg.contributor.Store(true)
	if !advertised(true) || advertised(false) {
		t.Fatal("invalid enablement advertisement")
	}
	reg.relayReady(true, false)
	if advertised(true) {
		t.Fatal("advertised after prerequisite lost readiness")
	}
}
