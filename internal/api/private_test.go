package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
)

type unexpectedGitRead struct{ t *testing.T }

func (b unexpectedGitRead) Read([]byte) (int, error) {
	b.t.Fatal("unauthenticated Git body read")
	return 0, nil
}
func (b unexpectedGitRead) Close() error { return nil }

func TestPrivateGitProofBeforeLookupAndBody(t *testing.T) {
	key := nostr.Generate()
	member := key.Public()
	origin := "https://private.example"
	path := "/" + nip19.EncodeNpub(member) + "/demo.git"
	s := New(config.Config{ParityConfig: config.ParityConfig{GRASP08Enabled: true}}, nil, nil, nil, nil)
	s.SetPrivateBoundary(graspprivate.NewMembers([]string{member.Hex()}), origin, "wss://private.example/", "edge", "admin", member, nil)
	h := s.Handler()
	ev := nostr.Event{Kind: 27235, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"u", origin + path}, {"method", "GET"}, {"payload", "ignored"}}}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(ev)
	credential := "Nostr " + base64.StdEncoding.EncodeToString(raw)
	for _, test := range []struct {
		path, method, auth string
		want               int
	}{
		{path + "/git-receive-pack", "POST", "", 401},
		{path + "/git-upload-pack", "POST", "Nostr bad", 401},
		{path + "/info/refs", "GET", credential, 404},
		{path + "/git-upload-pack", "POST", credential, 404},
		{path + "/git-receive-pack", "POST", credential, 404},
		{path, "GET", credential, 404},
		{path, "GET", credential, 404},
		{path[:len(path)-4] + "2.git", "GET", credential, 401},
	} {
		r := httptest.NewRequest(test.method, test.path, unexpectedGitRead{t})
		r.Host = "attacker.example"
		r.Header.Set("Authorization", test.auth)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.want {
			t.Fatalf("%s %s: got %d want %d", test.method, test.path, w.Code, test.want)
		}
		if test.want == 401 && (w.Body.Len() != 0 || w.Header().Get("WWW-Authenticate") != `Nostr method="GET"`) {
			t.Fatalf("nonuniform denial: %q %v", w.Body.String(), w.Header())
		}
	}
}
