//go:build full

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/negserver"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/store"
)

// startProductionRelay runs startEmbeddedRelay as main.go does, with a
// profile registry.
func startProductionRelay(t *testing.T, cfg config.Config) (*httptest.Server, *profileRegistry) {
	t.Helper()
	dir := t.TempDir()
	cfg.DBPath, cfg.EmbeddedRelayDB, cfg.GiteaRepositoriesDir, cfg.EmbeddedRelay = filepath.Join(dir, "bridge.sqlite"), filepath.Join(dir, "lmdb"), dir, true
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.BindRepositoryTrustProfile(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	registry := &profileRegistry{}
	_, handler, shutdown, _, err := startEmbeddedRelay(t.Context(), cfg, nil, log, provisioner.New(cfg, st, nil, nil, nil, nil, nil, log), registry)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(func() { server.Close(); _ = shutdown(context.Background()) })
	return server, registry
}

func nip11Body(t *testing.T, h http.Handler) []byte {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "application/nostr+json")
	h.ServeHTTP(rec, req)
	return rec.Body.Bytes()
}

func advertises77(t *testing.T, body []byte) bool {
	t.Helper()
	var doc struct {
		NIPs []int `json:"supported_nips"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	return slices.Contains(doc.NIPs, 77)
}

// With every parity switch off the NIP-11 document is byte-identical to the
// one main (fdb9903) serves, with and without the profile registry main.go
// passes. testdata/nip11-parity-off-main.json was captured from main's code.
func TestEmbeddedParityOffNIP11IsByteIdenticalToMain(t *testing.T) {
	golden, err := os.ReadFile(filepath.Join("testdata", "nip11-parity-off-main.json"))
	if err != nil {
		t.Fatal(err)
	}
	registered, _ := startProductionRelay(t, config.Config{})
	dir := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(dir, "bridge.sqlite"), EmbeddedRelayDB: filepath.Join(dir, "current"), GiteaRepositoriesDir: dir, EmbeddedRelay: true}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.BindRepositoryTrustProfile(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	bare, _ := startReviewRelay(t, cfg, st)
	for name, h := range map[string]http.Handler{"with registry": registered.Config.Handler, "without registry": bare.Config.Handler} {
		if got := nip11Body(t, h); !bytes.Equal(got, golden) {
			t.Fatalf("%s:\n got %s\nwant %s", name, got, golden)
		}
	}
	// Parity off does not serve NIP-77: khatru answers as for any unknown frame.
	p := (&servedNegentropy{server: registered}).dial(t)
	p.send("NEG-OPEN", "x", map[string]any{"kinds": []int{1}}, startMessage())
	p.expect("NOTICE", "", "")
}

// The production startup path serves NIP-77 when GRASP02 is enabled, with
// the default limits, and advertises it.
func TestEmbeddedStartupServesNegentropy(t *testing.T) {
	server, registry := startProductionRelay(t, config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}})
	if !advertises77(t, nip11Body(t, server.Config.Handler)) || !registry.publicRelay.Serving() {
		t.Fatal("GRASP02 startup does not serve and advertise NIP-77")
	}
	p := (&servedNegentropy{server: server}).dial(t)
	limits := negserver.DefaultLimits()
	for i := range limits.MaxSessionsPerConn {
		id := "s" + strconv.Itoa(i)
		p.send("NEG-OPEN", id, map[string]any{"kinds": []int{1}}, startMessage())
		if f := p.read(); f[0] != "NEG-MSG" || f[1] != id {
			t.Fatalf("open %d: %v", i, f)
		}
	}
	// The fifth is refused by the production per-connection limits: by the
	// NEG-OPEN rate if it arrives in the same second, else by the session cap.
	p.send("NEG-OPEN", "over", map[string]any{"kinds": []int{1}}, startMessage())
	f := p.expect("NEG-ERR", "over", "")
	if reason := f[2].(string); !strings.HasPrefix(reason, "rate-limited:") && !strings.Contains(reason, "per connection") {
		t.Fatalf("fifth open: %v", f)
	}
}

// NIP-11 advertises 77 only while the responder is on the connection path.
func TestNIP11WithdrawsNegentropyWhenHookReplaced(t *testing.T) {
	r := khatru.NewRelay()
	registry := &profileRegistry{}
	snapshot := func(context.Context, nostr.Filter, int, func(nostr.Event) bool) error { return nil }
	if err := serveEmbeddedNegentropy(registry, r, nil, negserver.DefaultLimits(), snapshot, func(r *http.Request) string { return r.RemoteAddr }, nil); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}}
	if !advertises77(t, nip11Body(t, graspNIP11Handler(r, cfg, nil, registry))) {
		t.Fatal("not advertised while served")
	}
	r.OnConnect = func(context.Context) {}
	if advertises77(t, nip11Body(t, graspNIP11Handler(r, cfg, nil, registry))) {
		t.Fatal("still advertised after the responder's OnConnect hook was replaced")
	}
}

// Private mode gets the same relay request policy as public mode, and
// startup refuses khatru's own NIP-77.
func TestPrivateNegentropyWiringUsesRelayPolicy(t *testing.T) {
	r := khatru.NewRelay()
	snapshot := func(context.Context, nostr.Filter, int, func(nostr.Event) bool) error { return nil }
	gate := &graspprivate.Gate{}
	registry := &profileRegistry{private: gate}
	if err := serveEmbeddedNegentropy(registry, r, gate, negserver.DefaultLimits(), snapshot, nil, nil); err != nil {
		t.Fatal(err)
	}
	if gate.Negentropy == nil || gate.NegentropyPolicy == nil || !negentropyServed([]*profileRegistry{registry}) {
		t.Fatal("private gate not wired with the responder and the relay policy")
	}
	r.OnRequest = func(context.Context, nostr.Filter) (bool, string) { return true, "restricted: members only" }
	if reason, ok := gate.NegentropyPolicy(t.Context(), nostr.Filter{}); ok || reason != "restricted: members only" {
		t.Fatalf("relay policy not applied to private NEG-OPEN: %q %v", reason, ok)
	}
	r.Negentropy = true
	for _, private := range []*graspprivate.Gate{nil, {}} {
		if err := serveEmbeddedNegentropy(&profileRegistry{}, r, private, negserver.DefaultLimits(), snapshot, func(r *http.Request) string { return "" }, nil); err == nil {
			t.Fatal("khatru's own NIP-77 must make startup fail")
		}
	}
}
