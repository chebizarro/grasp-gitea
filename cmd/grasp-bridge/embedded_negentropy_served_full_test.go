//go:build full

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/negserver"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

type servedNegentropy struct {
	server     *httptest.Server
	relay      *khatru.Relay
	admission  *repoadmission.Service
	now        *atomic.Int64
	snapshots  *atomic.Int32
	scopedREQ  *atomic.Int32 // REQs without ids: history paging, i.e. no NIP-77
	exactREQ   *atomic.Int32
	owner      nostr.SecretKey
	visible    []nostr.Event
	hidden     []nostr.Event // blacklisted, NIP-40 expired, or held
	clientOnly nostr.Event
}

// startServedNegentropy assembles the embedded relay the way
// startEmbeddedRelay does with GRASP02 enabled in public mode, over an
// admission ledger whose policy produces every visibility class.
func startServedNegentropy(t *testing.T) *servedNegentropy {
	t.Helper()
	ctx := t.Context()
	s := &servedNegentropy{now: new(atomic.Int64), snapshots: new(atomic.Int32), scopedREQ: new(atomic.Int32), exactREQ: new(atomic.Int32), owner: nostr.SecretKey{31: 7}}
	s.now.Store(1_800_000_000)
	clock := func() time.Time { return time.Unix(s.now.Load(), 0) }
	raw := &lmdb.LMDBBackend{Path: filepath.Join(t.TempDir(), "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	ledger := embeddedPolicyStore(t)
	// A repository blacklisted after it was accepted: its events are retained
	// but must stop being served.
	var blacklisted atomic.Bool
	ledger.ConfigureArchiveAccess(func(coord string) bool { return blacklisted.Load() && strings.HasSuffix(coord, ":blacklisted") }, false)
	bare := filepath.Join(t.TempDir(), "repo.git")
	if out, err := exec.Command("git", "init", "--bare", "-q", bare).CombinedOutput(); err != nil {
		t.Fatalf("git init: %s %v", out, err)
	}
	policy := func(_ context.Context, in repoadmission.Input) (repoadmission.Decision, error) {
		coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: in.Event.PubKey.Hex(), RepoID: in.Event.Tags.GetD()}
		switch in.Event.Kind {
		case nostr.KindRepositoryAnnouncement:
			return repoadmission.Decision{Coordinate: coord, Disposition: "listed"}, nil
		case nostr.KindRepositoryState:
			// The named commit is absent, so the state is held in purgatory.
			return repoadmission.Decision{Coordinate: coord, RepoPath: bare}, nil
		}
		return repoadmission.Decision{}, nil
	}
	s.admission = repoadmission.New(ledger, raw, policy, nil, repoadmission.WithClock(clock))
	s.relay = khatru.NewRelay()
	s.relay.OnRequest = func(ctx context.Context, f nostr.Filter) (bool, string) {
		switch {
		case khatru.IsNegentropySession(ctx):
		case len(f.IDs) > 0:
			s.exactREQ.Add(1)
		default:
			s.scopedREQ.Add(1)
		}
		return false, ""
	}
	drain := wireEmbeddedAdmission(ctx, s.relay, s.admission, "")
	s.admission.SetBroadcast(func(ev nostr.Event) { s.relay.BroadcastEvent(ev) })
	registry := &profileRegistry{}
	read := embeddedNegentropySnapshot(ctx, drain, s.admission)
	// Validation, not the NEG-OPEN rate, is under test here; production
	// limits are exercised through startEmbeddedRelay.
	limits := negserver.DefaultLimits()
	limits.MaxOpensPerSecond = 1 << 20
	if err := serveEmbeddedNegentropy(registry, s.relay, nil, limits, func(ctx context.Context, f nostr.Filter, limit int, visit func(nostr.Event) bool) error {
		s.snapshots.Add(1)
		return read(ctx, f, limit, visit)
	}, func(r *http.Request) string { return r.RemoteAddr }, nil); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}}
	s.server = httptest.NewServer(drain.wrap(graspNIP11Handler(s.relay, cfg, nil, registry)))
	t.Cleanup(s.server.Close)

	signed := 0
	sign := func(kind nostr.Kind, at nostr.Timestamp, tags ...nostr.Tag) nostr.Event {
		signed++
		ev := nostr.Event{Kind: kind, CreatedAt: at, Tags: tags, Content: strconv.Itoa(signed)}
		if err := ev.Sign(s.owner); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	submit := func(ev nostr.Event) {
		if _, err := s.admission.Submit(ctx, repoadmission.Input{Event: ev, Origin: repoadmission.Client}); err != nil {
			t.Fatalf("submit kind %d: %v", ev.Kind, err)
		}
	}
	for i := range 40 {
		s.visible = append(s.visible, sign(1, nostr.Timestamp(1_700_000_000+i/3)))
	}
	s.visible = append(s.visible, sign(nostr.KindRepositoryAnnouncement, 1_700_000_100, nostr.Tag{"d", "repo"}))
	expiring := sign(1, 1_700_000_200, nostr.Tag{"expiration", strconv.FormatInt(s.now.Load()+1, 10)})
	s.hidden = []nostr.Event{
		sign(nostr.KindRepositoryAnnouncement, 1_700_000_101, nostr.Tag{"d", "blacklisted"}),
		expiring,
		sign(nostr.KindRepositoryState, 1_700_000_102, nostr.Tag{"d", "repo"}, nostr.Tag{"refs/heads/main", strings.Repeat("ab", 20)}),
	}
	for _, ev := range append(slices.Clone(s.visible), s.hidden...) {
		submit(ev)
	}
	blacklisted.Store(true)
	s.now.Add(2) // the expiration passes
	s.clientOnly = sign(1, 1_700_000_300)
	return s
}

func (s *servedNegentropy) endpoint() string { return "ws" + strings.TrimPrefix(s.server.URL, "http") }

func (s *servedNegentropy) filter() nostr.Filter {
	return nostr.Filter{Kinds: []nostr.Kind{1, nostr.KindRepositoryAnnouncement, nostr.KindRepositoryState}, Authors: []nostr.PubKey{s.owner.Public()}}
}

type wsProbe struct {
	t    *testing.T
	ctx  context.Context
	conn *websocket.Conn
}

func (s *servedNegentropy) dial(t *testing.T) *wsProbe {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, s.endpoint(), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(4 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return &wsProbe{t: t, ctx: ctx, conn: conn}
}

func (p *wsProbe) send(frame ...any) {
	p.t.Helper()
	if err := wsjson.Write(p.ctx, p.conn, frame); err != nil {
		p.t.Fatal(err)
	}
}

func (p *wsProbe) sendRaw(raw string) {
	p.t.Helper()
	if err := p.conn.Write(p.ctx, websocket.MessageText, []byte(raw)); err != nil {
		p.t.Fatal(err)
	}
}

func (p *wsProbe) read() []any {
	p.t.Helper()
	_, raw, err := p.conn.Read(p.ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	var frame []any
	if err := json.Unmarshal(raw, &frame); err != nil {
		p.t.Fatalf("%v: %s", err, raw)
	}
	return frame
}

func (p *wsProbe) expect(label, id, reason string) []any {
	p.t.Helper()
	f := p.read()
	if f[0] != label || (id != "" && f[1] != id) || (reason != "" && !strings.HasPrefix(f[len(f)-1].(string), reason)) {
		p.t.Fatalf("got %v, want %s %s %q", f, label, id, reason)
	}
	return f
}

// reqIDs returns the ids a REQ delivers before EOSE.
func (p *wsProbe) reqIDs(id string, f nostr.Filter) []string {
	p.t.Helper()
	p.send("REQ", id, f)
	var ids []string
	for {
		frame := p.read()
		if frame[0] == "EOSE" && frame[1] == id {
			return ids
		}
		if frame[0] != "EVENT" || frame[1] != id {
			p.t.Fatalf("REQ %s: %v", id, frame)
		}
		ids = append(ids, frame[2].(map[string]any)["id"].(string))
	}
}

func startMessage() string {
	v := vector.New()
	v.Seal()
	return negentropy.New(v, 0, false, false).Start()
}

func TestServedNegentropyReconcilesOnlyVisibleEvents(t *testing.T) {
	s := startServedNegentropy(t)
	probe := s.dial(t)
	for _, ev := range s.visible {
		if got := probe.reqIDs("v", nostr.Filter{IDs: []nostr.ID{ev.ID}}); len(got) != 1 {
			t.Fatalf("fixture: visible kind %d not served by REQ", ev.Kind)
		}
	}
	for _, ev := range s.hidden {
		if got := probe.reqIDs("h", nostr.Filter{IDs: []nostr.ID{ev.ID}}); len(got) != 0 {
			t.Fatalf("fixture: hidden kind %d served by REQ", ev.Kind)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client, err := relay.NewClientForEndpoint(s.endpoint(), s.server.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	caps, err := client.Probe(ctx, s.endpoint())
	if err != nil || !slices.Contains(caps.NIPs, 77) {
		t.Fatalf("NIP-11 does not advertise the served NIP-77: %v %v", caps.NIPs, err)
	}
	session, err := client.Connect(ctx, s.endpoint())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	// The client already holds a fifth of the visible set and one event the
	// relay has never seen.
	local := []nostr.Event{s.clientOnly}
	want := map[nostr.ID]bool{}
	for i, ev := range s.visible {
		if i%5 == 0 {
			local = append(local, ev)
		} else {
			want[ev.ID] = true
		}
	}
	got := map[nostr.ID]bool{}
	var frontier relay.Frontier
	s.scopedREQ.Store(0)
	s.exactREQ.Store(0)
	err = session.CatchUp(ctx, s.filter(), caps, func(_ context.Context, f nostr.Filter, yield func(nostr.Event) bool) error {
		for _, ev := range local {
			if f.Matches(ev) && !yield(ev) {
				break
			}
		}
		return nil
	}, func(_ context.Context, ev nostr.Event) error {
		got[ev.ID] = true
		return nil
	}, func(_ context.Context, f relay.Frontier) error {
		frontier = f
		return nil
	})
	if err != nil || !frontier.HistoryComplete {
		t.Fatalf("catch-up: %v %+v", err, frontier)
	}
	for _, ev := range s.hidden {
		if got[ev.ID] {
			t.Fatalf("hidden kind %d crossed NIP-77", ev.Kind)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("fetched %d events, want %d", len(got), len(want))
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("missing visible %s", id.Hex())
		}
	}
	if s.snapshots.Load() != 1 || s.scopedREQ.Load() != 0 || s.exactREQ.Load() == 0 {
		t.Fatalf("NIP-77 was not what reconciled: snapshots=%d paged=%d exact=%d", s.snapshots.Load(), s.scopedREQ.Load(), s.exactREQ.Load())
	}
}

func negMessage(parts ...[]byte) string {
	var b bytes.Buffer
	b.WriteByte(negentropy.ProtocolVersion)
	for _, p := range parts {
		b.Write(p)
	}
	return hex.EncodeToString(b.Bytes())
}

func negVarInt(n uint64) []byte {
	var b bytes.Buffer
	negentropy.WriteVarInt(&b, n)
	return b.Bytes()
}

// The NEG-MSG/NEG-OPEN inputs that make the pinned decoder allocate from a
// declared length, or panic, are refused on the served path before decoding,
// along with oversized, inconsistent and malformed frames and frames over the
// session limit, without closing the connection or its other subscriptions.
func TestServedNegentropyRejectsHostileFrames(t *testing.T) {
	s := startServedNegentropy(t)
	p := s.dial(t)
	live := s.filter()
	live.Kinds = []nostr.Kind{1}
	if got := p.reqIDs("live", live); len(got) != 40 {
		t.Fatalf("live subscription backfill %d", len(got))
	}
	hostile := map[string]string{
		"declared 256 MiB id prefix":  negMessage(negVarInt(1), negVarInt(256<<20)),
		"declared 2^21 ids":           negMessage(negVarInt(1), negVarInt(0), negVarInt(2), negVarInt(1<<21)),
		"varint wrapping to negative": negMessage(negVarInt(1), bytes.Repeat([]byte{0xff}, 9), []byte{0x7f}),
		"prefix past the end":         negMessage(negVarInt(1), negVarInt(30), []byte{1}),
		"not hex":                     "61zz",
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for name, m := range hostile {
		p.send("NEG-OPEN", "o", map[string]any{}, m)
		p.expect("NEG-ERR", "o", "invalid:")
		p.send("NEG-OPEN", "ok", map[string]any{"kinds": []int{1}}, startMessage())
		p.expect("NEG-MSG", "ok", "")
		p.send("NEG-MSG", "ok", m)
		if f := p.read(); f[0] != "NEG-ERR" || !strings.HasPrefix(f[2].(string), "invalid:") {
			t.Fatalf("%s: %v", name, f)
		}
	}
	// khatru never parses NEG frames, so its own short-frame panic is
	// unreachable; it answers this as any unknown frame.
	p.sendRaw(`[,""]`)
	p.expect("NOTICE", "", "")
	p.sendRaw(`["NEG-OPEN","bad",{]`)
	p.expect("NOTICE", "", "invalid:")
	p.send("NEG-OPEN", "arity", map[string]any{})
	p.expect("NEG-ERR", "arity", "invalid:")
	// Larger than khatru's 512000-byte message limit: refused as NEG-ERR,
	// where khatru itself would have closed the connection.
	p.send("NEG-MSG", "big", "61"+strings.Repeat("00", 300_000))
	p.expect("NEG-ERR", "big", "blocked:")
	limits := negserver.DefaultLimits()
	for i := range limits.MaxSessionsPerConn {
		id := "s" + strconv.Itoa(i)
		p.send("NEG-OPEN", id, map[string]any{"kinds": []int{1}}, startMessage())
		p.expect("NEG-MSG", id, "")
	}
	p.send("NEG-OPEN", "over", map[string]any{"kinds": []int{1}}, startMessage())
	p.expect("NEG-ERR", "over", "blocked:")
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 64<<20 {
		t.Fatalf("hostile frames allocated %d MiB", grew>>20)
	}

	// The REQ subscription opened first is still live on this connection.
	other := s.dial(t)
	fresh := nostr.Event{Kind: 1, CreatedAt: nostr.Now(), Content: "after"}
	if err := fresh.Sign(s.owner); err != nil {
		t.Fatal(err)
	}
	other.send("EVENT", fresh)
	other.expect("OK", fresh.ID.Hex(), "")
	for {
		f := p.read()
		if f[0] == "EVENT" && f[1] == "live" && f[2].(map[string]any)["id"] == fresh.ID.Hex() {
			break
		}
		if f[0] != "EVENT" {
			t.Fatalf("live subscription disturbed: %v", f)
		}
	}
}

func TestServedNegentropyNIP11(t *testing.T) {
	s := startServedNegentropy(t)
	nips := func(h http.Handler) []any {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept", "application/nostr+json")
		h.ServeHTTP(rec, req)
		var doc struct {
			NIPs []any `json:"supported_nips"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc.NIPs
	}
	if got := nips(s.server.Config.Handler); !slices.Contains(got, any(float64(77))) {
		t.Fatalf("served NIP-77 not advertised: %v", got)
	}
	// Enabled but not wired (no registry): not advertised.
	cfg := config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}}
	if got := nips(graspNIP11Handler(s.relay, cfg, nil)); slices.Contains(got, any(float64(77))) {
		t.Fatalf("NIP-77 advertised without being served: %v", got)
	}
	if s.relay.Negentropy {
		t.Fatal("khatru's own NIP-77 handler must stay off")
	}
}
