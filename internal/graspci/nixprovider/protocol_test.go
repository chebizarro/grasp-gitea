package nixprovider

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/graspci/workflow"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func signed(t *testing.T, key nostr.SecretKey, kind nostr.Kind, when nostr.Timestamp, tags nostr.Tags) nostr.Event {
	t.Helper()
	ev := nostr.Event{Kind: kind, CreatedAt: when, Tags: tags}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	return ev
}
func offering(t *testing.T, provider, recipient nostr.SecretKey, inbox, available string, now nostr.Timestamp) nostr.Event {
	return signed(t, provider, wire.ProviderOffering, now, nostr.Tags{
		{"d", "linux-vm"}, {"W", "nix"}, {"S", "nix:x86_64-linux"}, {"f", "memory-mib:eq:4096"},
		{"allocation-key", "nip44-v2", recipient.Public().Hex(), inbox}, {"capacity", "2", available}, {"isolation", "hardware-vm"},
		{"expiration", fmt.Sprint(now + 1800)},
	})
}
func allocationFixture(t *testing.T, endpoint string, effectful bool, manual ...bool) (SignedAllocation, nostr.SecretKey, nostr.SecretKey, nostr.SecretKey) {
	t.Helper()
	provider, recipient, coord := nostr.Generate(), nostr.Generate(), nostr.Generate()
	now := nostr.Now()
	catalog, err := NewCatalog([]nostr.PubKey{provider.Public()}, []nostr.PubKey{provider.Public()})
	if err != nil {
		t.Fatal(err)
	}
	ad := offering(t, provider, recipient, endpoint, "2", now-1)
	if _, err := catalog.Observe(t.Context(), ad, endpoint, now); err != nil {
		t.Fatal(err)
	}
	job := &workflow.Job{System: "x86_64-linux", Build: "packages.x86_64-linux.test", Requirements: workflow.Requirements{Resources: map[string]workflow.Constraint{"memory-mib": {"gte": 2048}}}}
	secrets := map[string][]byte{}
	if effectful {
		job.Build = ""
		job.Steps = workflow.Steps{{ID: "test", Run: "test", Artifacts: map[string]workflow.Artifact{"report": {Path: "report.txt"}}}}
		job.Secrets = []string{"TOKEN"}
		secrets["TOKEN"] = []byte("fixture-secret")
		job.PublicOutputs = map[string]string{"status": "status.txt"}
	}
	request := AllocationRequest{Coordinator: coord.Public(), Run: strings.Repeat("1", 64), JobID: "test", Job: job, Common: nostr.Tags{{"a", "30617:" + coord.Public().Hex() + ":repo"}, {"c", strings.Repeat("a", 40)}, {"w", ".grasp/nix/workflows/ci.yaml", strings.Repeat("b", 64)}, {"o", "push"}, {"r", "refs/heads/main"}}, Clones: []string{"https://git.example/repo.git"}, ResultRelays: []string{endpoint}, LatestStart: now + 90, Timeout: 60, Secrets: secrets}
	if len(manual) > 0 && manual[0] {
		for i, tag := range request.Common {
			if tag[0] == "o" {
				request.Common[i] = nostr.Tag{"o", "manual"}
			}
		}
	}
	candidates := catalog.Candidates(now, Selection{System: job.System, Requirements: job.Requirements, Secrets: effectful}, nil)
	if len(candidates) != 1 {
		t.Fatal("no fixture provider")
	}
	if effectful {
		request.PRBound = true
		if _, err := BuildAllocation(now, candidates[0], request, func(e *nostr.Event) error { return e.Sign(coord) }); err == nil {
			t.Fatal("PR-bound allocation received secrets")
		}
		request.PRBound = false
	}
	allocation, err := BuildAllocation(now, candidates[0], request, func(e *nostr.Event) error { return e.Sign(coord) })
	if err != nil {
		t.Fatal(err)
	}
	return allocation, provider, recipient, coord
}

func providerTags(t *testing.T, a SignedAllocation, inbox string) nostr.Tags {
	t.Helper()
	var allocation nostr.Event
	if err := json.Unmarshal(a.Raw, &allocation); err != nil {
		t.Fatal(err)
	}
	var tags nostr.Tags
	for _, tag := range allocation.Tags {
		switch wire.Field(tag, 0) {
		case "a", "c", "w", "o", "r", "job", "x":
			tags = append(tags, tag)
		case "q":
			if strings.HasPrefix(wire.Field(tag, 1), "39842:") {
				tags = append(tags, tag)
			}
		}
	}
	return append(tags, nostr.Tag{"q", a.ID.Hex(), inbox, allocation.PubKey.Hex(), "job-allocation"})
}

// Optional external cross-check against the pinned Rust protocol crate. The
// checker reads exact signed JSON on stdin; it is not a Nix VM/provider test.
func rustCheck(t *testing.T, a SignedAllocation, extra map[string]nostr.Event) {
	t.Helper()
	checker := os.Getenv("NGIT_CI_WIRE_CHECKER")
	if checker == "" {
		t.Run("pinned_Rust_checker", func(t *testing.T) { t.Skip("not run; see W12 wire check command") })
		return
	}
	data := map[string]any{"allocation": json.RawMessage(a.Raw), "advertisement": json.RawMessage(a.Advertisement)}
	for role, event := range extra {
		data[role] = event
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, checker)
	cmd.Stdin = bytes.NewReader(raw)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Rust protocol parser rejected signed traffic: %v: %s", err, out)
	}
	t.Logf("pinned Rust checker accepted allocation %s (%d additional events)", a.ID.Hex(), len(extra))
}

func TestNixResultPermitsManualProvenanceQuote(t *testing.T) {
	endpoint := "wss://provider.example/"
	a, provider, _, coord := allocationFixture(t, endpoint, false, true)
	tags := append(providerTags(t, a, endpoint), nostr.Tag{"conclusion", "success"}, nostr.Tag{"q", strings.Repeat("1", 64), endpoint, coord.Public().Hex(), "manual-trigger"})
	now := nostr.Now()
	ev := signed(t, provider, wire.JobResult, now, tags)
	if _, err := NewValidator().Validate(t.Context(), a, ev, endpoint, now, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedProviderEvidence(t *testing.T) {
	file, err := os.Open("../../conformance/testdata/nip-c1.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	cases := map[string]nostr.Event{}
	raws := map[string][]byte{}
	for scanner.Scan() {
		var item struct {
			Name  string
			Event json.RawMessage
		}
		if err := json.Unmarshal(scanner.Bytes(), &item); err != nil {
			t.Fatal(err)
		}
		var ev nostr.Event
		if err := json.Unmarshal(item.Event, &ev); err != nil {
			t.Fatal(err)
		}
		cases[item.Name] = ev
		raws[item.Name] = item.Event
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	a := SignedAllocation{ID: cases["allocation"].ID, Raw: raws["allocation"], Advertisement: raws["offering"]}
	validator := NewValidator()
	for _, name := range []string{"job-progress", "job-result-nix", "job-progress-terminal-tag"} {
		ev := cases[name]
		_, err := validator.Validate(t.Context(), a, ev, "wss://repo.example/", ev.CreatedAt, nil)
		if (err == nil) != (name != "job-progress-terminal-tag") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNixProviderWireInterop(t *testing.T) {
	// Signed, scripted NIP-C1 provider over real W2 WebSocket sessions. An
	// independent test above also reads the repository's pinned golden events.
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var a SignedAllocation
	var result nostr.Event
	var ready atomic.Int32
	var sends atomic.Int32
	deliver := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") == "application/nostr+json" {
			_, _ = w.Write([]byte(`{"supported_nips":[1]}`))
			return
		}
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		send := func(fields ...any) error {
			b, _ := json.Marshal(fields)
			return ws.Write(ctx, websocket.MessageText, b)
		}
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				return
			}
			var f []json.RawMessage
			if json.Unmarshal(data, &f) != nil || len(f) < 2 {
				return
			}
			switch string(f[0]) {
			case `"REQ"`:
				var filter nostr.Filter
				var id string
				_ = json.Unmarshal(f[1], &id)
				_ = json.Unmarshal(f[2], &filter)
				if len(filter.Kinds) != 1 || len(filter.Authors) != 1 {
					t.Error("wrong provider evidence filter")
					return
				}
				kind := filter.Kinds[0]
				field := "q"
				if kind == wire.JobProgress {
					field = "d"
				}
				if len(filter.Tags[field]) != 1 || filter.Tags[field][0] != a.ID.Hex() {
					t.Error("filter is not scoped to allocation")
					return
				}
				ready.Add(1)
				if send("EOSE", id) != nil {
					return
				}
				if kind == wire.JobResult {
					select {
					case <-ctx.Done():
						return
					case <-deliver:
					}
					if send("EVENT", id, result) != nil {
						return
					}
				}
			case `"EVENT"`:
				if ready.Load() != 2 || !bytes.Equal(f[1], a.Raw) {
					t.Error("allocation was sent before subscriptions or bytes changed")
					return
				}
				if sends.Add(1) == 1 {
					_ = send("OK", a.ID.Hex(), false, "error: fixture receipt unavailable")
					continue
				}
				if err := send("OK", a.ID.Hex(), true, ""); err != nil {
					return
				}
				close(deliver)
			case `"CLOSE"`:
				return
			}
		}
	}))
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http")
	var provider nostr.SecretKey
	a, provider, _, _ = allocationFixture(t, endpoint, false)
	tags := append(providerTags(t, a, a.InboxRelays[0]), nostr.Tag{"conclusion", "success"}, nostr.Tag{"started_at", fmt.Sprint(nostr.Now())})
	result = signed(t, provider, wire.JobResult, nostr.Now(), tags)
	rustCheck(t, a, map[string]nostr.Event{"result": result})
	client, err := relay.NewClientForEndpoint(endpoint, server.Client().Transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	var observations int
	delivery := Delivery{Dialer: client, MayPublish: func(context.Context) (bool, error) { return true, nil }, Receipt: func(context.Context, string, relay.Frame, error) error { return nil }, Observe: func(ctx context.Context, ev nostr.Event, source string) (bool, bool, error) {
		obs, err := NewValidator().Validate(ctx, a, ev, source, nostr.Now(), nil)
		if err != nil {
			return false, false, err
		}
		observations++
		return true, obs.Binding.Conclusion == "success", nil
	}}
	if err := delivery.run(ctx, a, false, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if sends.Load() != 2 || observations != 1 {
		t.Fatalf("got %d sends and %d accepted results", sends.Load(), observations)
	}
}

func TestCatalogFencesCatchupAndReplacement(t *testing.T) {
	provider, recipient := nostr.Generate(), nostr.Generate()
	now := nostr.Now()
	url := "wss://index.example/"
	c, err := NewCatalog([]nostr.PubKey{provider.Public()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.RequireDiscovery()
	old := offering(t, provider, recipient, url, "1", now-1)
	if _, err := c.Observe(t.Context(), old, url, now); err != nil {
		t.Fatal(err)
	}
	want := Selection{System: "x86_64-linux"}
	if len(c.Candidates(now, want, nil)) != 0 {
		t.Fatal("selected before EOSE")
	}
	c.discoveryReady(url, true)
	if got := c.Candidates(now, want, nil); len(got) != 1 || got[0].ID != old.ID {
		t.Fatal("caught-up offering unavailable")
	}
	next := offering(t, provider, recipient, url, "0", now)
	if _, err := c.Observe(t.Context(), next, url, now); err != nil {
		t.Fatal(err)
	}
	ok, err := c.ReserveCurrent(old.ID, now, func() (bool, error) { t.Fatal("stale ad reached reservation"); return true, nil })
	if ok || err != nil || c.Current(old.ID, now) {
		t.Fatal("superseded offering still dispatchable")
	}
}

func TestProviderRotationAndCapacitySelection(t *testing.T) {
	ctx := t.Context()
	now := nostr.Now()
	provider, other, recipient := nostr.Generate(), nostr.Generate(), nostr.Generate()
	cat, err := NewCatalog([]nostr.PubKey{provider.Public(), other.Public()}, []nostr.PubKey{provider.Public()})
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "wss://provider.example/"
	first := offering(t, provider, recipient, endpoint, "2", now-2)
	weaker := offering(t, other, recipient, endpoint, "1", now-1)
	for _, ev := range []nostr.Event{first, weaker} {
		if ok, err := cat.Observe(ctx, ev, endpoint, now); err != nil || !ok {
			t.Fatalf("observe %v %v", ok, err)
		}
	}
	want := Selection{System: "x86_64-linux", Requirements: workflow.Requirements{Resources: map[string]workflow.Constraint{"memory-mib": {"gte": 4096}}}}
	choices := cat.Candidates(now, want, func(key, _ string) uint64 {
		if key == provider.Public().Hex() {
			return 2
		}
		return 0
	})
	if len(choices) != 1 || choices[0].ID != weaker.ID {
		t.Fatal("reservation not accounted for")
	}
	wake := cat.Changed()
	empty := offering(t, provider, recipient, endpoint, "0", now)
	if ok, err := cat.Observe(ctx, empty, endpoint, now); err != nil || !ok {
		t.Fatalf("rotation %v %v", ok, err)
	}
	select {
	case <-wake:
	default:
		t.Fatal("rotation did not wake waiters")
	}
	if ok, err := cat.Observe(ctx, first, endpoint, now); err != nil || ok {
		t.Fatal("replayed advertisement replaced newest")
	}
	want.Secrets = true
	if choices := cat.Candidates(now, want, nil); len(choices) != 0 {
		t.Fatal("unapproved secret provider or stale advertisement selected")
	}
}

func TestNixProviderRestartAndCancellation(t *testing.T) {
	source := "wss://provider.example/"
	a, provider, recipient, coord := allocationFixture(t, source, true)
	var allocation nostr.Event
	if err := json.Unmarshal(a.Raw, &allocation); err != nil {
		t.Fatal(err)
	}
	var sender nostr.PubKey
	for _, tag := range allocation.Tags {
		if wire.Field(tag, 0) == "sender" {
			sender, _ = nostr.PubKeyFromHex(tag[1])
		}
	}
	conversation, err := nip44.GenerateConversationKey(sender, recipient)
	if err != nil {
		t.Fatal(err)
	}
	plaintext, err := nip44.Decrypt(allocation.Content, conversation)
	if err != nil || !strings.Contains(plaintext, `"TOKEN":"fixture-secret"`) || bytes.Contains(a.Raw, []byte("fixture-secret")) {
		t.Fatal("bad secret grant")
	}
	for _, force := range []bool{false, true} {
		ev, err := BuildCancellation(a, a.LatestStart+5, force, func(e *nostr.Event) error { return e.Sign(coord) })
		kind := wire.AllocationCancel
		if force {
			kind = wire.AllocationForce
		}
		if err != nil || ev.Kind != kind || !bytes.Equal([]byte(ev.Content), a.Raw) {
			t.Fatalf("wrong cancellation proof: %v", err)
		}
		rustCheck(t, a, map[string]nostr.Event{"cancellation": ev})
	}
	now := allocation.CreatedAt
	tags := providerTags(t, a, source)
	steps := nostr.Tags{{"started_at", fmt.Sprint(now)}, {"step", "test", "Test", "1", "99", "success", "artifacts-ready"}, {"artifact", "https://blob.example/" + strings.Repeat("a", 64), "report.txt", "report", "test"}}
	live := signed(t, provider, wire.JobProgress, now+1, append(append(slicesOf(tags), steps...), nostr.Tag{"d", a.ID.Hex()}, nostr.Tag{"expiration", fmt.Sprint(now + 1801)}))
	terminal := signed(t, provider, wire.JobResult, a.LatestStart+5, append(append(slicesOf(tags), steps...), nostr.Tag{"conclusion", "failure"}, nostr.Tag{"output", "status", "failed"}))
	rustCheck(t, a, map[string]nostr.Event{"progress": live, "result": terminal})
	v := NewValidator()
	prev, err := v.Validate(t.Context(), a, live, source, now+1, nil)
	if err != nil || !prev.Steps["test"].Ready {
		t.Fatalf("valid readiness rejected: %v", err)
	}
	if _, err := v.Validate(t.Context(), a, terminal, source, a.LatestStart+5, &prev); err != nil {
		t.Fatalf("reconstructed attempt lost late terminal result: %v", err)
	}
	forged := terminal
	if err := forged.Sign(nostr.Generate()); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Validate(t.Context(), a, forged, source, a.LatestStart+5, &prev); err == nil {
		t.Fatal("forged result accepted")
	}
	uncertain := signed(t, provider, wire.JobResult, now+3, append(slicesOf(tags), nostr.Tag{"conclusion", "startup_failure"}))
	if _, err := v.Validate(t.Context(), a, uncertain, source, now+3, &prev); err == nil {
		t.Fatal("startup failure erased evidence of execution")
	}
}

func slicesOf(tags nostr.Tags) nostr.Tags { return append(nostr.Tags{}, tags...) }
