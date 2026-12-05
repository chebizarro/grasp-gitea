//go:build full

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
)

// NEG-OPEN snapshots visible IDs; REQ must still consult the admission
// ledger and expiry for an ID learned from an older snapshot.
// The khatru variants document the pinned library's own NIP-77 behaviour;
// production never enables it. The served variants run the same checks on
// the path the embedded relay actually serves (negserver behind the splice).
func TestKhatruNegentropyVisibilitySnapshot(t *testing.T) {
	testKhatruNegentropyVisibilitySnapshot(t, false, false)
}

func TestLifecycleNegentropyVisibilitySnapshot(t *testing.T) {
	testKhatruNegentropyVisibilitySnapshot(t, true, false)
}

func TestServedNegentropyVisibilitySnapshot(t *testing.T) {
	testKhatruNegentropyVisibilitySnapshot(t, false, true)
}

func TestServedLifecycleNegentropyVisibilitySnapshot(t *testing.T) {
	testKhatruNegentropyVisibilitySnapshot(t, true, true)
}

func testKhatruNegentropyVisibilitySnapshot(t *testing.T, lifecycle, served bool) {
	var now atomic.Int64
	now.Store(100)
	event := nostr.Event{Kind: 39842, CreatedAt: 99, Tags: nostr.Tags{{"d", "probe"}, {"expiration", "101"}}}
	if err := event.Sign([32]byte{31: 1}); err != nil {
		t.Fatal(err)
	}
	r := khatru.NewRelay()
	r.Negentropy = !served
	raw := &lmdb.LMDBBackend{Path: filepath.Join(t.TempDir(), "lmdb")}
	if err := raw.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(raw.Close)
	ledger := embeddedPolicyStore(t)
	clock := func() time.Time { return time.Unix(now.Load(), 0) }
	options := []repoadmission.Option{repoadmission.WithClock(clock)}
	if lifecycle {
		life, err := repolifecycle.New("wss://relay.example", false, clock)
		if err != nil {
			t.Fatal(err)
		}
		options = append(options, repoadmission.WithLifecycle(life, 90*24*time.Hour))
	}
	admission := repoadmission.New(ledger, raw, func(context.Context, repoadmission.Input) (repoadmission.Decision, error) {
		return repoadmission.Decision{}, nil
	}, nil, options...)
	drain := wireEmbeddedAdmission(context.Background(), r, admission, "")
	var handler http.Handler = r
	if served {
		registry := &profileRegistry{}
		if err := serveEmbeddedNegentropy(registry, r, nil, negserver.DefaultLimits(), embeddedNegentropySnapshot(context.Background(), drain, admission), func(r *http.Request) string { return r.RemoteAddr }, nil); err != nil {
			t.Fatal(err)
		}
		handler = drain.wrap(graspNIP11Handler(r, config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}}, nil, registry))
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	exchange := func(frame ...any) string {
		t.Helper()
		if err := wsjson.Write(ctx, conn, frame); err != nil {
			t.Fatal(err)
		}
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	id := event.ID.Hex()
	if got := exchange("EVENT", event); !strings.HasPrefix(got, `["OK","`+id+`",true,`) {
		t.Fatalf("event was not committed: %s", got)
	}
	filter := map[string]any{"ids": []string{id}}
	empty := vector.New()
	empty.Seal()
	message := negentropy.New(empty, 0, false, false).Start()
	if got := exchange("NEG-OPEN", "old", filter, message); !strings.HasPrefix(got, `["NEG-MSG","old",`) || !strings.Contains(got, id) {
		t.Fatalf("visible ID missing at NEG-OPEN: %s", got)
	}

	if lifecycle {
		request := nostr.Event{Kind: 5, CreatedAt: 100, Tags: nostr.Tags{{"e", id}}}
		if err := request.Sign([32]byte{31: 1}); err != nil {
			t.Fatal(err)
		}
		if got := exchange("EVENT", request); !strings.HasPrefix(got, `["OK","`+request.ID.Hex()+`",true,`) {
			t.Fatalf("delete request failed: %s", got)
		}
	} else {
		now.Store(101)
	}
	if got := exchange("COUNT", "count", filter); got != `["COUNT","count",{"count":0}]` {
		t.Fatalf("COUNT did not exclude the expired event: %s", got)
	}
	if got := exchange("NEG-OPEN", "fresh", filter, message); !strings.HasPrefix(got, `["NEG-MSG","fresh",`) || strings.Contains(got, id) {
		t.Fatalf("fresh NEG-OPEN did not exclude the expired ID: %s", got)
	}
	if got := exchange("NEG-MSG", "old", message); !strings.HasPrefix(got, `["NEG-MSG","old",`) || !strings.Contains(got, id) {
		t.Fatalf("the session no longer returns the ID from its NEG-OPEN snapshot: %s", got)
	}
	if got := exchange("REQ", "req", filter); got != `["EOSE","req"]` {
		t.Fatalf("REQ for a stale ID should return only EOSE: %s", got)
	}
}
