package graspci

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIRelayWrongIDAndNegativeOKParkWithoutAck(t *testing.T) {
	ctx := t.Context()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	key := nostr.Generate()
	ledger, err := db.ParityCILedger(key.Public().Hex())
	if err != nil {
		t.Fatal(err)
	}
	ev := nostr.Event{Kind: 9842, CreatedAt: nostr.Now(), Tags: nostr.Tags{}}
	if err := ev.Sign(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		if _, _, err := conn.Read(r.Context()); err != nil {
			return
		}
		wrong := strings.Repeat("a", 64)
		if wrong == ev.ID.Hex() {
			wrong = strings.Repeat("b", 64)
		}
		wrongACK, _ := json.Marshal([]any{"OK", wrong, true, ""})
		if err := conn.Write(r.Context(), websocket.MessageText, wrongACK); err != nil {
			return
		}
		ack, _ := json.Marshal([]any{"OK", ev.ID.Hex(), false, "blocked: arbitrary remote detail"})
		if err := conn.Write(r.Context(), websocket.MessageText, ack); err != nil {
			return
		}
		_, _, _ = conn.Read(r.Context())
	}))
	defer server.Close()
	endpoint := "ws" + strings.TrimPrefix(server.URL, "http")
	client, err := relay.NewClientForEndpoint(endpoint, http.DefaultTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.QueueRelayPublications(ctx, []store.ParityCIPublish{{EventID: ev.ID.Hex(), Destination: endpoint, Payload: raw}}); err != nil {
		t.Fatal(err)
	}
	items, err := ledger.DueRelayDeliveries(ctx, 2)
	if err != nil || len(items) != 1 {
		t.Fatalf("due %d %v", len(items), err)
	}
	if err := deliverRelayBatch(ctx, ledger, client, items); err != nil {
		t.Fatal(err)
	}
	if _, due, err := ledger.NextRelayDelivery(ctx); err != nil || due {
		t.Fatalf("terminal rejection still scheduled %t %v", due, err)
	}
	if changed, err := ledger.AckRelayDelivery(ctx, items[0]); err != nil || !changed {
		t.Fatalf("park recorded a false ACK %t %v", changed, err)
	}
}
