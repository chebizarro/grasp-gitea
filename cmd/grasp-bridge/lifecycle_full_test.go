//go:build full

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket/wsjson"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestEmbeddedLifecycleNIP11AndWireScope(t *testing.T) {
	for _, tc := range []struct {
		name                string
		enabled, disrespect bool
	}{{"off", false, false}, {"enforcing", true, false}, {"disrespector", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			dir := t.TempDir()
			cfg := config.Config{DBPath: filepath.Join(dir, "store.db"), EmbeddedRelayDB: filepath.Join(dir, "relay"), GiteaRepositoriesDir: dir, EmbeddedRelay: true, FullProxyEnabled: true, GraspRelayURL: "wss://relay.example", ParityConfig: config.ParityConfig{GRASP02Enabled: true, GRASPLifecycleEnabled: tc.enabled, GRASPDeletionDisrespector: tc.disrespect, GRASPHoldingRetention: 90 * 24 * time.Hour}}
			st, err := store.Open(cfg.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			server, stop := startReviewRelay(t, cfg, st)
			defer func() { _ = stop(context.Background()) }()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Accept", "application/nostr+json")
			res, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				NIPs []any `json:"supported_nips"`
			}
			err = json.NewDecoder(res.Body).Decode(&doc)
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			for _, nip := range []float64{9, 62} {
				if got := slices.Contains(doc.NIPs, any(nip)); got != (tc.enabled && !tc.disrespect) {
					t.Fatalf("NIP %v advertised=%v (%v)", nip, got, doc.NIPs)
				}
			}
			conn := reviewWS(t, ctx, server)
			author := nostr.SecretKey{31: 7}
			publish := func(ev nostr.Event, want bool) {
				t.Helper()
				if err := ev.Sign(author); err != nil {
					t.Fatal(err)
				}
				if err := wsjson.Write(ctx, conn, []any{"EVENT", ev}); err != nil {
					t.Fatal(err)
				}
				var ok []any
				if err := wsjson.Read(ctx, conn, &ok); err != nil {
					t.Fatal(err)
				}
				if len(ok) != 4 || ok[0] != "OK" || ok[1] != ev.ID.Hex() || ok[2] != want {
					t.Fatalf("unexpected publish reply: %v", ok)
				}
			}
			publish(nostr.Event{Kind: 62, CreatedAt: 10, Tags: nostr.Tags{{"relay", "wss://other.example"}}}, tc.enabled)
			publish(nostr.Event{Kind: 5, CreatedAt: 11, Tags: nostr.Tags{{"e", "0000000000000000000000000000000000000000000000000000000000000001"}}}, tc.enabled)
			publish(nostr.Event{Kind: 62, CreatedAt: 12, Tags: nostr.Tags{{"relay", "ALL_RELAYS"}}}, tc.enabled)
			publish(nostr.Event{Kind: 10317, CreatedAt: 13}, !tc.enabled || tc.disrespect)
		})
	}
}
