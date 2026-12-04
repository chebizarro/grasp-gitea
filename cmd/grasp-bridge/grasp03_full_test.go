//go:build full

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/khatru"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

func TestGRASP03NIP11AndAdmissionGate(t *testing.T) {
	dir := t.TempDir()
	service := nostr.Generate()
	path := filepath.Join(dir, "service.nsec")
	if err := os.WriteFile(path, []byte(nip19.EncodeNsec(service)), 0600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"GRASP_SERVICE_SIGNER_FILE": path, "GRASP02_ENABLED": "true", "GRASP03_ENABLED": "true",
		"EMBEDDED_RELAY": "true", "DB_PATH": filepath.Join(dir, "repo.sqlite"),
		"RELAY_URLS": "wss://relay.example/", "GITEA_ADMIN_TOKEN": "fixture", "CLONE_PREFIX": "https://git.example",
		"GRASP_CONFIG_PATH": filepath.Join(dir, "absent.json"), "BRIDGE_NSEC": "", "POSTGRES_DSN": "",
	} {
		t.Setenv(key, value)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	registry := &profileRegistry{}
	for _, tc := range []struct{ enable, base, ready, advertised bool }{
		{false, true, true, false}, {true, false, true, false}, {true, true, false, false}, {true, true, true, true},
	} {
		cfg.GRASP03Enabled = tc.enable
		registry.relayReady(tc.base, tc.base)
		registry.git.Store(tc.base)
		registry.mailbox.Store(tc.ready)
		rec := httptest.NewRecorder()
		writeGRASPNIP11(rec, khatru.NewRelay(), cfg, nil, registry)
		var doc struct {
			Profiles []string `json:"supported_grasps"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil || slices.Contains(doc.Profiles, "GRASP-03") != tc.advertised {
			t.Fatalf("GRASP-03 readiness %+v: %s (err=%v)", tc, rec.Body, err)
		}
	}
	for _, enabled := range []bool{false, true} {
		cfg.GRASP03Enabled = enabled
		rules := repoadmission.Rules{Config: cfg.ParityConfig}
		for _, kind := range []nostr.Kind{repoadmission.KindMailboxProfile, repoadmission.KindMailboxRelays} {
			ev := nostr.Event{Kind: kind, CreatedAt: 100}
			if err := ev.Sign(service); err != nil {
				t.Fatal(err)
			}
			if _, err := rules.Evaluate(t.Context(), repoadmission.Input{Event: ev}); (err == nil) != enabled {
				t.Fatalf("service kind %d GRASP03_ENABLED=%t: %v", kind, enabled, err)
			}
		}
	}
}
