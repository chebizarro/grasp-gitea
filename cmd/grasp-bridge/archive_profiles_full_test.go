//go:build full

package main

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"fiatjaf.com/nostr/khatru"
	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestGRASP05NIP11RequiresWiringAndGRASP02Readiness(t *testing.T) {
	r := &profileRegistry{}
	for mask := 0; mask < 64; mask++ {
		r.relayReady(mask&1 != 0, mask&2 != 0)
		r.git.Store(mask&4 != 0)
		r.archive.Store(mask&16 != 0)
		cfg := config.Config{ArchiveMode: mask&32 != 0, ParityConfig: config.ParityConfig{GRASP02Enabled: mask&8 != 0, GRASP05Enabled: mask&16 != 0}}
		w := httptest.NewRecorder()
		writeGRASPNIP11(w, khatru.NewRelay(), cfg, nil, r)
		var doc struct {
			Profiles []string `json:"supported_grasps"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		want := mask&31 == 31
		if slices.Contains(doc.Profiles, "GRASP-05") != want {
			t.Fatalf("configuration/readiness mask %d advertised %v, want archive=%v", mask, doc.Profiles, want)
		}
	}
}
