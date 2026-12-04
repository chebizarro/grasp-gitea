//go:build full

package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"encoding/json"
	"github.com/sharegap/grasp-gitea/internal/proactivesync"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
	"github.com/sharegap/grasp-gitea/internal/store"
	"net/http/httptest"
	"slices"
	"testing"

	"fiatjaf.com/nostr/khatru"
	"github.com/sharegap/grasp-gitea/internal/config"
)

func TestGRASP02NIP11UsesHydratorReadiness(t *testing.T) {
	for _, writable := range []bool{false, true} {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		db, err := store.Open(filepath.Join(dir, "test.sqlite"))
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		repoRoot := filepath.Join(dir, "git")
		if writable {
			if err := os.Mkdir(repoRoot, 0700); err != nil {
				t.Fatal(err)
			}
		}
		a := repoadmission.New(db, nil, nil, nil)
		h := proactivesync.NewHydrator(proactivesync.New(repoRoot, nil, nil), a, db, time.Hour)
		registry := &profileRegistry{}
		registry.relayReady(true, true)
		reports := make(chan bool, 4)
		h.SetReady(func(ok bool) { registry.git.Store(ok); reports <- ok })
		done := make(chan error, 1)
		go func() { done <- h.Run(ctx) }()
		func() {
			defer func() { cancel(); <-done; db.Close() }()
			select {
			case ready := <-reports:
				if ready != writable {
					t.Fatalf("Git ready=%v, writable=%v", ready, writable)
				}
			case <-ctx.Done():
				t.Fatal("no real worker readiness")
			}
			rec := httptest.NewRecorder()
			writeGRASPNIP11(rec, khatru.NewRelay(), config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: true}}, nil, registry)
			var doc struct {
				Profiles []string `json:"supported_grasps"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(doc.Profiles, "GRASP-02") != writable {
				t.Fatalf("writable=%v advertised %v", writable, doc.Profiles)
			}
		}()
	}
}

func TestGRASP02NIP11Readiness(t *testing.T) {
	r := &profileRegistry{}
	relay := khatru.NewRelay()
	for mask := 0; mask < 16; mask++ {
		enabled := mask&8 != 0
		r.relayReady(mask&1 != 0, mask&2 != 0)
		r.git.Store(mask&4 != 0)
		rec := httptest.NewRecorder()
		writeGRASPNIP11(rec, relay, config.Config{ParityConfig: config.ParityConfig{GRASP02Enabled: enabled}}, nil, r)
		var doc struct {
			Profiles []string `json:"supported_grasps"`
			NIPs     []int    `json:"supported_nips"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		want := []string{"GRASP-01"}
		if mask == 15 {
			want = append(want, "GRASP-02")
		}
		if !slices.Equal(doc.Profiles, want) || slices.Contains(doc.NIPs, 77) {
			t.Fatalf("mask %d: unexpected NIP-11 %s", mask, rec.Body.String())
		}
	}
}
