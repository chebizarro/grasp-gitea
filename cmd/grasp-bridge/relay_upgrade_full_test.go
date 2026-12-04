//go:build full

package main

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/eventstore/lmdb"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/config"
	"github.com/sharegap/grasp-gitea/internal/provisioner"
	"github.com/sharegap/grasp-gitea/internal/store"
)

func seedLegacyPublicStorage(t *testing.T) (config.Config, *store.SQLiteStore, nostr.Event) {
	t.Helper()
	root := t.TempDir()
	cfg := config.Config{DBPath: filepath.Join(root, "legacy.sqlite"), EmbeddedRelayDB: filepath.Join(root, "lmdb"), EmbeddedRelay: true, GiteaRepositoriesDir: root}
	// Store.Open uses the same schema as main; the marker is created only by
	// startup, not schema initialization. Seed through the original store APIs.
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ev := nostr.Event{Kind: nostr.KindRepositoryAnnouncement, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"d", "retained"}}}
	if err := ev.Sign(nostr.Generate()); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMapping(t.Context(), store.Mapping{Npub: nip19.EncodeNpub(ev.PubKey), Pubkey: ev.PubKey.Hex(), RepoID: "retained", Owner: "org", RepoName: "retained"}); err != nil {
		t.Fatal(err)
	}
	db := &lmdb.LMDBBackend{Path: cfg.EmbeddedRelayDB}
	if err := db.Init(); err != nil {
		t.Fatal(err)
	}
	_, err = db.ReplaceEvent(ev)
	db.Close()
	if err != nil {
		t.Fatalf("seed legacy event: %v", err)
	}
	return cfg, st, ev
}

func TestPublicUpgradeAdoptsLegacyRowsAndEvents(t *testing.T) {
	cfg, st, ev := seedLegacyPublicStorage(t)
	if err := validateParityBoot(&cfg); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provision := provisioner.New(cfg, st, nil, nil, nil, nil, nil, logger)
	_, handler, stop, admission, err := startEmbeddedRelay(t.Context(), cfg, nil, logger, provision)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stop(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	if handler == nil {
		t.Fatal("relay did not start")
	}
	if _, err := st.GetMapping(t.Context(), nip19.EncodeNpub(ev.PubKey), "retained"); err != nil {
		t.Fatal(err)
	}
	found := false
	for got := range admission.Query(t.Context(), nostr.Filter{IDs: []nostr.ID{ev.ID}}, 1) {
		found = got.ID == ev.ID
	}
	if !found {
		t.Fatal("legacy event disappeared during public startup")
	}
	marker, err := os.ReadFile(filepath.Join(cfg.EmbeddedRelayDB, "grasp-trust-profile"))
	if err != nil || string(marker) != "public\n" {
		t.Fatalf("LMDB marker: %q %v", marker, err)
	}
	raw, err := sql.Open("sqlite3", cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var mark string
	if err := raw.QueryRow(`SELECT profile FROM repository_trust_profile WHERE singleton=1`).Scan(&mark); err != nil || mark != "public" {
		t.Fatalf("SQLite marker: %q %v", mark, err)
	}
}

func TestPrivateStartupRefusesUnmarkedLegacyRowsAndEvents(t *testing.T) {
	legacy, st, ev := seedLegacyPublicStorage(t)
	keyPath := filepath.Join(legacy.GiteaRepositoriesDir, "service.key")
	if err := os.WriteFile(keyPath, []byte(nip19.EncodeNsec(nostr.Generate())), 0600); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"EMBEDDED_RELAY": "true", "GRASP02_ENABLED": "true", "GRASP08_ENABLED": "true", "GRASP06_ENABLED": "false", "GRASP_PRIVATE_MEMBERS": ev.PubKey.Hex(), "GRASP_PRIVATE_PUBLIC_ORIGIN": "https://private.example", "GRASP_SERVICE_SIGNER_FILE": keyPath, "GITEA_ADMIN_TOKEN": "fixture", "CLONE_PREFIX": "https://private.example", "DB_PATH": legacy.DBPath, "EMBEDDED_RELAY_DB": legacy.EmbeddedRelayDB, "GITEA_REPOSITORIES_PATH": legacy.GiteaRepositoriesDir} {
		t.Setenv(k, v)
	}
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	provision := provisioner.New(cfg, st, nil, nil, nil, nil, nil, logger)
	for _, which := range []string{"relay", "repository"} {
		t.Run(which, func(t *testing.T) {
			if which == "repository" {
				cfg.EmbeddedRelayDB = filepath.Join(t.TempDir(), "empty")
			}
			_, handler, stop, _, err := startEmbeddedRelay(t.Context(), cfg, nil, logger, provision, &profileRegistry{})
			if stop != nil {
				defer stop(context.Background())
			}
			if handler != nil || err == nil || !strings.Contains(err.Error(), "unmarked "+which+" storage") || !strings.Contains(err.Error(), "fresh storage") {
				t.Fatalf("private startup: %v", err)
			}
		})
	}
}
