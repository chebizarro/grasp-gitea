package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPostgresRepositoryTrustProfile(t *testing.T) {
	dsn := os.Getenv("GRASP_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("GRASP_TEST_POSTGRES_DSN not set")
	}
	for _, mode := range []bool{false, true} {
		schema := fmt.Sprintf("w7_trust_%t_%d", mode, time.Now().UnixNano())
		s, err := OpenPostgresInSchema(dsn, schema)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.DropSchema(ctx, schema); err != nil {
				t.Error(err)
			}
			s.Close()
		})
		if mode {
			if _, err := s.db.Exec(`CREATE TABLE legacy_result (id INTEGER); INSERT INTO legacy_result VALUES (1)`); err != nil {
				t.Fatal(err)
			}
			for _, profile := range []bool{true, false} {
				if err := s.BindRepositoryTrustProfile(t.Context(), profile); err == nil {
					t.Fatal("unmarked shared ledger was classified")
				}
			}
			if _, err := s.db.Exec(`DROP TABLE legacy_result`); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.BindRepositoryTrustProfile(t.Context(), mode); err != nil {
			t.Fatal(err)
		}
		if err := s.BindRepositoryTrustProfile(t.Context(), !mode); err == nil {
			t.Fatal("shared ledger crossed trust modes")
		}
	}
}

func TestRepositoryTrustProfileCannotCrossModes(t *testing.T) {
	for _, mode := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "ledger.sqlite")
		open := func() *SQLiteStore {
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		s := open()
		if err := s.BindRepositoryTrustProfile(t.Context(), mode); err != nil {
			t.Fatal(err)
		}
		s.Close()
		s = open()
		defer s.Close()
		if err := s.BindRepositoryTrustProfile(t.Context(), mode); err != nil {
			t.Fatal(err)
		}
		if err := s.BindRepositoryTrustProfile(t.Context(), !mode); err == nil || !strings.Contains(err.Error(), "fresh storage") {
			t.Fatalf("cross-mode boot: %v", err)
		}
	}
	legacy, err := Open(filepath.Join(t.TempDir(), "old.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	if _, err := legacy.db.Exec(`INSERT INTO processed_events(event_id,pubkey,kind) VALUES ('legacy','outsider',30617)`); err != nil {
		t.Fatal(err)
	}
	if err := legacy.BindRepositoryTrustProfile(t.Context(), true); err == nil || !strings.Contains(err.Error(), "fresh storage") {
		t.Fatalf("unmarked public data: %v", err)
	}
	if err := legacy.BindRepositoryTrustProfile(t.Context(), false); err == nil {
		t.Fatal("public boot adopted unclassified data")
	}
}
