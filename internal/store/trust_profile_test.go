package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
		if !mode {
			if _, err := s.db.Exec(`INSERT INTO auth_challenges(nonce,url,method,redirect_uri,created_at,expires_at,consumed) VALUES ('legacy','https://example.com','GET','','1','2',0)`); err != nil {
				t.Fatal(err)
			}
			if err := s.BindRepositoryTrustProfile(t.Context(), true); err == nil || !strings.Contains(err.Error(), "fresh storage") {
				t.Fatalf("private shared auth upgrade: %v", err)
			}
		}
		assertConcurrentTrustBind(t, s.BindRepositoryTrustProfile, mode)
		if !mode {
			var have string
			if err := s.db.QueryRow(`SELECT profile FROM repository_trust_profile WHERE singleton=1`).Scan(&have); err != nil || have != "public" {
				t.Fatalf("shared marker: %q %v", have, err)
			}
			if err := s.db.QueryRow(`SELECT nonce FROM auth_challenges WHERE nonce='legacy'`).Scan(&have); err != nil || have != "legacy" {
				t.Fatalf("existing auth data lost: %q %v", have, err)
			}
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
	assertConcurrentTrustBind(t, legacy.BindRepositoryTrustProfile, false)
	var have string
	if err := legacy.db.QueryRow(`SELECT profile FROM repository_trust_profile WHERE singleton=1`).Scan(&have); err != nil || have != "public" {
		t.Fatalf("legacy marker: %q %v", have, err)
	}
}

func assertConcurrentTrustBind(t *testing.T, bind func(context.Context, bool) error, mode bool) {
	t.Helper()
	start := make(chan struct{})
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for range cap(errs) {
		wg.Go(func() { <-start; errs <- bind(t.Context(), mode) })
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
