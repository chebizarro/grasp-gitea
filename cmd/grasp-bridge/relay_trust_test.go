package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRelayTrustConcurrentStarters(t *testing.T) {
	for _, private := range []bool{false, true} {
		dir := t.TempDir()
		start := make(chan struct{})
		errs := make(chan error, 16)
		var wg sync.WaitGroup
		for range cap(errs) {
			wg.Go(func() { <-start; errs <- bindRelayTrust(dir, private) })
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := bindRelayTrust(dir, !private); err == nil {
			t.Fatal("opposite profile overwrote marker")
		}
	}
}

func TestRelayTrustConcurrentOppositeModes(t *testing.T) {
	dir := t.TempDir()
	start := make(chan struct{})
	result := make(chan error, 2)
	for _, private := range []bool{false, true} {
		go func() { <-start; result <- bindRelayTrust(dir, private) }()
	}
	close(start)
	first, second := <-result, <-result
	if (first == nil) == (second == nil) {
		t.Fatalf("expected one winner, got %v and %v", first, second)
	}
	if first != nil {
		second = first
	}
	if !strings.Contains(second.Error(), "fresh storage") {
		t.Fatalf("the other startup did not see a complete marker: %v", second)
	}
}

func TestRelayTrustDoesNotIgnoreMarkerLikeLegacyFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".grasp-trust-profile-backup"), []byte("old bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(dir, true); err == nil || !strings.Contains(err.Error(), "fresh storage") {
		t.Fatalf("private boot accepted a nonempty unmarked directory: %v", err)
	}
	if err := bindRelayTrust(dir, false); err != nil {
		t.Fatal(err)
	}
}

func TestRelayTrustProfileRejectsUnmarkedAndOppositeData(t *testing.T) {
	old := t.TempDir()
	if err := os.WriteFile(filepath.Join(old, "data.mdb"), []byte("legacy LMDB bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(old, true); err == nil || !strings.Contains(err.Error(), "fresh storage") {
		t.Fatalf("legacy relay reuse: %v", err)
	}
	if err := bindRelayTrust(old, false); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(old, "grasp-trust-profile")); err != nil || string(got) != "public\n" {
		t.Fatalf("legacy marker: %q %v", got, err)
	}
	if err := bindRelayTrust(old, true); err == nil {
		t.Fatal("public marker accepted in private mode")
	}
	dir := t.TempDir()
	if err := bindRelayTrust(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(dir, true); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(dir, false); err == nil {
		t.Fatal("private marker accepted in public mode")
	}
}
