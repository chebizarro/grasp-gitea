package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelayTrustProfileRejectsUnmarkedAndOppositeData(t *testing.T) {
	old := t.TempDir()
	if err := os.WriteFile(filepath.Join(old, "data.mdb"), []byte("legacy LMDB bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(old, true); err == nil || !strings.Contains(err.Error(), "fresh storage") {
		t.Fatalf("legacy relay reuse: %v", err)
	}
	if err := bindRelayTrust(old, false); err == nil {
		t.Fatal("public boot adopted unclassified data")
	}
	public := t.TempDir()
	if err := bindRelayTrust(public, false); err != nil {
		t.Fatal(err)
	}
	if err := bindRelayTrust(public, true); err == nil {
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
