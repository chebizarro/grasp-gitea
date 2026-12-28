package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestBridgeStateSnapshotsAreRememberedPerRepository(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().UTC()
	known := func(coordinate, digest string) bool {
		t.Helper()
		ok, err := st.IsBridgeStateSnapshot(ctx, coordinate, digest)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if known("30617:a:repo", "d1") {
		t.Fatal("an unrecorded snapshot is known")
	}
	for i := 0; i < 2; i++ { // recording twice is not an error
		if err := st.RecordBridgeStateSnapshot(ctx, "30617:a:repo", "d1", now); err != nil {
			t.Fatal(err)
		}
	}
	if !known("30617:a:repo", "d1") || known("30617:b:repo", "d1") || known("30617:a:repo", "d2") {
		t.Fatal("a snapshot is known for the wrong repository or digest")
	}
	if err := st.ForgetBridgeStateSnapshot(ctx, "30617:a:repo", "d1"); err != nil || known("30617:a:repo", "d1") {
		t.Fatalf("a forgotten snapshot is still known: %v", err)
	}
	if err := st.RecordBridgeStateSnapshot(ctx, "30617:a:repo", "d1", now); err != nil {
		t.Fatal(err)
	}
	// Only the newest snapshots of a repository are kept.
	for i := 0; i < bridgeStateSnapshotsKept+5; i++ {
		if err := st.RecordBridgeStateSnapshot(ctx, "30617:a:repo", fmt.Sprintf("n%04d", i), now.Add(time.Duration(i+1)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if known("30617:a:repo", "d1") || known("30617:a:repo", "n0004") || !known("30617:a:repo", "n0005") {
		t.Fatal("old snapshots were not pruned to the newest ones")
	}
}
