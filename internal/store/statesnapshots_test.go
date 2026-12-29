package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestBridgeStateSnapshotEventsAreRemembered(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if known, err := st.IsBridgeStateSnapshotEvent(ctx, "e1"); err != nil || known {
		t.Fatalf("an unrecorded event is known: %v, %v", known, err)
	}
	for i := 0; i < 2; i++ { // a retried publication records the same event again
		if err := st.RecordBridgeStateSnapshotEvent(ctx, "e1", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if known, err := st.IsBridgeStateSnapshotEvent(ctx, "e1"); err != nil || !known {
		t.Fatalf("a recorded event is not known: %v, %v", known, err)
	}
	if known, _ := st.IsBridgeStateSnapshotEvent(ctx, "e2"); known {
		t.Fatal("another event is known")
	}
}
