package store

import (
	"path/filepath"
	"slices"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestRelayFrontierPersistsByPeerAndFilter(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "frontiers.sqlite")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	until := nostr.Timestamp(300)
	f := relay.Frontier{Since: 400, Until: &until, BoundaryIDs: []nostr.ID{{1}, {2}}}
	if err = db.SaveRelayFrontier(ctx, "wss://peer.example/", "filter-A", f); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	got, err := db.LoadRelayFrontier(ctx, "wss://peer.example/", "filter-A")
	if err != nil || got.Since != 400 || got.Until == nil || *got.Until != 300 || got.HistoryComplete || !slices.Equal(got.BoundaryIDs, f.BoundaryIDs) {
		t.Fatalf("loaded %+v: %v", got, err)
	}
	got, err = db.LoadRelayFrontier(ctx, "wss://peer.example/", "filter-B")
	if err != nil || got.Since != 0 || got.Until != nil || got.HistoryComplete {
		t.Fatalf("new filter inherited old frontier: %+v / %v", got, err)
	}
}
