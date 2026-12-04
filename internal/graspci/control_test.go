package graspci

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/sharegap/grasp-gitea/internal/store"
)

func TestCIServiceControlOrdering(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(filepath.Join(t.TempDir(), "ci.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	h, err := db.ParityCILedger("coordinator")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []store.ParityCIControl{
		{EventID: "c", Kind: 9843, Author: "operator", CreatedAt: 5},
		{EventID: "a", Kind: 9844, Author: "maintainer", CreatedAt: 5},
		{EventID: "b", Kind: 9843, Author: "maintainer", CreatedAt: 5},
		{EventID: "d", Kind: 9843, Author: "operator", CreatedAt: 4},
	} {
		c.Coordinate = "repo"
		c.RawEvent = []byte(c.EventID)
		if added, err := h.AppendStandingControl(ctx, c); err != nil || !added {
			t.Fatalf("append: %t %v", added, err)
		}
		if added, err := h.AppendStandingControl(ctx, c); err != nil || added {
			t.Fatalf("duplicate append: %t %v", added, err)
		}
	}
	requesters := map[string]bool{"operator": true, "maintainer": true}
	if _, ok, err := StandingRequest(ctx, h, "repo", map[string]bool{"maintainer": true}, requesters); err != nil || ok {
		t.Fatalf("current maintainer stop must close all older requests: %t %v", ok, err)
	}
	if c, ok, err := StandingRequest(ctx, h, "repo", nil, requesters); err != nil || !ok || c.EventID != "c" {
		t.Fatalf("removed maintainer stop must be author-local: %+v %t %v", c, ok, err)
	}
}
