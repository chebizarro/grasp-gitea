package repolifecycle

import (
	"strings"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

func TestRequestRetentionDeadlines(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	service, err := New("wss://relay.example/path", false, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	assert := func(used bool, serveDays, totalDays int) {
		t.Helper()
		serve, gate := service.Deadlines(used)
		if serve != now.Add(time.Duration(serveDays)*24*time.Hour).UnixMilli() || gate != now.Add(time.Duration(totalDays)*24*time.Hour).UnixMilli() {
			t.Fatalf("used=%v: incorrect deadlines: %d, %d", used, serve, gate)
		}
	}
	assert(false, 30, 210)
	now = now.Add(199 * 24 * time.Hour)
	assert(true, 270, 360)
}

func TestExactKnownTargetSelection(t *testing.T) {
	own, _ := nostr.PubKeyFromHex(strings.Repeat("ab", 32))
	foreign, _ := nostr.PubKeyFromHex(strings.Repeat("12", 32))
	var requestID, oldID, newerID, otherID, unrelated nostr.ID
	requestID[0], oldID[0], newerID[0], otherID[0], unrelated[0] = 1, 2, 3, 4, 5
	request := nostr.Event{ID: requestID, Kind: KindDeletion, PubKey: own, CreatedAt: 100}
	req := Request{Local: true, Addresses: []string{"39844:" + own.Hex() + ":repo"}}
	known := []nostr.Event{
		{ID: oldID, Kind: 39844, PubKey: own, CreatedAt: 100, Tags: nostr.Tags{{"d", "repo"}}},
		{ID: newerID, Kind: 39844, PubKey: own, CreatedAt: 101, Tags: nostr.Tags{{"d", "repo"}}},
		{ID: otherID, Kind: 39844, PubKey: foreign, CreatedAt: 100, Tags: nostr.Tags{{"d", "repo"}}},
		{ID: unrelated, Kind: 39844, PubKey: own, CreatedAt: 100, Tags: nostr.Tags{{"d", "other"}}},
	}
	if got, err := req.SelectTargets(request, known); err != nil || len(got) != 1 || got[0] != oldID {
		t.Fatalf("address target selection: %v, %v", got, err)
	}
	req.IDs = []nostr.ID{otherID}
	if got, err := req.SelectTargets(request, known); err != ErrForeignTarget || len(got) != 0 {
		t.Fatalf("foreign target selection: %v, %v", got, err)
	}
	req.IDs = []nostr.ID{newerID}
	if got, err := req.SelectTargets(request, known); err != nil || len(got) != 2 || got[1] != newerID {
		t.Fatalf("ID target selection: %v, %v", got, err)
	}
}

func TestRequestScope(t *testing.T) {
	own := strings.Repeat("ab", 32)
	foreign := strings.Repeat("12", 32)
	pk, err := nostr.PubKeyFromHex(own)
	if err != nil {
		t.Fatal(err)
	}
	service, err := New("wss://relay.example/nostr", false, nil)
	if err != nil {
		t.Fatal(err)
	}
	deletion := nostr.Event{Kind: KindDeletion, PubKey: pk, Tags: nostr.Tags{
		{"e", foreign}, {"e", foreign}, {"E", own},
		{"a", "39844:" + own + ":30617:" + foreign + ":repo"},
		{"a", "30617:" + foreign + ":repo"}, {"a", "1:" + own + ":"},
	}}
	req, err := service.Parse(deletion)
	if err != nil || !req.Enforce || len(req.IDs) != 1 || req.IDs[0].Hex() != foreign || len(req.Addresses) != 1 || req.Addresses[0] != deletion.Tags[3][1] {
		t.Fatalf("unexpected deletion: %+v, %v", req, err)
	}
	for _, tc := range []struct {
		name  string
		tags  nostr.Tags
		local bool
		valid bool
	}{
		{"other path", nostr.Tags{{"relay", "wss://relay.example/nostr-other"}}, false, true},
		{"other port", nostr.Tags{{"relay", "wss://relay.example:444/nostr"}}, false, true},
		{"other relay", nostr.Tags{{"relay", "wss://other.example/nostr"}}, false, true},
		{"this relay", nostr.Tags{{"relay", "wss://relay.example/nostr"}}, true, true},
		{"default port", nostr.Tags{{"relay", "wss://RELAY.example:443/nostr"}}, true, true},
		{"global", nostr.Tags{{"relay", "wss://other.example"}, {"relay", "ALL_RELAYS"}}, true, true},
		{"invalid", nostr.Tags{{"relay", "all_relays"}}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := nostr.Event{Kind: KindVanish, PubKey: pk, Tags: tc.tags}
			req, err := service.Parse(ev)
			if (err == nil) != tc.valid || req.Local != tc.local || req.Enforce != tc.local {
				t.Fatalf("unexpected vanish: %+v, %v", req, err)
			}
			if tc.local {
				archive, err := New("wss://relay.example/nostr", true, nil)
				if err != nil {
					t.Fatal(err)
				}
				req, err := archive.Parse(ev)
				if err != nil || !req.Local || req.Enforce {
					t.Fatalf("unexpected disrespector scope: %+v, %v", req, err)
				}
			}
		})
	}
}
