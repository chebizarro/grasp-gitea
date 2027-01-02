package publisher

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"fiatjaf.com/nostr"
)

// The bridge publishes its own kind 0, signed by its server signer, with the
// configured fields and nothing for the ones left empty.
func TestPublishBridgeProfileSignsAndPublishesKind0(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay := newTestRelay(t)
	svc, err := New(genNsec(t), newTestStore(t), []string{relay.url}, t.TempDir(), discardLogger())
	if err != nil {
		t.Fatal(err)
	}

	published, err := svc.PublishBridgeProfile(ctx, BridgeProfile{
		Name: "Bridge", Picture: "https://example.test/avatar.png", Banner: "https://example.test/banner.png",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !published.VerifySignature() {
		t.Fatal("published profile is not validly signed")
	}

	stored := relay.query(t, nostr.Filter{Kinds: []nostr.Kind{nostr.KindProfileMetadata}, Authors: []nostr.PubKey{svc.bridgePubKeyBytes}})
	if len(stored) != 1 || stored[0].ID != published.ID {
		t.Fatalf("relay holds %d profile events for the bridge key, want the one published", len(stored))
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(stored[0].Content), &fields); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"name": "Bridge", "picture": "https://example.test/avatar.png", "banner": "https://example.test/banner.png"}
	if len(fields) != len(want) {
		t.Fatalf("profile fields = %v, want %v", fields, want)
	}
	for key, value := range want {
		if fields[key] != value {
			t.Fatalf("profile %s = %q, want %q", key, fields[key], value)
		}
	}

	if _, err := svc.PublishBridgeProfile(ctx, BridgeProfile{}); err == nil {
		t.Fatal("an empty profile was published")
	}
}
