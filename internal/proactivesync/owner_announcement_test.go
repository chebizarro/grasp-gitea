package proactivesync

import (
	"context"
	"encoding/json"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"

	"github.com/sharegap/grasp-gitea/internal/store"
)

// The owner's announcement stored at provisioning is not the last word: a
// later one on a relay the stored one names is the current roster.
func TestOwnerAnnouncementIsTheNewestTheRelayHolds(t *testing.T) {
	ownerPriv, strangerPriv := nostr.Generate().Hex(), nostr.Generate().Hex()
	ownerPub, err := derivePubHex(ownerPriv)
	if err != nil {
		t.Fatal(err)
	}
	bridge := nostr.Generate().Public().Hex()
	announce := func(priv string, at nostr.Timestamp, relay string, extra ...nostr.Tag) nostr.Event {
		pub, _ := derivePubHex(priv)
		ev := nostr.Event{PubKey: nostr.MustPubKeyFromHex(pub), CreatedAt: at, Kind: nostr.KindRepositoryAnnouncement,
			Tags: append(nostr.Tags{{"d", "widget"}, {"relays", relay}}, extra...)}
		if err := ev.Sign(mustSK(priv)); err != nil {
			t.Fatal(err)
		}
		return ev
	}
	relay, url, _ := newValidationRelay(t, nil)
	stored := announce(ownerPriv, 1000, url)
	current := announce(ownerPriv, 2000, url, nostr.Tag{"maintainers", ownerPub, bridge})
	// A newer announcement of the same name by someone else is not the owner's.
	relay.events = append(relay.events, stored, current, announce(strangerPriv, 3000, url, nostr.Tag{"maintainers", bridge}))

	raw, _ := json.Marshal(stored)
	mapping := store.Mapping{Npub: nip19.EncodeNpub(nostr.MustPubKeyFromHex(ownerPub)), RepoID: "widget", Pubkey: ownerPub,
		AnnouncementEventJSON: string(raw)}
	svc := New(t.TempDir(), &stubResolver{}, testLogger())

	got, err := svc.OwnerAnnouncement(context.Background(), mapping)
	if err != nil || got == nil {
		t.Fatalf("owner announcement = %v, %v", got, err)
	}
	if got.ID != current.ID {
		t.Fatalf("got the announcement of %d by %s, want the owner's of 2000", got.CreatedAt, got.PubKey.Hex()[:8])
	}

	// With the relay away the stored one still answers.
	relay.events = nil
	got, err = svc.OwnerAnnouncement(context.Background(), mapping)
	if err != nil || got == nil || got.ID != stored.ID {
		t.Fatalf("without the relay's copy: %v, %v", got, err)
	}
}
