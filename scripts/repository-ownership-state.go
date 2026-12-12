//go:build ignore

// Fixture helper for repository-ownership-e2e.sh. Run only on its disposable
// Compose network; the signing key is public test data.
package main

import (
	"context"
	"log"
	"os"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: ownership-state COMMIT")
	}
	key, err := nostr.SecretKeyFromHex("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		log.Fatal(err)
	}
	const relayURL = "ws://grasp-bridge:3334"
	now := nostr.Now()
	announcement := nostr.Event{
		Kind: nostr.KindRepositoryAnnouncement, CreatedAt: now,
		Tags: nostr.Tags{{"d", "ownership"}, {"name", "Ownership E2E"},
			{"clone", "https://grasp.test/" + nip19.EncodeNpub(key.Public()) + "/ownership.git"}, {"relays", relayURL}},
	}
	state := nostr.Event{
		Kind:      nostr.KindRepositoryState,
		CreatedAt: now,
		Tags:      nostr.Tags{{"d", "ownership"}, {"refs/heads/main", os.Args[1]}, {"HEAD", "ref: refs/heads/main"}},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	relay, err := nostr.RelayConnect(ctx, relayURL, nostr.RelayOptions{})
	if err != nil {
		log.Fatal(err)
	}
	defer relay.Close()
	for _, event := range []nostr.Event{announcement, state} {
		if err := event.Sign(key); err != nil {
			log.Fatal(err)
		}
		if err := relay.Publish(ctx, event); err != nil {
			log.Fatalf("fixture kind %d was not accepted: %v", event.Kind, err)
		}
	}
}
