// ngit-fixture signs scripted NIP-C1 results on the disposable bridge relay.
// It runs no Nix workload and provides no hardware isolation.
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func signer(path string) nostr.SecretKey {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	kind, key, err := nip19.Decode(strings.TrimSpace(string(data)))
	if err != nil || kind != "nsec" {
		log.Fatal("invalid fixture key")
	}
	return key.(nostr.SecretKey)
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "pubkey" {
		fmt.Println(signer(os.Args[2]).Public().Hex())
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "event-id" {
		kind, val, err := nip19.Decode(os.Args[2])
		if err != nil || kind != "nevent" {
			log.Fatal("invalid fixture event pointer")
		}
		fmt.Println(val.(nostr.EventPointer).ID.Hex())
		return
	}
	if len(os.Args) != 5 || os.Args[1] != "serve" {
		log.Fatal("usage: ngit-fixture pubkey KEY | event-id NEVENT | serve PORT PROVIDER_KEY COORDINATOR_KEY")
	}
	inbox := "ws://localhost:" + os.Args[2] + "/"
	provider := signer(os.Args[3])
	coordinator := signer(os.Args[4]).Public()
	ctx := context.Background()
	client, err := relay.NewClientForEndpoint(inbox, &http.Transport{}, nil)
	if err != nil {
		log.Fatal(err)
	}
	session, err := client.Connect(ctx, inbox)
	if err != nil {
		log.Fatal(err)
	}
	defer session.Close()
	repositories, err := session.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{30617}, Tags: nostr.TagMap{"d": {"w13-local"}}})
	if err != nil {
		log.Fatal(err)
	}
	defer repositories.Close()
	allocations, err := session.Subscribe(ctx, nostr.Filter{Kinds: []nostr.Kind{wire.Allocation}, Authors: []nostr.PubKey{coordinator}, Tags: nostr.TagMap{"p": {provider.Public().Hex()}}})
	if err != nil {
		log.Fatal(err)
	}
	defer allocations.Close()
	var coordinate string
	for coordinate == "" {
		frame, err := repositories.Next(ctx)
		if err != nil || frame.Type == "CLOSED" {
			log.Fatalf("fixture repository subscription: %v %s", err, frame.Reason)
		}
		if frame.Type == "EVENT" {
			coordinate = "30617:" + frame.Event.PubKey.Hex() + ":w13-local"
		}
	}
	// The selector requires this wire isolation label. This fixture does
	// not execute the claimed build and is never hardware evidence.
	now := nostr.Now()
	ad := nostr.Event{Kind: wire.ProviderOffering, CreatedAt: now, Tags: nostr.Tags{
		{"a", coordinate}, {"d", "w13-scripted-provider"}, {"W", "nix"}, {"S", "nix:x86_64-linux"},
		{"allocation-key", "nip44-v2", nostr.Generate().Public().Hex(), inbox},
		{"capacity", "8", "8"}, {"isolation", "hardware-vm"}, {"expiration", fmt.Sprint(now + 1800)},
	}}
	publish(ctx, session, provider, ad)
	log.Printf("fixture offering accepted for %s", coordinate)
	for {
		frame, err := allocations.Next(ctx)
		if err != nil || frame.Type == "CLOSED" {
			log.Fatalf("fixture allocation subscription: %v %s", err, frame.Reason)
		}
		if frame.Type != "EVENT" {
			continue
		}
		ev := frame.Event
		value := func(name string) string {
			tag := ev.Tags.Find(name)
			if len(tag) < 2 {
				return ""
			}
			return tag[1]
		}
		if value("a") != coordinate || value("w") != ".grasp/nix/workflows/disposable.yaml" || value("job") != "smoke" {
			log.Fatalf("unexpected fixture allocation %s", ev.ID.Hex())
		}
		var tags nostr.Tags
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "a", "c", "w", "o", "r", "job", "x", "e", "E", "K", "P", "k":
				tags = append(tags, tag)
			case "p":
				if len(tag) < 4 || tag[3] != "job-provider" {
					tags = append(tags, tag) // PR parent, not the allocation recipient.
				}
			case "q":
				if strings.HasPrefix(tag[1], "39842:") || (len(tag) > 4 && tag[4] == "trigger") {
					tags = append(tags, tag)
				}
			}
		}
		now := nostr.Now()
		tags = append(tags, nostr.Tag{"q", ev.ID.Hex(), inbox, ev.PubKey.Hex(), "job-allocation"},
			nostr.Tag{"conclusion", "success"}, nostr.Tag{"started_at", fmt.Sprint(now)})
		publish(ctx, session, provider, nostr.Event{Kind: wire.JobResult, CreatedAt: now, Tags: tags})
		log.Printf("scripted result accepted for allocation %s", ev.ID.Hex())
	}
}

func publish(ctx context.Context, s *relay.Session, key nostr.SecretKey, ev nostr.Event) {
	if err := ev.Sign(key); err != nil {
		log.Fatal(err)
	}
	ok, err := s.Publish(ctx, ev)
	if err != nil || !ok.OK {
		log.Fatalf("fixture publication kind %d: %v (%s)", ev.Kind, err, ok.Reason)
	}
}
