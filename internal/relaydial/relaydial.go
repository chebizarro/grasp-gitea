// Package relaydial is the one place the bridge opens a relay connection.
//
// The fleet talks to its own relays. Repository announcements, profiles and
// configuration written by others name whatever relays their authors like;
// the well-known public ones are never contacted, whoever lists them.
package relaydial

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"fiatjaf.com/nostr"
)

// ErrPublicRelay is returned instead of a connection to a well-known public relay.
var ErrPublicRelay = errors.New("well-known public relay is never contacted")

// publicDomains are operators of open public relays. A relay on one of these
// domains, or on a subdomain of one, is refused.
var publicDomains = []string{
	"damus.io",
	"nos.lol",
	"primal.net",
	"nostr.wine",
	"nostr.band",
	"snort.social",
	"nostr.mom",
	"offchain.pub",
	"nostr.bg",
	"purplepag.es",
	"nostr.land",
	"current.fyi",
	"wellorder.net",
	"mostr.pub",
	"nostr.oxtr.dev",
	"bitcoiner.social",
	"nostr.info",
	"nostrplebs.com",
}

// Public reports whether relayURL is served by a well-known public relay operator.
func Public(relayURL string) bool {
	parsed, err := url.Parse(nostr.NormalizeURL(relayURL))
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	for _, domain := range publicDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

// Allowed returns relayURLs without the well-known public relays, in order.
func Allowed(relayURLs []string) []string {
	out := make([]string, 0, len(relayURLs))
	for _, relayURL := range relayURLs {
		if !Public(relayURL) {
			out = append(out, relayURL)
		}
	}
	return out
}

// Connect opens a connection to relayURL, or refuses it with ErrPublicRelay.
func Connect(ctx context.Context, relayURL string, opts nostr.RelayOptions) (*nostr.Relay, error) {
	if Public(relayURL) {
		return nil, fmt.Errorf("%w: %s", ErrPublicRelay, relayURL)
	}
	return nostr.RelayConnect(ctx, relayURL, opts)
}
