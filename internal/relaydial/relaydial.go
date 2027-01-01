// Package relaydial is the one place the bridge opens a relay connection.
//
// The fleet talks to its own relays. Repository announcements, profiles and
// configuration written by others name whatever relays their authors like;
// the ones that reject or rate-limit this fleet, charge, or are gone are never
// contacted, whoever lists them.
package relaydial

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"fiatjaf.com/nostr"
)

// ErrPublicRelay is returned instead of a connection to a refused relay.
var ErrPublicRelay = errors.New("relay is refused: it rejects or rate-limits this fleet, is paid, or is gone")

// publicDomains are relay operators this fleet does not use. Other public
// relays are fine: repositories are published publicly. A relay on one of
// these domains, or on a subdomain of one, is refused. Checked 2027-01-01.
var publicDomains = []string{
	// Reject or rate-limit this fleet's pushes.
	"damus.io",
	"nos.lol",
	// Writes need payment.
	"nostr.wine",
	"nostr.land",
	// Did not answer, or answered with nothing.
	"nostr.band",
	"nostr.mom",
	"nostr.bg",
	"current.fyi",
	"wellorder.net",
	"nostr.info",
}

// Public reports whether relayURL is served by a refused relay operator.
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

// Allowed returns relayURLs without the refused relays, in order.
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
