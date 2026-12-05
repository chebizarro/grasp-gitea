package main

import (
	"slices"
	"sync/atomic"

	"github.com/sharegap/grasp-gitea/internal/grasp06"
	"github.com/sharegap/grasp-gitea/internal/graspprivate"
	"github.com/sharegap/grasp-gitea/internal/negserver"
)

// profileRegistry is boot wiring plus runtime worker readiness, not an
// operator-supplied list of capability claims.
type profileRegistry struct {
	relay       atomic.Uint32
	git         atomic.Bool
	mailbox     atomic.Bool
	archive     atomic.Bool
	private     *graspprivate.Gate // assigned before any private listener is served
	submissions *grasp06.Service
	contributor atomic.Bool
	// negentropy is set before serving when NIP-77 is wired: through
	// publicRelay in public mode, through the private gate in private mode.
	negentropy  *negserver.Server
	publicRelay *negserver.Ingress
}

// negentropyServed reports whether new connections get NIP-77 answered, so
// NIP-11 never advertises a responder that is no longer on the path.
func negentropyServed(registry []*profileRegistry) bool {
	if len(registry) == 0 || registry[0] == nil || registry[0].negentropy == nil {
		return false
	}
	r := registry[0]
	if r.private != nil {
		return r.private.Negentropy == r.negentropy
	}
	return r.publicRelay.Serving()
}

func (p *profileRegistry) relayReady(live, retained bool) {
	var state uint32
	if live {
		state |= 1
	}
	if retained {
		state |= 2
	}
	p.relay.Store(state)
}

func appendMailboxProfile(enabled bool, profiles []string, registry []*profileRegistry) []string {
	if enabled && slices.Contains(profiles, "GRASP-02") && len(registry) > 0 && registry[0] != nil && registry[0].mailbox.Load() {
		return append(profiles, "GRASP-03")
	}
	return profiles
}

func appendArchiveProfile(enabled bool, profiles []string, registry []*profileRegistry) []string {
	if enabled && slices.Contains(profiles, "GRASP-02") && len(registry) > 0 && registry[0] != nil && registry[0].archive.Load() {
		return append(profiles, "GRASP-05")
	}
	return profiles
}

func (p *profileRegistry) contributorReady() bool {
	return p.contributor.Load() && p.relay.Load() == 3 && p.git.Load()
}

func appendContributorProfile(enabled bool, profiles []string, registry []*profileRegistry) []string {
	if enabled && slices.Contains(profiles, "GRASP-02") && len(registry) > 0 && registry[0] != nil && registry[0].contributorReady() {
		return append(profiles, "GRASP-06")
	}
	return profiles
}

func supportedProfiles(enabled bool, registry []*profileRegistry) []string {
	profiles := []string{"GRASP-01"}
	if enabled && len(registry) > 0 && registry[0] != nil {
		r := registry[0]
		if r.relay.Load() == 3 && r.git.Load() {
			profiles = append(profiles, "GRASP-02")

		}
	}
	return profiles
}
