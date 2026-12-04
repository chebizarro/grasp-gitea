package main

import "sync/atomic"

// profileRegistry is boot wiring plus runtime worker readiness, not an
// operator-supplied list of capability claims.
type profileRegistry struct {
	relay atomic.Uint32
	git   atomic.Bool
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
