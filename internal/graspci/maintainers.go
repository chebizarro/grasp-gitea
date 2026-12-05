package graspci

import (
	"strconv"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrverify"
)

type currentRoles struct {
	listed map[string]bool
	leads  map[string]bool
	active bool
}

// ConfirmedMaintainers is CI-specific. It does not grant authority to a
// one-way invitee or to a signer that merely forwards to a current lead.
func ConfirmedMaintainers(coord nostrauthz.RepositoryCoordinate, announcements []nostr.Event) map[string]bool {
	latest := make(map[string]nostr.Event)
	for _, ev := range announcements {
		if ev.Kind != nostr.KindRepositoryAnnouncement || ev.Tags.GetD() != coord.RepoID || nostrverify.ValidateEventIDAndSignature(&ev) != nil {
			continue
		}
		key := ev.PubKey.Hex()
		if old, ok := latest[key]; !ok || nostr.IsOlder(old, ev) {
			latest[key] = ev
		}
	}
	roles := make(map[string]currentRoles, len(latest))
	for key, ev := range latest {
		roles[key] = announcementRoles(key, ev.Tags)
	}
	lead := coord.OwnerPubkey
	visited := map[string]bool{}
	for {
		role, ok := roles[lead]
		if !ok || visited[lead] || len(role.leads) > 1 {
			return nil
		}
		if len(role.leads) == 0 {
			if len(visited) > 0 || !role.active {
				return nil
			}
			break
		}
		if role.leads[lead] {
			if !role.active {
				return nil
			}
			break
		}
		visited[lead] = true
		for next := range role.leads {
			lead = next
		}
	}
	confirmed := map[string]bool{lead: true}
	for {
		var additions []string
		for member := range confirmed {
			for candidate := range roles[member].listed {
				r := roles[candidate]
				if confirmed[candidate] || !r.active {
					continue
				}
				for reciprocal := range r.listed {
					if confirmed[reciprocal] {
						additions = append(additions, candidate)
						break
					}
				}
			}
		}
		if len(additions) == 0 {
			return confirmed
		}
		for _, next := range additions {
			confirmed[next] = true
		}
	}
}
func announcementRoles(author string, tags nostr.Tags) currentRoles {
	r := currentRoles{listed: map[string]bool{}, leads: map[string]bool{}, active: true}
	hasRoles, self := false, false
	for _, tag := range tags {
		if len(tag) == 0 || (tag[0] != "M" && tag[0] != "m" && tag[0] != "o") {
			continue
		}
		hasRoles = true
		if len(tag) < 2 {
			continue
		}
		pk, err := nostr.PubKeyFromHex(tag[1])
		if err != nil {
			continue
		}
		key := pk.Hex()
		self = self || key == author
		if tag[0] == "o" || !activeRole(tag[2:]) {
			continue
		}
		r.listed[key] = true
		if tag[0] == "M" {
			r.leads[key] = true
		}
	}
	if hasRoles {
		r.active = !self || r.listed[author]
		return r
	}
	for _, tag := range tags {
		if len(tag) == 0 || tag[0] != "maintainers" {
			continue
		}
		for _, raw := range tag[1:] {
			if pk, err := nostr.PubKeyFromHex(raw); err == nil {
				r.listed[pk.Hex()] = true
			}
		}
	}
	return r
}
func activeRole(boundaries []string) bool {
	for i, b := range boundaries {
		if b == "defer" && i%2 == 1 && i == len(boundaries)-1 {
			continue
		}
		if _, err := strconv.ParseUint(b, 10, 64); err != nil {
			return false
		}
	}
	return len(boundaries) == 0 || len(boundaries)%2 == 1
}
