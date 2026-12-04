package repolifecycle

import (
	"context"
	"errors"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
)

const maxCascadeNodes = 8192
const maxCascadeEdges = 65536

// Neighbors returns only currently accepted events adjacent by signed
// reference. It must query incoming as well as outgoing references, and
// return an error when it cannot establish a complete bounded result.
type Neighbors func(context.Context, nostr.Event) ([]nostr.Event, error)

// AcceptancePaths computes the affected component and then a fixed point rooted at
// surviving announcements. Removed events are traversed to discover the
// affected component but are never edges of the surviving graph. Independent
// announcements are boundaries, not gateways to unrelated repositories.
type Cascade struct {
	Orphaned        []nostr.ID
	SurvivingAnchor map[nostr.ID]nostr.ID
}

func AcceptancePaths(ctx context.Context, seeds []nostr.Event, directlyRemoved map[nostr.ID]bool, neighbors Neighbors) (Cascade, error) {
	nodes := make(map[nostr.ID]nostr.Event)
	edges := make(map[nostr.ID][]nostr.ID)
	frontier := slices.Clone(seeds)
	edgeCount := 0
	for len(frontier) != 0 {
		if err := ctx.Err(); err != nil {
			return Cascade{}, err
		}
		ev := frontier[0]
		frontier = frontier[1:]
		if _, ok := nodes[ev.ID]; ok {
			continue
		}
		if len(nodes) == maxCascadeNodes {
			return Cascade{}, errors.New("lifecycle cascade node bound exceeded")
		}
		nodes[ev.ID] = ev
		if ev.Kind == nostr.KindRepositoryAnnouncement && !directlyRemoved[ev.ID] {
			continue
		}
		adjacent, err := neighbors(ctx, ev)
		if err != nil {
			return Cascade{}, err
		}
		for _, next := range adjacent {
			if next.ID == ev.ID {
				continue
			}
			edgeCount++
			if edgeCount > maxCascadeEdges {
				return Cascade{}, errors.New("lifecycle cascade edge bound exceeded")
			}
			edges[ev.ID] = append(edges[ev.ID], next.ID)
			edges[next.ID] = append(edges[next.ID], ev.ID)
			if _, ok := nodes[next.ID]; !ok {
				frontier = append(frontier, next)
			}
		}
	}
	live := make(map[nostr.ID]nostr.ID)
	var queue []nostr.ID
	for id, ev := range nodes {
		if ev.Kind == nostr.KindRepositoryAnnouncement && !directlyRemoved[id] {
			live[id] = id
			queue = append(queue, id)
		}
	}
	slices.SortFunc(queue, func(a, b nostr.ID) int { return strings.Compare(a.Hex(), b.Hex()) })
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, next := range edges[id] {
			if _, ok := live[next]; !ok && !directlyRemoved[next] {
				live[next] = live[id]
				queue = append(queue, next)
			}
		}
	}
	var orphaned []nostr.ID
	for id := range nodes {
		if _, ok := live[id]; !ok && !directlyRemoved[id] {
			orphaned = append(orphaned, id)
		}
	}
	slices.SortFunc(orphaned, func(a, b nostr.ID) int { return strings.Compare(a.Hex(), b.Hex()) })
	return Cascade{Orphaned: orphaned, SurvivingAnchor: live}, nil
}
