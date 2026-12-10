// Package repolifecycle implements repository-relay deletion and vanish policy.
package repolifecycle

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr"
)

const (
	KindDeletion nostr.Kind = nostr.KindDeletion
	KindVanish   nostr.Kind = 62
	maxTargets              = 2048

	// Unused serving window: ngit-grasp docs/explanation/repository-lifecycle.md:66-135.
	unusedServed = 30 * 24 * time.Hour
	// Unused, unserved gating window: ngit-grasp docs/explanation/repository-lifecycle.md:66-135.
	unusedUnserved = 180 * 24 * time.Hour
	// Used serving window after last use: ngit-grasp docs/explanation/repository-lifecycle.md:66-135.
	usedServed = 270 * 24 * time.Hour
	// Used, unserved gating window: ngit-grasp docs/explanation/repository-lifecycle.md:66-135.
	usedUnserved = 90 * 24 * time.Hour
)

// Service owns lifecycle policy, not admission signature validation or relay I/O.
type Service struct {
	relay      string
	disrespect bool
	now        func() time.Time
}

func New(relay string, disrespect bool, now func() time.Time) (*Service, error) {
	relay, ok := canonicalRelay(relay)
	if !ok {
		return nil, errors.New("lifecycle requires a canonical public relay URL")
	}
	if now == nil {
		now = time.Now
	}
	return &Service{relay: relay, disrespect: disrespect, now: now}, nil
}

// Enforcing reports whether local requests have effects in this mode.
func (s *Service) Enforcing() bool { return !s.disrespect }

// Deadlines are half-open, in UTC Unix milliseconds. A used request in
// disrespector mode carries its normal deadlines as well, for mode changes.
func (s *Service) Deadlines(used bool) (servedUntil, gateUntil int64) {
	return DeadlinesFrom(s.now(), used)
}

// DeadlinesFrom allows a recovery replay to use the original recorded time.
func DeadlinesFrom(now time.Time, used bool) (servedUntil, gateUntil int64) {
	served, unserved := unusedServed, unusedUnserved
	if used {
		served, unserved = usedServed, usedUnserved
	}
	return now.Add(served).UnixMilli(), now.Add(served + unserved).UnixMilli()
}

type Request struct {
	IDs       []nostr.ID
	Addresses []string
	Scope     string
	Local     bool
	Enforce   bool
}

// Parse recognizes only the signed lowercase target tags. Known-ID author
// checks must run against the current ledger before committing this request.
func (s *Service) Parse(ev nostr.Event) (Request, error) {
	var out Request
	switch ev.Kind {
	case KindDeletion:
		out.Local = true
		ids := make(map[nostr.ID]bool)
		addresses := make(map[string]bool)
		count := 0
		for _, tag := range ev.Tags {
			if len(tag) < 2 {
				continue
			}
			switch tag[0] {
			case "e":
				count++
				id, err := nostr.IDFromHex(tag[1])
				if err != nil || ids[id] {
					continue
				}
				ids[id] = true
				out.IDs = append(out.IDs, id)
			case "a":
				count++
				if !ownedAddress(tag[1], ev.PubKey.Hex()) || addresses[tag[1]] {
					continue
				}
				addresses[tag[1]] = true
				out.Addresses = append(out.Addresses, tag[1])
			}
		}
		if count == 0 || count > maxTargets {
			return Request{}, fmt.Errorf("deletion must name 1 to %d targets", maxTargets)
		}
	case KindVanish:
		for _, tag := range ev.Tags {
			if len(tag) < 2 || tag[0] != "relay" {
				continue
			}
			if tag[1] == "ALL_RELAYS" {
				out.Scope, out.Local = "ALL_RELAYS", true
				break
			}
			scope, ok := canonicalRelay(tag[1])
			if !ok {
				continue
			}
			if scope == s.relay || out.Scope == "" {
				out.Scope, out.Local = scope, scope == s.relay
			}
		}
		if out.Scope == "" {
			return Request{}, errors.New("vanish must name at least one valid relay")
		}
	default:
		return Request{}, errors.New("not a lifecycle request")
	}
	out.Enforce = out.Local && !s.disrespect
	return out, nil
}

var ErrForeignTarget = errors.New("cannot delete an event authored by another pubkey")

// SelectTargets classifies known active or held events. Unknown IDs not found
// in known remain author-scoped preemptions. Callers must supply all known ID
// targets, including foreign authors, before committing an intent.
func (r Request) SelectTargets(request nostr.Event, known []nostr.Event) ([]nostr.ID, error) {
	ids := make(map[nostr.ID]bool, len(r.IDs))
	for _, id := range r.IDs {
		ids[id] = true
	}
	addresses := make(map[string]bool, len(r.Addresses))
	for _, address := range r.Addresses {
		addresses[address] = true
	}
	var selected []nostr.ID
	seen := make(map[nostr.ID]bool)
	for _, ev := range known {
		if ids[ev.ID] && ev.PubKey != request.PubKey {
			return nil, ErrForeignTarget
		}
		if !r.Local || ev.PubKey != request.PubKey || ev.ID == request.ID || seen[ev.ID] {
			continue
		}
		// This follows ngit-grasp's archival.rs apply_nip62_vanish:
		// targeted vanish removes the current author view, not a coordinate
		// version range. Its author gate also covers subsequent writes.
		matched := request.Kind == KindVanish
		if request.Kind == KindDeletion && ev.Kind != KindDeletion && ev.Kind != KindVanish {
			matched = ids[ev.ID] || (ev.CreatedAt <= request.CreatedAt && addresses[WireAddress(ev)])
		}
		if matched {
			selected = append(selected, ev.ID)
			seen[ev.ID] = true
		}
	}
	return selected, nil
}

// WireAddress is scoped to the signed author, kind, and d tag. It does not
// resolve to a Gitea placement or to another maintainer's coordinate.
func WireAddress(ev nostr.Event) string {
	if ev.Kind.IsAddressable() {
		return fmt.Sprintf("%d:%s:%s", ev.Kind, ev.PubKey.Hex(), ev.Tags.GetD())
	}
	if ev.Kind.IsReplaceable() {
		return fmt.Sprintf("%d:%s:", ev.Kind, ev.PubKey.Hex())
	}
	return ""
}

func ownedAddress(value, author string) bool {
	p := strings.SplitN(value, ":", 3)
	if len(p) != 3 || p[1] != author {
		return false
	}
	k, err := strconv.ParseUint(p[0], 10, 16)
	if err != nil || strconv.FormatUint(k, 10) != p[0] {
		return false
	}
	kind := nostr.Kind(k)
	return kind.IsAddressable() || (kind.IsReplaceable() && p[2] == "")
}

func canonicalRelay(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", false
	}
	switch u.Scheme {
	case "ws", "wss":
	default:
		return "", false
	}
	u.Host = strings.ToLower(u.Host)
	if (u.Scheme == "ws" && u.Port() == "80") || (u.Scheme == "wss" && u.Port() == "443") {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	if u.Path == "/" && u.RawPath == "" {
		u.Path = ""
	}
	return u.String(), true
}
