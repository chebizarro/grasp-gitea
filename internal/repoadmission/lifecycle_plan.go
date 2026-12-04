package repoadmission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/repolifecycle"
	"github.com/sharegap/grasp-gitea/internal/store"
)

const maxLifecycleQuery = 8192

// lifecycleDirect resolves signed targets against the immutable admission
// identity and the raw relay store. Call under the admission writer so a
// known e target cannot change between validation and suppression.
func (s *Service) lifecycleDirect(ctx context.Context, event nostr.Event, req repolifecycle.Request) ([]nostr.Event, map[nostr.ID]bool, error) {
	known := make(map[nostr.ID]nostr.Event)
	active := make(map[nostr.ID]bool)
	ingest := func(ev nostr.Event) error {
		a, err := s.ledger.Admission(ctx, ev.ID.Hex())
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if a.Phase == "active" || a.Phase == "held" || (a.Phase == "intent" && !lifecycleKind(ev.Kind)) {
			known[ev.ID] = ev
			active[ev.ID] = true
		}
		return nil
	}
	for _, id := range req.IDs {
		a, err := s.ledger.Admission(ctx, id.Hex())
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		if len(a.Raw) == 0 && a.Phase == "expired" {
			continue
		}
		var ev nostr.Event
		if err := json.Unmarshal(a.Raw, &ev); err != nil {
			return nil, nil, err
		}
		if ev.ID != id {
			return nil, nil, errors.New("lifecycle target ID disagrees with journal")
		}
		known[ev.ID] = ev
		active[id] = a.Phase == "active" || a.Phase == "held" || (a.Phase == "intent" && !lifecycleKind(ev.Kind))
	}
	if req.Local && (event.Kind == repolifecycle.KindVanish || len(req.Addresses) > 0) {
		var filters []nostr.Filter
		if event.Kind == repolifecycle.KindVanish {
			filters = append(filters, nostr.Filter{Authors: []nostr.PubKey{event.PubKey}})
		}
		for _, address := range req.Addresses {
			filters = append(filters, addressFilter(address))
		}
		for _, filter := range filters {
			if err := s.lifecycleRaw(filter, ingest); err != nil {
				return nil, nil, err
			}
		}
		holds, err := s.ledger.LifecycleHeldCandidates(ctx, event.PubKey.Hex(), maxLifecycleQuery+1)
		if err != nil {
			return nil, nil, err
		}
		if len(holds) > maxLifecycleQuery {
			return nil, nil, errors.New("lifecycle hold scope exceeds its bound")
		}
		for _, h := range holds {
			var ev nostr.Event
			if err := json.Unmarshal(h.Raw, &ev); err != nil {
				return nil, nil, err
			}
			known[ev.ID] = ev
			active[ev.ID] = true
		}
	}
	out := make([]nostr.Event, 0, len(known))
	for _, ev := range known {
		out = append(out, ev)
	}
	slices.SortFunc(out, func(a, b nostr.Event) int {
		if a.Kind < b.Kind {
			return -1
		}
		if a.Kind > b.Kind {
			return 1
		}
		return strings.Compare(a.ID.Hex(), b.ID.Hex())
	})
	return out, active, nil
}

func addressFilter(address string) nostr.Filter {
	elements := strings.SplitN(address, ":", 3)
	n, _ := strconv.ParseUint(elements[0], 10, 16)
	kind := nostr.Kind(n)
	author, _ := nostr.PubKeyFromHex(elements[1])
	f := nostr.Filter{Kinds: []nostr.Kind{kind}, Authors: []nostr.PubKey{author}}
	if kind.IsAddressable() {
		f.Tags = nostr.TagMap{"d": {elements[2]}}
	}
	return f
}

func (s *Service) lifecycleRaw(f nostr.Filter, visit func(nostr.Event) error) error {
	hits := 0
	for ev := range s.backend.QueryEvents(f, maxLifecycleQuery+1) {
		hits++
		if hits > maxLifecycleQuery {
			return errors.New("lifecycle relay scope exceeds its bound")
		}
		if f.Matches(ev) {
			if err := visit(ev); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) lifecycleNeighbors(ctx context.Context, ev nostr.Event, budget *int) ([]nostr.Event, error) {
	var neighbors []nostr.Event
	query := func(f nostr.Filter, collect func(nostr.Event) error) error {
		if *budget == 0 {
			return errors.New("lifecycle graph query budget exceeded")
		}
		*budget--
		return s.lifecycleRaw(f, func(ev nostr.Event) error {
			if *budget == 0 {
				return errors.New("lifecycle graph probe budget exceeded")
			}
			*budget--
			return collect(ev)
		})
	}
	seen := make(map[nostr.ID]bool)
	collect := func(next nostr.Event) error {
		if lifecycleKind(next.Kind) {
			return nil
		}
		if seen[next.ID] {
			return nil
		}
		seen[next.ID] = true
		coordinate, ok, err := s.Visible(ctx, next)
		if err != nil {
			return err
		}
		// A signed reference is not proof of admission dependency. In
		// particular, service lists and owner-authorized identity/CI events
		// admitted without a repository must not enter a cascade.
		if ok && coordinate != "" {
			if next.Kind == nostr.KindGitPullRequest || next.Kind == nostr.KindGitPullRequestUpdate {
				// A contributor has an independent signed /prs/ admission.
				// Parking the destination hides it without destroying that binding.
				independent, err := s.ledger.IsContributorAdmission(ctx, next.ID.Hex())
				if err != nil || independent {
					return err
				}
			}
			neighbors = append(neighbors, next)
		}
		return nil
	}
	// The canonical admission coordinate is itself an acceptance edge;
	// an independently hosted thread need not carry an explicit owner tag.
	row, err := s.ledger.Admission(ctx, ev.ID.Hex())
	if err != nil {
		return nil, err
	}
	if row.Coordinate != "" {
		owner, err := s.ledger.LifecycleActiveAnnouncement(ctx, row.Coordinate)
		if err == nil && owner.ID != row.ID {
			var announcement nostr.Event
			if err := json.Unmarshal(owner.Raw, &announcement); err != nil {
				return nil, err
			}
			if err := collect(announcement); err != nil {
				return nil, err
			}
		} else if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	for _, tag := range ev.Tags {
		if len(tag) < 2 {
			continue
		}
		var f nostr.Filter
		switch tag[0] {
		case "e", "E", "q", "a", "A":
			if id, err := nostr.IDFromHex(tag[1]); err == nil && (tag[0] == "e" || tag[0] == "E" || tag[0] == "q") {
				f = nostr.Filter{IDs: []nostr.ID{id}}
			} else if (tag[0] == "a" || tag[0] == "A" || tag[0] == "q") && validWireAddress(tag[1]) {
				f = addressFilter(tag[1])
			} else {
				continue
			}
		default:
			continue
		}
		if err := query(f, collect); err != nil {
			return nil, err
		}
	}
	id, address := ev.ID.Hex(), repolifecycle.WireAddress(ev)
	for _, key := range []string{"e", "E", "a", "A", "q"} {
		values := []string{id}
		if key == "a" || key == "A" {
			if address == "" {
				continue
			}
			values[0] = address
		}
		if key == "q" && address != "" {
			values = append(values, address)
		}
		if err := query(nostr.Filter{Tags: nostr.TagMap{key: values}}, collect); err != nil {
			return nil, err
		}
	}
	return neighbors, nil
}

func (s *Service) lifecycleStates(ctx context.Context, coord string) ([]nostr.Event, error) {
	var states []nostr.Event
	var decode error
	err := s.ledger.WalkRepositoryState(ctx, coord, func(raw []byte) bool {
		var ev nostr.Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			decode = err
			return false
		}
		if !expired(ev, s.now()) {
			states = append(states, ev)
		}
		return len(states) <= maxLifecycleQuery
	})
	if err != nil {
		return nil, err
	}
	if decode != nil {
		return nil, decode
	}
	if len(states) > maxLifecycleQuery {
		return nil, errors.New("lifecycle state scope exceeds its bound")
	}
	return states, nil
}

func (s *Service) lifecycleRehome(ctx context.Context, c repolifecycle.Cascade, effects *store.LifecycleEffects) error {
	parked := make(map[string]bool)
	for _, p := range effects.Park {
		parked[p.Coordinate] = true
	}
	ids := make([]nostr.ID, 0, len(c.SurvivingAnchor))
	for id := range c.SurvivingAnchor {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b nostr.ID) int { return strings.Compare(a.Hex(), b.Hex()) })
	for _, id := range ids {
		anchorID := c.SurvivingAnchor[id]
		if id == anchorID {
			continue
		}
		a, err := s.ledger.Admission(ctx, id.Hex())
		if err != nil {
			return err
		}
		if !parked[a.Coordinate] {
			continue
		}
		dest, err := s.ledger.Admission(ctx, anchorID.Hex())
		if err != nil {
			return err
		}
		// Git-bearing dependants must not be served through a placement that
		// does not yet prove their exact objects. Keep them in holding instead.
		kind := nostr.Kind(a.Kind)
		if dest.Coordinate == "" || parked[dest.Coordinate] || s.ledger.RepositoryBlacklisted(dest.Coordinate) || kind == nostr.KindRepositoryState || kind == nostr.KindGitPullRequest || kind == nostr.KindGitPullRequestUpdate {
			effects.Hold = append(effects.Hold, id.Hex())
			continue
		}
		effects.Rehome = append(effects.Rehome, store.LifecycleRehome{ID: a.ID, From: a.Coordinate, To: dest.Coordinate})
	}
	return nil
}

func validWireAddress(v string) bool {
	parts := strings.SplitN(v, ":", 3)
	if len(parts) != 3 {
		return false
	}
	n, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != parts[0] {
		return false
	}
	if _, err := nostr.PubKeyFromHex(parts[1]); err != nil {
		return false
	}
	kind := nostr.Kind(n)
	return kind.IsAddressable() || kind.IsReplaceable() && parts[2] == ""
}
