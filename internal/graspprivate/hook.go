package graspprivate

import (
	"encoding/json"
	"net/http"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/nostrstate"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

// HookReads exposes only the accepted data needed by the local pre-receive
// verifier. Its caller must require the operator credential before dispatch.
func HookReads(a *repoadmission.Service) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		q := r.URL.Query()
		var event *nostr.Event
		if raw := q.Get("id"); raw != "" {
			id, err := nostr.IDFromHex(raw)
			if err != nil {
				http.Error(w, "invalid event ID", http.StatusBadRequest)
				return
			}
			err = a.WalkVisible(ctx, nostr.Filter{IDs: []nostr.ID{id}}, func(ev nostr.Event) bool { event = &ev; return false })
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		} else {
			owner, repo := q.Get("pubkey"), q.Get("repo_id")
			coord, err := nostrauthz.ParseRepositoryCoordinate("30617:" + owner + ":" + repo)
			if err != nil {
				http.Error(w, "invalid coordinate", http.StatusBadRequest)
				return
			}
			var announcements, states []nostr.Event
			err = a.WalkVisibleCoordinates(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement, nostr.KindRepositoryState}, Tags: nostr.TagMap{"d": []string{repo}}}, func(ev nostr.Event, coordinate string) {
				if ev.Kind == nostr.KindRepositoryAnnouncement {
					announcements = append(announcements, ev)
				} else if coordinate == coord.String() {
					states = append(states, ev)
				}
			})
			if err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if maintainers, err := nostrstate.Maintainers(announcements, owner, repo); err == nil {
				eligible := make(map[string]struct{}, len(maintainers))
				for _, member := range maintainers {
					eligible[member] = struct{}{}
				}
				event = nostrstate.SelectLatest(states, eligible)
			}
		}
		if event == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(struct {
			Event *nostr.Event `json:"event"`
		}{event})
	})
}
