package main

import (
	"context"
	"errors"
	"github.com/sharegap/grasp-gitea/internal/policy"
	"log/slog"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci"
	"github.com/sharegap/grasp-gitea/internal/nostrauthz"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/repoadmission"
)

type ciControlTarget struct{ coordinate, endpoint string }

// CI owns these filters independently of the Git hydration planner. Incoming
// controls go through normal sync admission before direct/durable intake.
func runCIControlSubscriptions(ctx context.Context, logger *slog.Logger, admission *repoadmission.Service, client graspci.RelayDialer, intake *graspci.Coordinator, policies *policy.Store, local string) {
	if intake == nil {
		return
	}
	ctx, stopDiscovery := context.WithCancel(ctx)
	lifetime := ctx
	targets := map[ciControlTarget]context.CancelFunc{}
	var workers sync.WaitGroup
	var reconcileMu sync.Mutex
	policyDone := make(chan struct{})
	defer func() {
		stopDiscovery()
		<-policyDone
		for _, stop := range targets {
			stop()
		}
		workers.Wait()
	}()
	reconcile := func(ctx context.Context) error {
		reconcileMu.Lock()
		defer reconcileMu.Unlock()
		wanted, err := ciControlTargets(ctx, admission, intake, local)
		if err != nil {
			return err
		}
		for key, stop := range targets {
			if !wanted[key] {
				stop()
				intake.RepositoryRelayReady(key.coordinate, key.endpoint, false)
				delete(targets, key)
			}
		}
		for key := range wanted {
			if targets[key] != nil {
				continue
			}
			watch, stop := context.WithCancel(lifetime)
			targets[key] = stop
			workers.Go(func() {
				err := graspci.WatchRepositoryControls(watch, client, key.endpoint, key.coordinate, intake.PublicKey, func(ctx context.Context, ev nostr.Event, source string) error {
					if err := admission.IngestSync(ctx, ev, source); err != nil {
						if errors.Is(err, repoadmission.ErrRejected) {
							return nil
						}
						return err
					}
					accepted, visible, err := admission.Visible(ctx, ev)
					if err != nil || !visible || accepted != key.coordinate {
						return err
					}
					coordinate, err := nostrauthz.ParseRepositoryCoordinate(accepted)
					if err != nil {
						return err
					}
					return intake.HandleAccepted(ctx, ev, coordinate, graspci.Provenance{Relay: source})
				}, func(ready bool) { intake.RepositoryRelayReady(key.coordinate, key.endpoint, ready) })
				if err != nil && watch.Err() == nil {
					logger.Warn("CI repository control relay parked")
				}
			})
		}
		return nil
	}
	go func() {
		defer close(policyDone)
		for ctx.Err() == nil {
			changed := policies.Changes()
			if err := reconcile(ctx); err != nil {
				logger.Warn("CI control target discovery unavailable")
				retry := time.NewTimer(2 * time.Second)
				select {
				case <-ctx.Done():
				case <-changed:
				case <-retry.C:
				}
				retry.Stop()
				continue
			}
			select {
			case <-ctx.Done():
			case <-changed:
			}
		}
	}()
	admission.RunConsumer(ctx, "nip-c1-targets:"+intake.PublicKey.Hex(), logger, func(ctx context.Context, item repoadmission.FeedItem) error {
		if item.Event.Kind == nostr.KindRepositoryAnnouncement || item.Event.Kind == nostr.KindRepositoryState {
			return reconcile(ctx)
		}
		return nil
	})
}

func ciControlTargets(ctx context.Context, admission *repoadmission.Service, intake *graspci.Coordinator, local string) (map[ciControlTarget]bool, error) {
	var announced []nostr.Event
	if err := admission.WalkVisible(ctx, nostr.Filter{Kinds: []nostr.Kind{nostr.KindRepositoryAnnouncement}}, func(ev nostr.Event) bool {
		announced = append(announced, ev)
		return true
	}); err != nil {
		return nil, err
	}
	byID := map[string][]nostr.Event{}
	for _, ev := range announced {
		byID[ev.Tags.GetD()] = append(byID[ev.Tags.GetD()], ev)
	}
	targets := map[ciControlTarget]bool{}
	local, _ = relay.NormalizeEndpoint(local)
	for id, events := range byID {
		for _, root := range events {
			coord := nostrauthz.RepositoryCoordinate{OwnerPubkey: root.PubKey.Hex(), RepoID: id}
			scope, err := intake.ResolveScope(ctx, coord)
			if err != nil {
				return nil, err
			}
			if !scope.Eligible {
				continue
			}
			for _, event := range events {
				if !scope.Maintainers[event.PubKey.Hex()] {
					continue
				}
				for _, tag := range event.Tags {
					if len(tag) < 2 || tag[0] != "relays" {
						continue
					}
					for _, raw := range tag[1:] {
						endpoint, err := relay.NormalizeEndpoint(raw)
						if err == nil && endpoint != local {
							targets[ciControlTarget{coord.String(), endpoint}] = true
						}
					}
				}
			}
		}
	}
	return targets, nil
}
