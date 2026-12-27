package webhook

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr"
	"git.sharegap.net/cascadia/cascadia-go/board"
)

func (b *MergeBot) connect(ctx context.Context) (*nostr.Relay, error) {
	return nostr.RelayConnect(ctx, b.cfg.BoardRelay, nostr.RelayOptions{AuthHandler: func(ctx context.Context, _ *nostr.Relay, event *nostr.Event) error {
		return b.signer.SignEvent(ctx, event)
	}})
}

func (b *MergeBot) publish(ctx context.Context, r *nostr.Relay, event nostr.Event) error {
	if err := b.signer.SignEvent(ctx, &event); err != nil {
		return err
	}
	return r.Publish(ctx, event)
}

func boardRead(ctx context.Context, r *nostr.Relay, filter nostr.Filter, sign func(context.Context, *nostr.Event) error) ([]nostr.Event, error) {
	events, reason, err := boardReadOnce(ctx, r, filter)
	if !strings.HasPrefix(reason, "auth-required:") {
		return events, err
	}
	if err := r.Auth(ctx, sign); err != nil {
		return nil, err
	}
	events, _, err = boardReadOnce(ctx, r, filter)
	return events, err
}

func boardReadOnce(ctx context.Context, r *nostr.Relay, filter nostr.Filter) ([]nostr.Event, string, error) {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sub, err := r.Subscribe(subCtx, filter, nostr.SubscriptionOptions{MaxWaitForEOSE: time.Duration(math.MaxInt64)})
	if err != nil {
		return nil, "", err
	}
	var events []nostr.Event
	for {
		select {
		case e, ok := <-sub.Events:
			if !ok {
				return nil, "", fmt.Errorf("board subscription ended without EOSE")
			}
			events = append(events, e)
		case <-sub.EndOfStoredEvents:
			return events, "", nil
		case reason := <-sub.ClosedReason:
			return nil, reason, fmt.Errorf("board closed subscription: %s", reason)
		case <-sub.Context.Done():
			select {
			case reason := <-sub.ClosedReason:
				return nil, reason, fmt.Errorf("board closed subscription: %s", reason)
			default:
				return nil, "", context.Cause(sub.Context)
			}
		}
	}
}

func (b *MergeBot) readTask(ctx context.Context, r *nostr.Relay, id, repo string) (string, *board.TaskView, map[nostr.PubKey]map[string]bool, error) {
	read := func(filter nostr.Filter) ([]nostr.Event, error) { return boardRead(ctx, r, filter, b.signer.SignEvent) }
	if _, _, ok := board.ParseAddress("30900:" + b.owner.Hex() + ":" + id); !ok {
		return "", nil, nil, nil
	}
	lists, err := read(nostr.Filter{Kinds: []nostr.Kind{board.ListKind}, Authors: []nostr.PubKey{b.owner}})
	if err != nil {
		return "", nil, nil, err
	}
	tasks, err := read(nostr.Filter{Kinds: []nostr.Kind{board.StateKind}, Tags: nostr.TagMap{"d": {id}}})
	if err != nil {
		return "", nil, nil, err
	}
	var refs []string
	for _, task := range tasks {
		if board.IsTask(task) && board.TagValue(task, "d") == id {
			if ref := board.Reference(task); !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
	}
	if len(refs) == 0 {
		return "", nil, nil, nil
	}
	related, err := read(nostr.Filter{Kinds: append(slices.Clone(board.StatusKinds), board.StateKind), Tags: nostr.TagMap{"a": refs}})
	if err != nil {
		return "", nil, nil, err
	}
	state := board.Project(append(append(slices.Clone(lists), tasks...), related...), b.owner, b.grantAuthor, nostr.Now())
	var ref string
	var view *board.TaskView
	for addr, task := range state.Tasks {
		if !slices.Contains(refs, addr) || !slices.Contains(task.Labels, "repo:"+repo) {
			continue
		}
		if view != nil {
			return "", nil, nil, nil
		}
		ref, view = addr, task
	}
	verified := slices.DeleteFunc(lists, func(e nostr.Event) bool { return !e.CheckID() || !e.VerifySignature() })
	if view == nil {
		// A unique task ID can receive a refusal even if its repository
		// label does not authorize this push.
		for addr := range state.Tasks {
			if !slices.Contains(refs, addr) {
				continue
			}
			if ref != "" {
				ref = ""
				break
			}
			ref = addr
		}
	}
	return ref, view, board.RoleMembers(b.owner, verified), nil
}
