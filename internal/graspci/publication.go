// Copyright 2026 Sharegap contributors. All rights reserved.
// Use of this source code is governed by a BSD-style license.

package graspci

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"fiatjaf.com/nostr"
	"github.com/sharegap/grasp-gitea/internal/graspci/wire"
	"github.com/sharegap/grasp-gitea/internal/relay"
	"github.com/sharegap/grasp-gitea/internal/store"
)

type RelayOutbox interface {
	DueRelayDeliveries(context.Context, int) ([]store.RelayDelivery, error)
	NextRelayDelivery(context.Context) (time.Time, bool, error)
	AckRelayDelivery(context.Context, store.RelayDelivery) (bool, error)
	RescheduleRelayDelivery(context.Context, store.RelayDelivery, time.Duration) (bool, error)
}

// RunRelayOutbox delivers exact stored bytes through the W2 session. The
// bounded database rescan also finds writes made by a different bridge that
// died before signalling. It performs no periodic relay history requests.
func RunRelayOutbox(ctx context.Context, ledger RelayOutbox, client *relay.Client, wake <-chan struct{}) error {
	for ctx.Err() == nil {
		batch, err := ledger.DueRelayDeliveries(ctx, 32)
		if err != nil {
			return err
		}
		if len(batch) > 0 {
			if err := deliverRelayBatch(ctx, ledger, client, batch); err != nil {
				return err
			}
			continue
		}
		next, exists, err := ledger.NextRelayDelivery(ctx)
		if err != nil {
			return err
		}
		wait := 30 * time.Second
		if exists {
			wait = max(10*time.Millisecond, min(wait, time.Until(next)))
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case _, open := <-wake:
			if !open {
				wake = nil
			}
		case <-timer.C:
		}
		timer.Stop()
	}
	return ctx.Err()
}

func deliverRelayBatch(ctx context.Context, ledger RelayOutbox, client *relay.Client, batch []store.RelayDelivery) error {
	sessions := make(map[string]*relay.Session)
	defer func() {
		for _, session := range sessions {
			if session != nil {
				session.Close()
			}
		}
	}()
	for _, item := range batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		var ev nostr.Event
		if err := json.Unmarshal(item.Payload, &ev); err != nil || ev.ID.Hex() != item.EventID {
			return errors.New("CI outbox contains mismatched event bytes")
		}
		session, attempted := sessions[item.Destination]
		if !attempted {
			var err error
			session, err = client.Connect(ctx, item.Destination)
			if err != nil {
				session = nil
			}
			sessions[item.Destination] = session
		}
		if session != nil {
			ack, err := session.PublishSignedJSON(ctx, item.Payload)
			if err == nil && ack.OK {
				if _, err := ledger.AckRelayDelivery(ctx, item); err != nil {
					return err
				}
				continue
			}
		}
		delay := 5 * time.Second << min(item.Attempts, 6)
		if _, err := ledger.RescheduleRelayDelivery(ctx, item, delay); err != nil {
			return err
		}
	}
	return nil
}

// ReplayRepositoryControls returns successfully only on EOSE, after every
// retained control in this exact perspective has been handed to intake.
// The caller must establish an overlapping live consumer before this replay.
func (c *Coordinator) ReplayRepositoryControls(ctx context.Context, session *relay.Session, coordinate, endpoint string) error {
	f := nostr.Filter{Kinds: []nostr.Kind{wire.ServiceRequest, wire.ServiceStop, wire.ManualTrigger, wire.WorkflowCancel, wire.WorkflowForce},
		Tags: nostr.TagMap{"a": []string{coordinate}, "p": []string{c.PublicKey.Hex()}}}
	sub, err := session.Subscribe(ctx, f)
	if err != nil {
		return err
	}
	defer sub.Close()
	for {
		frame, err := sub.Next(ctx)
		if err != nil {
			return err
		}
		switch frame.Type {
		case "EOSE":
			return nil
		case "EVENT":
			if err := c.handleControl(ctx, frame.Event, Provenance{Relay: endpoint}, coordinate); err != nil {
				return err
			}
		case "CLOSED":
			if err := sub.RetryAuth(ctx, frame.Reason); err != nil {
				return err
			}
		}
	}
}
