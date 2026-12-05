package relay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
)

type cancelOnWriteSocket struct {
	sessionSocket
	write func(context.Context, []byte) error
}

func (s cancelOnWriteSocket) Write(ctx context.Context, _ websocket.MessageType, frame []byte) error {
	return s.write(ctx, frame)
}

func TestRetiringRouteDuringREQWriteKeepsOtherRoutesLive(t *testing.T) {
	ctx, stop := context.WithCancelCause(t.Context())
	defer stop(nil)
	retiring, retire := context.WithCancel(ctx)
	defer retire()
	s := &Session{ctx: ctx, cancel: stop, writing: make(chan struct{}, 1), routes: make(map[string]chan Frame)}
	var requests int
	var closed []string
	s.conn = cancelOnWriteSocket{write: func(wire context.Context, frame []byte) error {
		var fields []json.RawMessage
		if err := json.Unmarshal(frame, &fields); err != nil {
			t.Fatal(err)
		}
		switch string(fields[0]) {
		case `"REQ"`:
			requests++
			if requests == 2 {
				// The socket has started a frame when this route is retired.
				retire()
			}
		case `"CLOSE"`:
			closed = append(closed, string(fields[1]))
		}
		return wire.Err()
	}}
	f := nostr.Filter{Kinds: []nostr.Kind{nostr.KindTextNote}, Authors: []nostr.PubKey{nostr.Generate().Public()}}
	live, err := s.Subscribe(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	obsolete, err := s.Subscribe(retiring, f)
	if err != nil {
		t.Fatalf("retired route canceled an in-flight write: %v (session: %v)", err, s.Err())
	}
	obsolete.Close()
	if requests != 2 || len(closed) != 1 || closed[0] != `"`+obsolete.id+`"` {
		t.Fatalf("retired request not closed: requests=%d closed=%v", requests, closed)
	}
	if s.Err() != nil {
		t.Fatalf("retiring one route closed the shared session: %v", s.Err())
	}
	if err := s.route([]byte(`["EOSE","` + live.id + `"]`)); err != nil {
		t.Fatal(err)
	}
	if frame, err := live.Next(ctx); err != nil || frame.Type != "EOSE" {
		t.Fatalf("live route lost EOSE: %+v %v", frame, err)
	}
}

func TestSubscriptionPreservesTerminalClosedOnDisconnect(t *testing.T) {
	ctx := t.Context()
	sessionCtx, cancel := context.WithCancelCause(ctx)
	s := &Session{ctx: sessionCtx, routes: make(map[string]chan Frame)}
	id, frames, remove, err := s.register("req", "", 4)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	sub := &Subscription{s: s, id: id, frames: frames, remove: remove}
	for _, message := range []string{`["EOSE","` + id + `"]`, `["CLOSED","` + id + `","restricted: repository unavailable"]`} {
		if err := s.route([]byte(message)); err != nil {
			t.Fatal(err)
		}
	}
	cancel(io.EOF)
	frame, err := sub.Next(ctx)
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Reason != "restricted: repository unavailable" || frame.Type != "" {
		t.Fatalf("disconnect lost the terminal refusal or delivered stale work: %+v %v", frame, err)
	}
}

func TestSubscriptionFailureWinsQueuedFramesAndWake(t *testing.T) {
	ctx := t.Context()
	sessionCtx, cancel := context.WithCancelCause(ctx)
	s := &Session{ctx: sessionCtx}
	frames := make(chan Frame, 32)
	for range cap(frames) {
		frames <- Frame{Type: "EOSE", bytes: 1}
	}
	s.queuedBytes = len(frames)
	sub := &Subscription{s: s, frames: frames}
	wake := make(chan struct{})
	close(wake)
	overflow := errors.New("relay receive queue full")
	cancel(overflow)
	// Check every read at the failed generation boundary. None may deliver
	// queued frames, consume their byte budget, or spuriously report a wake.
	for range cap(frames) {
		frame, woke, err := sub.NextOrWake(ctx, wake)
		if !errors.Is(err, overflow) || woke || frame.Type != "" {
			t.Fatalf("failed session leaked work: frame=%q wake=%v error=%v", frame.Type, woke, err)
		}
	}
	if len(frames) != cap(frames) || s.queuedBytes != cap(frames) {
		t.Fatal("failed subscription consumed frames intended for route teardown")
	}
}
