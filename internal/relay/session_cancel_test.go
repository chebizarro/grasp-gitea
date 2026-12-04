package relay

import (
	"context"
	"errors"
	"io"
	"testing"
)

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
