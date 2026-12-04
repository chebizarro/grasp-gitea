package graspprivate

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
	"github.com/sharegap/grasp-gitea/internal/relay"
)

func TestExpiredPeerObservationCannotAuthorizeOrKeepSocket(t *testing.T) {
	pk := nostr.Generate().Public()
	m := NewMembers(nil)
	peer := "wss://peer.example/"
	caps := relay.Capabilities{PubKey: pk.Hex(), Profiles: []string{"GRASP-08"}}
	m.SetReferences(map[string]int{peer: 1})
	defer m.SetReferences(nil)
	m.observe(peer, caps, time.Now().Add(-peerObservationTTL-time.Second))
	if m.Contains(pk) || m.Approves(peer) || m.ApprovesOrigin("https://peer.example") {
		t.Fatal("stale NIP-11 observation was trusted")
	}
	m.Observe(peer, caps)
	session, cancel := context.WithCancel(t.Context())
	defer cancel()
	release, ok := m.Attach(pk, cancel)
	if !ok {
		t.Fatal("fresh observation not admitted")
	}
	defer release()
	m.mu.Lock()
	m.expireLocked(time.Now().Add(peerObservationTTL))
	m.mu.Unlock()
	if session.Err() == nil || m.Contains(pk) {
		t.Fatal("expired observation kept an attached session alive")
	}
}

func TestSessionWorkCreditsRequireTerminalFrames(t *testing.T) {
	budget := newRequestBudget()
	for i := range maxPendingWork {
		if forward, err := budget.reserve(&nostr.CountEnvelope{SubscriptionID: fmt.Sprint(i)}, 100); err != nil || !forward {
			t.Fatalf("work %d: %v", i, err)
		}
	}
	budget.complete([]byte(`["EVENT","0",{}]`))
	if forward, err := budget.reserve(&nostr.CountEnvelope{SubscriptionID: "overflow"}, 100); !errors.Is(err, errSessionBudget) || forward {
		t.Fatal("unacknowledged work exceeded budget")
	}
	budget.complete([]byte(`["COUNT","0",{"count":0}]`))
	if forward, err := budget.reserve(&nostr.CountEnvelope{SubscriptionID: "new"}, 100); err != nil || !forward {
		t.Fatal("terminal reply did not release credit")
	}
	budget = newRequestBudget()
	if _, err := budget.reserve(&nostr.CountEnvelope{SubscriptionID: "first"}, maxPendingBytes); err != nil {
		t.Fatal(err)
	}
	if _, err := budget.reserve(&nostr.CountEnvelope{SubscriptionID: "second"}, 1); !errors.Is(err, errSessionBudget) {
		t.Fatal("pending bytes exceeded budget")
	}
}

func TestCloseDuringHistoryDoesNotEndOtherSubscriptions(t *testing.T) {
	budget := newRequestBudget()
	if _, err := budget.reserve(&nostr.ReqEnvelope{SubscriptionID: "history"}, 12); err != nil {
		t.Fatal(err)
	}
	closeRequest := nostr.CloseEnvelope("history")
	if forward, err := budget.reserve(&closeRequest, 12); forward || err != nil {
		t.Fatalf("early CLOSE terminated the transport: %v", err)
	}
	if drop, _, _ := budget.complete([]byte(`["EVENT","history",{}]`)); !drop {
		t.Fatal("canceled history escaped")
	}
	if drop, id, _ := budget.complete([]byte(`["EOSE","history"]`)); !drop || id != "history" {
		t.Fatal("canceled history listener was not retired at EOSE")
	}
	budget.closeForwarded("history")
	if forward, err := budget.reserve(&nostr.ReqEnvelope{SubscriptionID: "other"}, 12); !forward || err != nil {
		t.Fatalf("independent subscriptions stalled: %v", err)
	}
}

func TestSubscriptionReplacementWaitsForTerminalFrame(t *testing.T) {
	b := newRequestBudget()
	id := "same"
	if forward, err := b.reserve(&nostr.ReqEnvelope{SubscriptionID: id}, 12); !forward || err != nil {
		t.Fatal(err)
	}
	latest := []byte(`["REQ","same",{"kinds":[30618]}]`)
	if forward, err := b.reserve(&nostr.ReqEnvelope{SubscriptionID: id}, len(latest), latest); forward || err != nil {
		t.Fatalf("overlapping replacement: %v", err)
	}
	if drop, _, _ := b.complete([]byte(`["EVENT","same",{}]`)); !drop {
		t.Fatal("superseded history escaped")
	}
	if drop, _, next := b.complete([]byte(`["EOSE","same"]`)); !drop || string(next) != string(latest) {
		t.Fatal("latest replacement did not run after EOSE")
	}
}

func TestCloseBudgetIsNotALifetimeQuota(t *testing.T) {
	b := newRequestBudget()
	now := time.Now()
	b.now = func() time.Time { return now }
	for range 600 {
		now = now.Add(time.Second)
		if forward, err := b.reserve(&nostr.ReqEnvelope{SubscriptionID: "reuse"}, 8); !forward || err != nil {
			t.Fatal(err)
		}
		b.complete([]byte(`["EOSE","reuse"]`))
		closeReq := nostr.CloseEnvelope("reuse")
		if forward, err := b.reserve(&closeReq, 8); !forward || err != nil {
			t.Fatalf("healthy CLOSE churn killed the session: %v", err)
		}
	}
}

func TestSlowOutputHasBoundedQueueAndWriteDeadline(t *testing.T) {
	q := newOutputQueue()
	full := message{typ: websocket.MessageText, data: make([]byte, maxOutputBytes)}
	if !q.add(full) || q.add(message{typ: websocket.MessageText, data: []byte("overflow")}) {
		t.Fatal("queue did not enforce byte budget")
	}
	deadline := errors.New("found write deadline")
	err := q.consume(t.Context(), func(ctx context.Context, _ message) error {
		expiry, ok := ctx.Deadline()
		if !ok || time.Until(expiry) > writeDeadline {
			t.Fatal("external socket write is unbounded")
		}
		return deadline
	})
	if err != deadline || q.bytes.Load() != 0 {
		t.Fatalf("failed write did not release output reservation: %v", err)
	}
	for range maxOutputFrames {
		if !q.add(message{typ: websocket.MessageText, data: []byte("x")}) {
			t.Fatal("unexpected frame limit")
		}
	}
	if q.add(message{typ: websocket.MessageText, data: []byte("y")}) {
		t.Fatal("output frame count was not bounded")
	}
}
