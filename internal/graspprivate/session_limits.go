package graspprivate

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"fiatjaf.com/nostr"
	"github.com/coder/websocket"
)

const (
	maxPendingWork         = 48
	maxPendingBytes        = 2 << 20
	maxClientSubscriptions = 64
	maxClosesPerSecond     = 128 // khatru has no per-CLOSE completion signal
	maxOutputBytes         = 2 << 20
	maxOutputFrames        = 64
	writeDeadline          = 2 * time.Second
)

var errSessionBudget = errors.New("private relay session budget exhausted")

type operation struct{ class, id string }
type requestBudget struct {
	mu            sync.Mutex
	pending       map[operation]int
	subscriptions map[string]bool
	closing       map[string]bool
	replacement   map[string][]byte
	now           func() time.Time
	closeWindow   time.Time
	bytes, closes int
}

func newRequestBudget() *requestBudget {
	return &requestBudget{pending: map[operation]int{}, subscriptions: map[string]bool{}, closing: map[string]bool{}, replacement: map[string][]byte{}, now: time.Now}
}

// Reserve before khatru can launch a handler goroutine. Only terminal wire
// replies return credits; receiving an EVENT or reading a pipe frame does not.
func (b *requestBudget) reserve(env nostr.Envelope, size int, wire ...[]byte) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var key operation
	switch frame := env.(type) {
	case *nostr.ReqEnvelope:
		key = operation{"REQ", frame.SubscriptionID}
		if len(frame.Filters) > 8 || (!b.subscriptions[key.id] && !b.closing[key.id] && len(b.subscriptions) >= maxClientSubscriptions) {
			return false, errSessionBudget
		}
		if b.pending[key] != 0 || b.closing[key.id] {
			prior := len(b.replacement[key.id])
			if len(wire) == 0 || len(wire[0]) != size || b.bytes-prior+size > maxPendingBytes {
				return false, errSessionBudget
			}
			b.bytes += size - prior
			b.replacement[key.id] = wire[0]
			return false, nil
		}
	case *nostr.CountEnvelope:
		key = operation{"COUNT", frame.SubscriptionID}
	case *nostr.EventEnvelope:
		key = operation{"EVENT", frame.Event.ID.Hex()}
	case *nostr.CloseEnvelope:
		id := string(*frame)
		b.bytes -= len(b.replacement[id])
		delete(b.replacement, id)
		if !b.subscriptions[id] {
			return false, nil
		}
		if now := b.now(); !now.Before(b.closeWindow) {
			b.closeWindow = now.Add(time.Second)
			b.closes = 0
		}
		if b.closes >= maxClosesPerSecond {
			return false, errSessionBudget
		}
		delete(b.subscriptions, id)
		b.closes++
		// Close before EOSE races khatru listener creation. Mute the scan
		// immediately, then close after the listener is installed.
		if b.pending[operation{"REQ", id}] != 0 {
			b.closing[id] = true
			return false, nil
		}
		return true, nil
	default:
		return false, nil
	}
	if b.pending[key] != 0 || len(b.pending) >= maxPendingWork || b.bytes+size > maxPendingBytes {
		return false, errSessionBudget
	}
	// CLOSED is shared between COUNT and REQ, so reserve that namespace.
	if (key.class == "REQ" && b.pending[operation{"COUNT", key.id}] != 0) || (key.class == "COUNT" && b.pending[operation{"REQ", key.id}] != 0) {
		return false, errSessionBudget
	}
	if key.class == "REQ" {
		b.subscriptions[key.id] = true
	}
	b.pending[key] = size
	b.bytes += size
	return true, nil
}

func (b *requestBudget) complete(raw []byte) (drop bool, closeID string, replacement []byte) {
	kind, parts := wsFrame(raw)
	if len(parts) < 2 {
		return false, "", nil
	}
	var id string
	if json.Unmarshal(parts[1], &id) != nil {
		return false, "", nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var key operation
	switch kind {
	case "EVENT":
		return b.closing[id] || b.replacement[id] != nil, "", nil
	case "EOSE":
		key = operation{"REQ", id}
		if b.closing[id] {
			drop, closeID = true, id
		}
	case "OK":
		key = operation{"EVENT", id}
	case "COUNT":
		key = operation{"COUNT", id}
	case "CLOSED":
		key = operation{"REQ", id}
		if b.pending[key] == 0 {
			key = operation{"COUNT", id}
		} else {
			delete(b.subscriptions, id)
			drop = b.closing[id]
			delete(b.closing, id)
		}
	default:
		return false, "", nil
	}
	b.bytes -= b.pending[key]
	delete(b.pending, key)
	if key.class == "REQ" {
		if next := b.takeReplacement(id); next != nil {
			return true, "", next
		}
	}
	return drop, closeID, nil
}

// Caller holds b.mu. The queued bytes were already charged by reserve.
func (b *requestBudget) takeReplacement(id string) []byte {
	next := b.replacement[id]
	if next != nil {
		delete(b.replacement, id)
		delete(b.closing, id)
		b.subscriptions[id] = true
		b.pending[operation{"REQ", id}] = len(next)
	}
	return next
}

func (b *requestBudget) closeForwarded(id string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.closing, id)
	if b.replacement[id] != nil && len(b.pending) >= maxPendingWork {
		return nil, errSessionBudget
	}
	return b.takeReplacement(id), nil
}

type message struct {
	typ     websocket.MessageType
	data    []byte
	closeID string // nonempty only for deferred CLOSE frames
	toRelay bool   // bounded internal control, not a client output
}
type outputQueue struct {
	frames chan message
	bytes  atomic.Int64
}

func newOutputQueue() *outputQueue { return &outputQueue{frames: make(chan message, maxOutputFrames)} }
func (q *outputQueue) add(msg message) bool {
	if q.bytes.Add(int64(len(msg.data))) <= maxOutputBytes {
		select {
		case q.frames <- msg:
			return true
		default:
		}
	}
	q.bytes.Add(-int64(len(msg.data)))
	return false
}
func (q *outputQueue) consume(ctx context.Context, send func(context.Context, message) error) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg := <-q.frames:
			deadline, cancel := context.WithTimeout(ctx, writeDeadline)
			err := send(deadline, msg)
			cancel()
			q.bytes.Add(-int64(len(msg.data)))
			if err != nil {
				return err
			}
		}
	}
}
