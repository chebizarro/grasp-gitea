package relay

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
)

var errNegIncompatible = errors.New("peer cannot reconcile this NIP-77 scope")

// The pinned decoder allocates from wire lengths. Validate the length-bearing
// fields before calling it, including on a peer that advertised NIP-77.
func validNegMessage(message string) bool {
	if len(message) > 2<<20 {
		return false
	}
	raw, err := hex.DecodeString(message)
	if err != nil || len(raw) < 2 || raw[0] != negentropy.ProtocolVersion {
		return false
	}
	r := bytes.NewReader(raw[1:])
	var ts nostr.Timestamp
	var prefix []byte
	for r.Len() > 0 {
		delta, err := negentropy.ReadVarInt(r)
		if err != nil || delta < 0 {
			return false
		}
		next := negentropy.InfiniteBound.Timestamp
		if delta > 0 {
			if int64(delta-1) >= int64(next-ts) {
				return false
			}
			next = ts + nostr.Timestamp(delta-1)
		}
		length, err := negentropy.ReadVarInt(r)
		if err != nil || length < 0 || length > 32 || length > r.Len() {
			return false
		}
		id := make([]byte, length)
		_, _ = r.Read(id)
		if next == ts && bytes.Compare(prefix, id) >= 0 && (ts != 0 || prefix != nil) {
			return false
		}
		if delta == 0 && length != 0 {
			return false
		}
		ts, prefix = next, id
		mode, err := negentropy.ReadVarInt(r)
		if err != nil {
			return false
		}
		var payload int
		switch negentropy.Mode(mode) {
		case negentropy.SkipMode:
		case negentropy.FingerprintMode:
			payload = negentropy.FingerprintSize
		case negentropy.IdListMode:
			count, err := negentropy.ReadVarInt(r)
			if err != nil || count < 0 || count > r.Len()/32 {
				return false
			}
			payload = count * 32
		default:
			return false
		}
		if payload > r.Len() {
			return false
		}
		_, _ = r.Seek(int64(payload), 1)
		if delta == 0 && r.Len() != 0 {
			return false
		}
	}
	return true
}

func (s *Session) reconcile(ctx context.Context, filter nostr.Filter, page int, snapshot Snapshot, process ProcessEvent) error {
	const maxItems = 10000
	vec := vector.New()
	n := 0
	if err := snapshot(ctx, filter, func(ev nostr.Event) bool {
		n++
		if n > maxItems {
			return false
		}
		vec.Insert(ev.CreatedAt, ev.ID)
		return true
	}); err != nil {
		return err
	}
	if n > maxItems {
		return errNegIncompatible
	}
	vec.Seal()
	var missing []nostr.ID
	for attempt := 0; attempt < 2; attempt++ {
		var err error
		missing, err = s.negRounds(ctx, filter, vec, maxItems)
		if err == nil {
			break
		}
		var refusal *Refusal
		if attempt == 0 && errors.As(err, &refusal) && strings.HasPrefix(refusal.Reason, "auth-required:") {
			if err = s.awaitAuth(ctx); err == nil {
				continue
			}
		}
		if RateLimited(err) || s.Err() != nil || ctx.Err() != nil {
			return err
		}
		return errNegIncompatible
	}
	for start := 0; start < len(missing); start += page {
		ids := missing[start:min(start+page, len(missing))]
		for _, id := range ids {
			if filter.IDs != nil && !slices.Contains(filter.IDs, id) {
				return errNegIncompatible
			}
		}
		exact := filter.Clone()
		exact.IDs = ids
		exact.Limit = len(ids)
		var processErr error
		events, err := s.readPage(ctx, exact, func(ctx context.Context, ev nostr.Event) error {
			processErr = process(ctx, ev)
			return processErr
		})
		if processErr != nil {
			return processErr
		}
		if err != nil {
			if RateLimited(err) || s.Err() != nil || ctx.Err() != nil {
				return err
			}
			return errNegIncompatible
		}
		if len(events) != len(ids) {
			return errNegIncompatible
		}
	}
	return nil
}

func (s *Session) negRounds(ctx context.Context, f nostr.Filter, vec *vector.Vector, maxItems int) ([]nostr.ID, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	id, ch, remove, err := s.register("neg", "", 4)
	if err != nil {
		return nil, err
	}
	defer remove()
	neg := negentropy.New(vec, 60_000, false, true)
	if err = s.write(ctx, "NEG-OPEN", id, f, neg.Start()); err != nil {
		return nil, err
	}
	defer func() {
		if s.Err() == nil {
			_ = s.write(s.ctx, "NEG-CLOSE", id)
		}
	}()
	var ids []nostr.ID
	overflow := false
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case id, ok := <-neg.HaveNots:
				if !ok {
					return
				}
				if len(ids) == maxItems {
					overflow = true
				} else {
					ids = append(ids, id)
				}
			}
		}
	}()
	defer func() { close(stop); <-done }()
	for round := 0; round < 128; round++ {
		frame, err := s.next(ctx, ch)
		if err != nil {
			return nil, err
		}
		switch frame.Type {
		case "CLOSED", "NEG-ERR", "NEG-ERROR":
			return nil, &Refusal{Reason: frame.Reason}
		case "NEG-MSG":
			if !validNegMessage(frame.message) {
				return nil, errNegIncompatible
			}
			msg, err := neg.Reconcile(frame.message)
			if err != nil {
				return nil, errNegIncompatible
			}
			if msg == "" {
				<-done
				if overflow {
					return nil, errNegIncompatible
				}
				seen := make(map[nostr.ID]bool, len(ids))
				out := ids[:0]
				for _, id := range ids {
					if !seen[id] {
						seen[id] = true
						out = append(out, id)
					}
				}
				return out, nil
			}
			if err = s.write(ctx, "NEG-MSG", id, msg); err != nil {
				return nil, err
			}
		default:
			return nil, errNegIncompatible
		}
	}
	return nil, errNegIncompatible
}
