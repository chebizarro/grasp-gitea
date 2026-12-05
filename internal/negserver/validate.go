// Package negserver serves NIP-77 (negentropy) for the embedded relay without
// enabling khatru's own handler, and validates negentropy messages before the
// pinned decoder in fiatjaf.com/nostr/nip77/negentropy sees them.
//
// The pinned decoder sizes buffers from lengths declared on the wire
// (ReadBound, IdList, ReadVarInt) without checking them. Every message passed
// to negentropy.Negentropy.Reconcile must first be accepted by Check.
//
// Semantics. A NEG-OPEN reconciles the whole set of visible events matching
// its filter: a positive "limit" is ignored, because reconciling over a
// truncated set would report events as missing on one side. "limit": 0 and
// "search" are refused. The set is captured at NEG-OPEN; later NEG-MSG rounds
// use that snapshot. Server-side cost is bounded by Limits (see
// DefaultLimits); every refusal is a three-element NEG-ERR with a NIP-01
// prefix (invalid:, blocked:, rate-limited:, closed:, error:), and after a
// NEG-ERR the session is closed.
//
// Inputs khatru answers instead (public mode). The splice recognizes a
// NIP-77 frame by reading its label from the start of the message. Three
// pathological spellings are not recognized and reach khatru, whose own
// NIP-77 handler is off, so it answers with NOTICE "unknown envelope label"
// rather than NEG-ERR, and never decodes them:
//   - a label that starts after more than 256 bytes of payload (only possible
//     with padding whitespace before it);
//   - a message whose label is still unread after 1 KiB of held frame bytes
//     (for example many empty continuation frames before the label);
//   - a label written with JSON escapes (khatru does not unescape labels
//     either).
//
// A subscription id that is empty or longer than 64 characters is refused
// with a NOTICE and never echoed back.
package negserver

import (
	"bytes"
	"encoding/hex"
	"math"

	"fiatjaf.com/nostr/nip77/negentropy"
)

// Verdict is the result of checking a hex-encoded negentropy message.
type Verdict int

const (
	Invalid Verdict = iota
	Valid
	// UnsupportedVersion is a well-formed version byte for a protocol this
	// implementation does not speak. NIP-77 asks a server to answer with its
	// own version byte so the client can downgrade.
	UnsupportedVersion
)

// maxVarIntBytes keeps every decoded varint within 63 bits, so the pinned
// ReadVarInt (which shifts into an int without an overflow check) decodes the
// same value this validator checked.
const maxVarIntBytes = 9

func readVarInt(r []byte, pos int) (int64, int, bool) {
	var v int64
	for i := 0; i < maxVarIntBytes; i++ {
		if pos >= len(r) {
			return 0, pos, false
		}
		b := r[pos]
		pos++
		v = v<<7 | int64(b&0x7f)
		if b&0x80 == 0 {
			return v, pos, true
		}
	}
	return 0, pos, false
}

// Check validates the complete structure of a hex-encoded negentropy message
// (protocol V1, NIP-77 appendix): every declared length is checked against the
// bytes actually present before anything is sized from it, bounds never
// descend, and the message ends exactly at the end of its last range. Equal
// bounds (empty ranges) are accepted: at its frame-size limit the pinned
// library follows an infinity-bound range with a second, empty one. Nothing
// but another infinity bound can follow an infinity bound.
func Check(message string) Verdict {
	raw, err := hex.DecodeString(message)
	if err != nil || len(raw) == 0 {
		return Invalid
	}
	if raw[0] != negentropy.ProtocolVersion {
		if raw[0] >= 0x60 && raw[0] <= 0x6f {
			return UnsupportedVersion
		}
		return Invalid
	}
	pos := 1
	var ts int64
	var prefix []byte
	for pos < len(raw) {
		delta, next, ok := readVarInt(raw, pos)
		if !ok {
			return Invalid
		}
		pos = next
		bound := int64(math.MaxInt64) // encoded 0: the infinity bound
		if delta > 0 {
			if delta-1 >= math.MaxInt64-ts {
				return Invalid
			}
			bound = ts + delta - 1
		}
		length, next, ok := readVarInt(raw, pos)
		if !ok || length > 32 || length > int64(len(raw)-next) {
			return Invalid
		}
		pos = next
		id := raw[pos : pos+int(length)]
		pos += int(length)
		if delta == 0 && length != 0 {
			return Invalid
		}
		if bound == ts && prefix != nil && bytes.Compare(prefix, id) > 0 {
			return Invalid
		}
		ts, prefix = bound, id
		mode, next, ok := readVarInt(raw, pos)
		if !ok {
			return Invalid
		}
		pos = next
		var payload int64
		switch negentropy.Mode(mode) {
		case negentropy.SkipMode:
		case negentropy.FingerprintMode:
			payload = negentropy.FingerprintSize
		case negentropy.IdListMode:
			count, next, ok := readVarInt(raw, pos)
			if !ok || count > int64(len(raw)-next)/32 {
				return Invalid
			}
			pos = next
			payload = count * 32
		default:
			return Invalid
		}
		if payload > int64(len(raw)-pos) {
			return Invalid
		}
		pos += int(payload)
	}
	return Valid
}

// ValidMessage reports whether message may be passed to the pinned decoder.
func ValidMessage(message string) bool { return Check(message) == Valid }
