// Package negserver serves NIP-77 (negentropy) for the embedded relay without
// enabling khatru's own handler, and validates negentropy messages before the
// pinned decoder in fiatjaf.com/nostr/nip77/negentropy sees them.
//
// The pinned decoder sizes buffers from lengths declared on the wire
// (ReadBound, IdList, ReadVarInt) without checking them. Every message passed
// to negentropy.Negentropy.Reconcile must first be accepted by Check.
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
// bytes actually present before anything is sized from it, bounds ascend, the
// infinity bound ends the message, and no bytes trail the last range.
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
		if bound == ts && prefix != nil && bytes.Compare(prefix, id) >= 0 {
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
		if delta == 0 && pos != len(raw) {
			return Invalid
		}
	}
	return Valid
}

// ValidMessage reports whether message may be passed to the pinned decoder.
func ValidMessage(message string) bool { return Check(message) == Valid }
