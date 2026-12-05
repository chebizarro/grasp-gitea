package negserver

import (
	"bytes"
	"encoding/hex"
	"runtime"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
)

func varint(n uint64) []byte {
	var b bytes.Buffer
	negentropy.WriteVarInt(&b, n)
	return b.Bytes()
}

func msg(parts ...[]byte) string {
	return hex.EncodeToString(append([]byte{negentropy.ProtocolVersion}, bytes.Join(parts, nil)...))
}

// Hostile messages that are a few bytes long but declare large lengths.
var (
	// Bound with timestamp delta 1 and an id prefix declared as 256 MiB.
	hugePrefix = msg(varint(1), varint(256<<20))
	// IdList declaring 2^21 ids, none of which are present.
	hugeIDList = msg(varint(1), varint(0), varint(uint64(negentropy.IdListMode)), varint(1<<21))
	// Prefix length as ten continuation bytes: ReadVarInt wraps to -1.
	wrappedLength = msg(varint(1), []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f})
)

func reconcilePinned(t *testing.T, m string) (allocated uint64, panicked any) {
	t.Helper()
	vec := vector.New()
	vec.Seal()
	neg := negentropy.New(vec, 0, false, false)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	func() {
		defer func() { panicked = recover() }()
		_, _ = neg.Reconcile(m)
	}()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc, panicked
}

// TestPinnedDecoderTrustsDeclaredLengths documents the missing bound in the
// pinned fiatjaf.com/nostr negentropy decoder. If the pin is upgraded to a
// version that validates, this test fails and should be revisited.
func TestPinnedDecoderTrustsDeclaredLengths(t *testing.T) {
	if alloc, p := reconcilePinned(t, hugePrefix); p != nil || alloc < 256<<20 {
		t.Fatalf("%d-byte message: allocated %d bytes, panic %v; want >= 256 MiB", len(hugePrefix)/2, alloc, p)
	}
	if alloc, p := reconcilePinned(t, hugeIDList); p != nil || alloc < 32<<20 {
		t.Fatalf("%d-byte message: allocated %d bytes, panic %v; want >= 32 MiB", len(hugeIDList)/2, alloc, p)
	}
	if _, p := reconcilePinned(t, wrappedLength); p == nil {
		t.Fatal("wrapped varint length did not panic in the pinned decoder")
	}
	for _, m := range []string{hugePrefix, hugeIDList, wrappedLength} {
		if Check(m) != Invalid {
			t.Fatalf("validator accepted %s", m)
		}
	}
}

// TestPinnedKhatruEnvelopeParserPanics documents why khatru's own NIP-77
// switch must stay off: with Negentropy set, khatru hands every unknown label
// to nip77.ParseNegMessage in a goroutine without recover, and this frame
// makes it slice out of range, which would end the process.
func TestPinnedKhatruEnvelopeParserPanics(t *testing.T) {
	const frame = `[,""]`
	if _, err := nostr.ParseMessage(frame); err != nostr.UnknownLabel {
		t.Fatalf("ParseMessage(%q) = %v, want UnknownLabel", frame, err)
	}
	panicked := func() (p any) {
		defer func() { p = recover() }()
		nip77.ParseNegMessage(frame)
		return nil
	}()
	if panicked == nil {
		t.Fatal("pinned ParseNegMessage no longer panics on a short frame")
	}
}

func TestCheckAcceptsRealExchanges(t *testing.T) {
	client, server := vector.New(), vector.New()
	for i := 0; i < 300; i++ {
		var id nostr.ID
		id[0], id[1] = byte(i), byte(i>>8)
		if i%3 != 0 {
			client.Insert(nostr.Timestamp(1000+i/7), id)
		}
		if i%5 != 0 {
			server.Insert(nostr.Timestamp(1000+i/7), id)
		}
	}
	client.Seal()
	server.Seal()
	c := negentropy.New(client, 4096, true, true)
	s := negentropy.New(server, 4096, false, false)
	go func() {
		for range c.Haves {
		}
	}()
	go func() {
		for range c.HaveNots {
		}
	}()
	m := c.Start()
	for round := 0; m != ""; round++ {
		if round > 50 || !ValidMessage(m) {
			t.Fatalf("round %d: client message rejected", round)
		}
		reply, err := s.Reconcile(m)
		if err != nil || !ValidMessage(reply) {
			t.Fatalf("round %d: server reply rejected: %v", round, err)
		}
		if m, err = c.Reconcile(reply); err != nil {
			t.Fatal(err)
		}
	}
	if !ValidMessage("61") {
		t.Fatal("a version-only message (nothing left to reconcile) must be valid")
	}
}

func TestCheckRejectsInconsistentLengths(t *testing.T) {
	id := bytes.Repeat([]byte{7}, 32)
	cases := map[string]string{
		"empty":                 "",
		"odd hex":               "6",
		"not hex":               "zz",
		"unknown version":       "00",
		"prefix longer than 32": msg(varint(1), varint(33), bytes.Repeat([]byte{1}, 33), varint(0)),
		"prefix past the end":   msg(varint(1), varint(8), []byte{1, 2}),
		"fingerprint truncated": msg(varint(1), varint(0), varint(1), []byte{1, 2, 3}),
		"id count past the end": msg(varint(1), varint(0), varint(2), varint(2), id),
		"unknown mode":          msg(varint(1), varint(0), varint(3)),
		"missing mode":          msg(varint(1), varint(0)),
		"bytes after infinity":  msg(varint(0), varint(0), varint(0), []byte{0}),
		"finite after infinity": msg(varint(0), varint(0), varint(0), varint(5), varint(0), varint(0)),
		"infinity with prefix":  msg(varint(0), varint(1), []byte{1}, varint(0)),
		"descending bound":      msg(varint(5), varint(1), []byte{9}, varint(0), varint(1), varint(1), []byte{1}, varint(0)),
		"timestamp overflow":    msg(varint(1<<62+1), varint(0), varint(0), varint(1<<62+1), varint(0), varint(0)),
		"varint too long":       msg(bytes.Repeat([]byte{0x80}, 9), []byte{1}),
	}
	for name, m := range cases {
		if ValidMessage(m) {
			t.Errorf("%s: accepted %q", name, m)
		}
	}
	if Check("62") != UnsupportedVersion || Check(msg(varint(0), varint(0), varint(0))) != Valid {
		t.Fatal("version negotiation or a bare skip-to-infinity was misclassified")
	}
	// What the pinned library sends at its frame-size limit: an infinity
	// IdList range followed by an empty infinity fingerprint range.
	if Check(msg(varint(0), varint(0), varint(2), varint(1), id, varint(0), varint(0), varint(1), bytes.Repeat([]byte{3}, 16))) != Valid {
		t.Fatal("a trailing empty infinity range must be accepted")
	}
}
