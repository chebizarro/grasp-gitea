package negserver

import (
	"bytes"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip77/negentropy"
	"fiatjaf.com/nostr/nip77/negentropy/storage/vector"
)

func reconcilers() (*negentropy.Negentropy, *negentropy.Negentropy, func()) {
	v := vector.New()
	for i := range 300 {
		var id nostr.ID
		id[0], id[1], id[2] = byte(i), byte(i>>8), byte(i*7)
		v.Insert(nostr.Timestamp(1000+i/4), id)
	}
	v.Seal()
	server := negentropy.New(v, 4096, false, false)
	client := negentropy.New(v, 4096, true, true)
	stop := make(chan struct{})
	for _, ch := range []chan nostr.ID{client.Haves, client.HaveNots} {
		go func() {
			for {
				select {
				case <-ch:
				case <-stop:
					return
				}
			}
		}()
	}
	client.Start() // initialize as the client role
	return server, client, func() { close(stop) }
}

// accepted asserts the invariant the server relies on: a message Check
// accepts is safe for Reconcile in both roles (no panic, no error that the
// validator should have caught), and the server's reply is itself valid.
func accepted(t *testing.T, m string) {
	t.Helper()
	if Check(m) != Valid {
		return
	}
	server, client, stop := reconcilers()
	defer stop()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("Check accepted %s but Reconcile panicked: %v", m, p)
		}
	}()
	out, err := server.Reconcile(m)
	if err != nil {
		t.Fatalf("Check accepted %s but the server refused it: %v", m, err)
	}
	if out != "" && !ValidMessage(out) {
		t.Fatalf("server reply %s to %s is not valid", out, m)
	}
	if _, err := client.Reconcile(m); err != nil {
		t.Fatalf("Check accepted %s but the client refused it: %v", m, err)
	}
}

// genMessage builds a message that follows the V1 grammar, with random
// bounds, prefixes, modes and payloads.
func genMessage(r *rand.Rand) string {
	var b bytes.Buffer
	b.WriteByte(negentropy.ProtocolVersion)
	ts := int64(0)
	for i := r.IntN(12); i >= 0; i-- {
		last := i == 0 && r.IntN(2) == 0
		if last {
			negentropy.WriteVarInt(&b, 0)
			negentropy.WriteVarInt(&b, 0)
		} else {
			delta := int64(r.IntN(3)) * int64(r.IntN(500)+1)
			ts += delta
			negentropy.WriteVarInt(&b, uint64(delta)+1)
			n := 1 + r.IntN(32)
			if delta > 0 {
				n = r.IntN(33)
			}
			prefix := make([]byte, n)
			for j := range prefix {
				prefix[j] = byte(r.IntN(256))
			}
			if n > 0 {
				prefix[0] = byte(0x80 - i) // ascending at equal timestamps
			}
			negentropy.WriteVarInt(&b, uint64(n))
			b.Write(prefix)
		}
		mode := r.IntN(3)
		negentropy.WriteVarInt(&b, uint64(mode))
		switch mode {
		case 1:
			fp := make([]byte, negentropy.FingerprintSize)
			for j := range fp {
				fp[j] = byte(r.IntN(256))
			}
			b.Write(fp)
		case 2:
			k := r.IntN(5)
			negentropy.WriteVarInt(&b, uint64(k))
			for range k {
				id := make([]byte, 32)
				for j := range id {
					id[j] = byte(r.IntN(256))
				}
				b.Write(id)
			}
		}
		if last {
			break
		}
	}
	return hex.EncodeToString(b.Bytes())
}

func TestCheckedMessagesAreSafeToReconcile(t *testing.T) {
	r := rand.New(rand.NewPCG(77, 1))
	valid := 0
	for range 20000 {
		m := genMessage(r)
		if Check(m) == Valid {
			valid++
		}
		accepted(t, m)
		// Single-byte corruptions must be either refused or still safe.
		raw, _ := hex.DecodeString(m)
		raw[r.IntN(len(raw))] ^= byte(1 + r.IntN(255))
		accepted(t, hex.EncodeToString(raw))
	}
	if valid < 10000 {
		t.Fatalf("generator produced only %d valid messages", valid)
	}
}

func FuzzCheckedMessagesAreSafeToReconcile(f *testing.F) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 64 {
		raw, _ := hex.DecodeString(genMessage(r))
		f.Add(raw)
	}
	for _, m := range []string{hugePrefix, hugeIDList, wrappedLength, "61", "62"} {
		raw, _ := hex.DecodeString(m)
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		accepted(t, hex.EncodeToString(raw))
	})
}
