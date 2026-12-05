package negserver

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// clientFrame builds a masked client-to-server websocket frame.
func clientFrame(fin bool, opcode byte, payload []byte) []byte {
	b0 := opcode
	if fin {
		b0 |= 0x80
	}
	out := []byte{b0}
	switch n := len(payload); {
	case n < 126:
		out = append(out, 0x80|byte(n))
	case n < 1<<16:
		out = append(out, 0x80|126)
		out = binary.BigEndian.AppendUint16(out, uint16(n))
	default:
		out = append(out, 0x80|127)
		out = binary.BigEndian.AppendUint64(out, uint64(n))
	}
	mask := [4]byte{0x37, 0xfa, 0x21, 0x3d}
	out = append(out, mask[:]...)
	for i, b := range payload {
		out = append(out, b^mask[i%4])
	}
	return out
}

func text(s string) []byte { return clientFrame(true, 1, []byte(s)) }

func newSplice(t *testing.T, limit int, attached bool, stream []byte, chunked bool) (*spliceConn, *client) {
	limits := DefaultLimits()
	limits.MaxFrameBytes = limit
	h := newHarness(t, limits, 3)
	c := h.connect()
	sp := &splice{limit: limit}
	if attached {
		sp.conn.Store(c.conn)
	}
	var src io.Reader = bytes.NewReader(stream)
	if chunked {
		src = iotest.OneByteReader(src)
	}
	return &spliceConn{src: src, sp: sp}, c
}

// readAll reads in small, uneven pieces, as a bufio reader might.
func readAll(sc *spliceConn) ([]byte, error) {
	var out []byte
	p := make([]byte, 7)
	for {
		n, err := sc.Read(p)
		out = append(out, p[:n]...)
		if err != nil {
			return out, err
		}
	}
}

func passthroughCorpus() []byte {
	big := bytes.Repeat([]byte("x"), 70000)
	mid := bytes.Repeat([]byte("y"), 300)
	unmasked := []byte{0x81, 0x05, 'h', 'e', 'l', 'l', 'o'}
	return bytes.Join([][]byte{
		text(`["REQ","r",{"kinds":[1]}]`),
		clientFrame(true, 2, []byte(`["EVENT",{}]`)),
		clientFrame(true, 9, []byte("ping")),
		clientFrame(true, 10, nil),
		clientFrame(true, 1, nil),
		// A fragmented ordinary message with a ping between fragments.
		clientFrame(false, 1, []byte(`["COUNT",`)),
		clientFrame(true, 9, nil),
		clientFrame(true, 0, []byte(`"c",{}]`)),
		// An ordinary label split across fragments.
		clientFrame(false, 1, []byte(`[`)),
		clientFrame(false, 0, []byte(`"RE`)),
		clientFrame(true, 0, []byte(`Q","s",{}]`)),
		// Labels that are not NIP-77 client frames.
		text(`["NEG-ERR","x","y"]`),
		text(`["NEG-OPENX","x"]`),
		text(`[` + strings.Repeat(" ", 300) + `"NEG-MSG","pad","61"]`),
		text(`{"NEG-OPEN":1}`),
		clientFrame(true, 1, mid),
		clientFrame(true, 1, big),
		// Anomalies khatru must see and handle itself.
		{0xc1, 0x80, 0, 0, 0, 0}, // RSV1
		unmasked,
		clientFrame(true, 3, []byte("reserved opcode")),
		clientFrame(true, 0, []byte("stray continuation")),
		clientFrame(true, 8, []byte{0x03, 0xe8}),
	}, nil)
}

func TestSplicePassesEveryOtherByteUnchanged(t *testing.T) {
	corpus := passthroughCorpus()
	for _, chunked := range []bool{false, true} {
		sc, c := newSplice(t, 512000, true, corpus, chunked)
		out, err := readAll(sc)
		if !errors.Is(err, io.EOF) || !bytes.Equal(out, corpus) {
			t.Fatalf("chunked=%v: %d of %d bytes, err %v", chunked, len(out), len(corpus), err)
		}
		select {
		case f := <-c.out:
			t.Fatalf("a non-NIP-77 frame reached the server: %v", f)
		default:
		}
	}
}

func TestSpliceRemovesNegentropyMessages(t *testing.T) {
	open, _ := json.Marshal([]any{"NEG-OPEN", "n", map[string]any{"kinds": []int{1}}, emptyStart()})
	req := text(`["REQ","r",{}]`)
	ping := clientFrame(true, 9, []byte("p"))
	stream := bytes.Join([][]byte{
		req,
		// NEG-OPEN in three fragments with a ping between: the ping still
		// reaches khatru, in place.
		clientFrame(false, 1, open[:14]),
		ping,
		clientFrame(false, 0, open[14:30]),
		clientFrame(true, 0, open[30:]),
		text(` [ "NEG-CLOSE" , "n" ]`),
		// The label itself split across fragments, with a ping between.
		clientFrame(false, 1, []byte(`[ "NE`)),
		ping,
		clientFrame(true, 0, []byte(`G-CLOSE","n"]`)),
		req,
	}, nil)
	want := bytes.Join([][]byte{req, ping, ping, req}, nil)
	for _, chunked := range []bool{false, true} {
		sc, c := newSplice(t, 512000, true, stream, chunked)
		out, err := readAll(sc)
		if !errors.Is(err, io.EOF) || !bytes.Equal(out, want) {
			t.Fatalf("chunked=%v: khatru saw %q, err %v", chunked, out, err)
		}
		c.expect("NEG-MSG", "n", "")
	}
}

func TestSpliceOversizedNegentropyFrame(t *testing.T) {
	big := `["NEG-MSG","huge","61` + strings.Repeat("00", 400) + `"]`
	req := text(`["REQ","r",{}]`)
	stream := bytes.Join([][]byte{text(big), req}, nil)
	sc, c := newSplice(t, 300, true, stream, false)
	out, err := readAll(sc)
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, req) {
		t.Fatalf("khatru saw %q, err %v", out, err)
	}
	c.expect("NEG-ERR", "huge", "blocked:")
	if len(sc.payload) != 0 {
		t.Fatal("oversized payload retained")
	}
}

func TestSpliceProtocolErrorInsideNegentropyMessage(t *testing.T) {
	req := text(`["REQ","r",{}]`)
	stream := bytes.Join([][]byte{req, clientFrame(false, 1, []byte(`["NEG-MSG","a",`)), req}, nil)
	sc, _ := newSplice(t, 512000, true, stream, false)
	out, err := readAll(sc)
	if !errors.Is(err, errProtocol) || !bytes.Equal(out, req) {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestSpliceUnattachedPassesNegentropyToKhatru(t *testing.T) {
	stream := text(`["NEG-OPEN","a",{},"61"]`)
	sc, _ := newSplice(t, 512000, false, stream, false)
	out, err := readAll(sc)
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, stream) {
		t.Fatalf("got %q, %v", out, err)
	}
}

func TestSpliceIncompleteHeldFrameIsDelivered(t *testing.T) {
	frame := text(`["REQ","r",{}]`)
	sc, _ := newSplice(t, 512000, true, frame[:9], false)
	out, err := readAll(sc)
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, frame[:9]) {
		t.Fatalf("got %q, %v", out, err)
	}
}

// While a label is unread, control frames are not held behind data
// fragments: a client waiting for a pong before continuing is not stalled.
func TestSpliceControlFramesOvertakeUnclassifiedFragments(t *testing.T) {
	first := clientFrame(false, 1, []byte(`[`))
	ping := clientFrame(true, 9, []byte("p"))
	rest := clientFrame(true, 0, []byte(`"REQ","x",{}]`))
	sc, _ := newSplice(t, 512000, true, bytes.Join([][]byte{first, ping}, nil), false)
	out, err := readAll(sc)
	// The ping is delivered before the stream ends; the undecided fragment
	// is released, unchanged, at end of stream.
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, append(append([]byte{}, ping...), first...)) {
		t.Fatalf("got %q, %v", out, err)
	}
	sc, _ = newSplice(t, 512000, true, bytes.Join([][]byte{first, ping, rest}, nil), false)
	out, err = readAll(sc)
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, bytes.Join([][]byte{ping, first, rest}, nil)) {
		t.Fatalf("got %q, %v", out, err)
	}
}

// Empty continuation frames cannot grow the held buffer without bound.
func TestSpliceHoldIsBounded(t *testing.T) {
	stream := clientFrame(false, 1, []byte(`[`))
	for range 400 {
		stream = append(stream, clientFrame(false, 0, nil)...)
	}
	stream = append(stream, clientFrame(true, 0, []byte(`"NEG-OPEN","x",{},"61"]`))...)
	sc, c := newSplice(t, 512000, true, stream, true)
	out, err := readAll(sc)
	if !errors.Is(err, io.EOF) || !bytes.Equal(out, stream) {
		t.Fatalf("%d of %d bytes, %v", len(out), len(stream), err)
	}
	if len(sc.hold) != 0 || cap(sc.hold) > 2*holdMax {
		t.Fatalf("hold grew to %d", cap(sc.hold))
	}
	select {
	case f := <-c.out:
		t.Fatalf("server answered %v", f)
	default:
	}
}
