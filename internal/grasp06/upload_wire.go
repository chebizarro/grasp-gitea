package grasp06

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

var errUploadProtocol = errors.New("invalid submission upload protocol")

// GRASP-06 serves accepted tips, not arbitrary object IDs. Inspect every v0
// want independently of the Git hideRefs mask and deny unadvertised OIDs.
func filterNegotiation(wire []byte, tips map[string]string) ([]byte, error) {
	filtered := make([]byte, 0, len(wire))
	allowed := map[string]bool{}
	for _, oid := range tips {
		allowed[oid] = true
	}
	for len(wire) > 0 {
		if len(wire) < 4 {
			return nil, errUploadProtocol
		}
		n, e := strconv.ParseUint(string(wire[:4]), 16, 16)
		if e != nil || n > uint64(len(wire)) {
			return nil, errUploadProtocol
		}
		if n == 0 {
			filtered = append(filtered, wire[:4]...)
			wire = wire[4:]
			continue
		}
		if n < 4 {
			return nil, errUploadProtocol
		}
		packet := wire[:n]
		p := packet[4:]
		wire = wire[n:]
		if bytes.HasPrefix(p, []byte("want ")) {
			oid, _, _ := strings.Cut(strings.TrimSpace(string(p[5:])), " ")
			if !allowed[oid] {
				return nil, errUploadProtocol
			}
		}
		// Unknown haves can otherwise produce ACKs for hidden objects in a
		// shared on-disk object graph. Prefer a full pack to that disclosure.
		if bytes.HasPrefix(p, []byte("have ")) && !allowed[strings.TrimSpace(string(p[5:]))] {
			continue
		}
		filtered = append(filtered, packet...)
	}
	return filtered, nil
}

// uploadWire streams pack bytes and protocol negotiation but never forwards
// Git's progress/error text (it can include process-local paths). The handler
// speaks stateless v0; unframed bytes are allowed only after a PACK signature.
type uploadWire struct {
	dst     io.Writer
	pending []byte
	rawPack bool
}

func (w *uploadWire) Write(p []byte) (int, error) {
	if w.rawPack {
		return w.dst.Write(p)
	}
	n := len(p)
	w.pending = append(w.pending, p...)
	for len(w.pending) >= 4 {
		if bytes.Equal(w.pending[:4], []byte("PACK")) {
			w.rawPack = true
			_, err := w.dst.Write(w.pending)
			w.pending = nil
			return n, err
		}
		size, err := strconv.ParseUint(string(w.pending[:4]), 16, 16)
		if err != nil || (size > 0 && size < 4) {
			return 0, errUploadProtocol
		}
		if size == 0 {
			size = 4
		}
		if uint64(len(w.pending)) < size {
			break
		}
		line := w.pending[:size]
		w.pending = w.pending[size:]
		if len(line) == 4 {
			if _, e := w.dst.Write(line); e != nil {
				return 0, e
			}
			continue
		}
		switch line[4] {
		case 1:
			if _, e := w.dst.Write(line); e != nil {
				return 0, e
			}
		case 2:
			// Suppress arbitrary subprocess progress.
		case 3:
			if err = uploadPkt(w.dst, "\x03submission Git upload refused\n"); err != nil {
				return 0, err
			}
		default:
			text := string(line[4:])
			if strings.HasPrefix(text, "ERR ") {
				if err = uploadPkt(w.dst, "ERR submission Git upload refused\n"); err != nil {
					return 0, err
				}
				continue
			}
			fields := strings.Fields(text)
			if text != "NAK\n" {
				if len(fields) < 2 || len(fields) > 3 || !fullHex(fields[1], 40) {
					return 0, errUploadProtocol
				}
				switch fields[0] {
				case "ACK", "shallow", "unshallow":
				default:
					return 0, errUploadProtocol
				}
				if len(fields) == 3 && (fields[0] != "ACK" || (fields[2] != "common" && fields[2] != "continue" && fields[2] != "ready")) {
					return 0, errUploadProtocol
				}
			}
			// Serialize only validated fields, not arbitrary whitespace or control bytes.
			if err = uploadPkt(w.dst, strings.Join(fields, " ")+"\n"); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}
func uploadPkt(w io.Writer, p string) error {
	_, err := fmt.Fprintf(w, "%04x%s", len(p)+4, p)
	return err
}
