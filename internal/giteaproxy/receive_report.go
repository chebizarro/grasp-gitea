package giteaproxy

import (
	"bytes"
	"strconv"
)

// receiveReportCommitted recognizes report-status and report-status-v2,
// including when their packet stream is sent on sideband channel 1. Channel
// 2 progress and channel 3 errors cannot be mistaken for committed updates.
func receiveReportCommitted(report []byte) bool {
	var band []byte
	if len(report) >= 5 && report[4] >= 1 && report[4] <= 3 {
		for len(report) != 0 {
			packet, rest, ok := receivePacket(report)
			if !ok {
				return false
			}
			if len(packet) > 0 && packet[0] == 1 {
				band = append(band, packet[1:]...)
			}
			report = rest
		}
		report = band
	}
	unpack, report, ok := receivePacket(report)
	if !ok || !bytes.Equal(bytes.TrimSuffix(unpack, []byte("\n")), []byte("unpack ok")) {
		return false
	}
	for len(report) != 0 {
		packet, rest, ok := receivePacket(report)
		if !ok || len(packet) == 0 {
			return false
		}
		if bytes.HasPrefix(packet, []byte("ok refs/")) {
			return true
		}
		report = rest
	}
	return false
}

func receivePacket(input []byte) (packet, rest []byte, ok bool) {
	if len(input) < 4 {
		return nil, nil, false
	}
	n, err := strconv.ParseUint(string(input[:4]), 16, 16)
	if err != nil {
		return nil, nil, false
	}
	if n == 0 {
		return nil, input[4:], true
	}
	if n < 4 || n > uint64(len(input)) {
		return nil, nil, false
	}
	return input[4:n], input[n:], true
}
