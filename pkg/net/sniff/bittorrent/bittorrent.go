package bittorrent

import (
	"encoding/binary"
	"errors"
)

type SniffHeader struct{}

func (h *SniffHeader) Protocol() string {
	return "bittorrent"
}

func (h *SniffHeader) Domain() string {
	return ""
}

var errNotBittorrent = errors.New("not bittorrent header")
var ErrNoClue = errors.New("no rule")

func SniffBittorrent(b []byte) (*SniffHeader, error) {
	if len(b) < 20 {
		return nil, ErrNoClue
	}

	if b[0] == 19 && string(b[1:20]) == "BitTorrent protocol" {
		return &SniffHeader{}, nil
	}

	return nil, errNotBittorrent
}

const (
	utpHeaderLen = 20
	// ST_SYN (4) in the high nibble, protocol version 1 in the low one.
	utpSynVersion1 = 4<<4 | 1
)

// SniffUTP reports whether b is the SYN that opens a uTP (BEP 29) connection.
//
// Only SYN is accepted. A match routes the flow directly, and the other types
// have no reliable signature: a WireGuard handshake initiation starts like a
// valid ST_DATA header. The timestamp does not help either, because its clock
// has an arbitrary epoch and wraps every 71 minutes. A SYN has received nothing
// yet, so its timestamp difference and ack number are zero.
func SniffUTP(b []byte) (*SniffHeader, error) {
	if len(b) < utpHeaderLen {
		return nil, ErrNoClue
	}

	if b[0] != utpSynVersion1 ||
		binary.BigEndian.Uint32(b[8:12]) != 0 || // timestamp_difference_microseconds
		binary.BigEndian.Uint16(b[18:20]) != 0 { // ack_nr
		return nil, errNotBittorrent
	}

	// Extensions follow the fixed header as [next type, length, data...]. Known
	// types are 1 (selective ack) and 2 (extension bits).
	extension, rest := b[1], b[utpHeaderLen:]
	for extension != 0 {
		if extension > 2 {
			return nil, errNotBittorrent
		}
		if len(rest) < 2 || len(rest)-2 < int(rest[1]) {
			return nil, errNotBittorrent
		}
		extension, rest = rest[0], rest[2+int(rest[1]):]
	}

	return &SniffHeader{}, nil
}
