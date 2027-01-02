package bittorrent

import (
	"encoding/binary"
	"testing"
)

// utpPacket builds a BEP 29 header followed by tail.
func utpPacket(kind, extension byte, timestamp, difference uint32, ack uint16, tail ...byte) []byte {
	b := make([]byte, 20, 20+len(tail))
	b[0] = kind<<4 | 1
	b[1] = extension
	binary.BigEndian.PutUint16(b[2:], 0x1234) // connection_id
	binary.BigEndian.PutUint32(b[4:], timestamp)
	binary.BigEndian.PutUint32(b[8:], difference)
	binary.BigEndian.PutUint32(b[12:], 1<<20) // wnd_size
	binary.BigEndian.PutUint16(b[16:], 1)     // seq_nr
	binary.BigEndian.PutUint16(b[18:], ack)
	return append(b, tail...)
}

func TestSniffUTP(t *testing.T) {
	const syn = 4

	wireguardInitiation := make([]byte, 148)
	wireguardInitiation[0] = 1

	stunResponse := make([]byte, 32)
	stunResponse[0], stunResponse[1], stunResponse[3] = 1, 1, 12
	binary.BigEndian.PutUint32(stunResponse[4:], 0x2112a442)

	badVersion := utpPacket(syn, 0, 1, 0, 0)
	badVersion[0] = syn<<4 | 2

	for _, test := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		// The sender's clock has an arbitrary epoch, so any timestamp is valid.
		{"syn with zero timestamp", utpPacket(syn, 0, 0, 0, 0), true},
		{"syn with maximum timestamp", utpPacket(syn, 0, 1<<32-1, 0, 0), true},
		{"syn with extension bits", utpPacket(syn, 2, 1, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0), true},
		{"syn with chained extensions", utpPacket(syn, 1, 1, 0, 0, 2, 4, 0, 0, 0, 0, 0, 1, 0), true},

		{"syn with timestamp difference", utpPacket(syn, 0, 1, 1, 0), false},
		{"syn with ack", utpPacket(syn, 0, 1, 0, 1), false},
		{"unknown extension", utpPacket(syn, 3, 1, 0, 0, 0, 0), false},
		{"missing extension", utpPacket(syn, 1, 1, 0, 0), false},
		{"truncated extension", utpPacket(syn, 1, 1, 0, 0, 0, 4, 0), false},
		{"wrong version", badVersion, false},
		{"data packet", utpPacket(0, 0, 1, 0, 0), false},
		{"short packet", utpPacket(syn, 0, 1, 0, 0)[:19], false},
		{"empty packet", nil, false},
		{"wireguard handshake initiation", wireguardInitiation, false},
		{"stun binding response", stunResponse, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := SniffUTP(test.packet)
			if got := err == nil; got != test.want {
				t.Fatalf("match = %v (err %v), want %v", got, err, test.want)
			}
		})
	}
}
