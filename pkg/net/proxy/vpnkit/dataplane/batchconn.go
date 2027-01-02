package dataplane

import (
	"net"

	xipv4 "golang.org/x/net/ipv4"
)

// BatchReader reads several datagrams of a UDP socket with one system call on
// platforms that have recvmmsg, and one at a time elsewhere.
type BatchReader struct {
	conn     *xipv4.PacketConn
	messages []xipv4.Message
}

func NewBatchReader(conn *net.UDPConn) *BatchReader {
	return &BatchReader{conn: xipv4.NewPacketConn(conn)}
}

// ReadBatch receives up to len(bufs) datagrams, one per entry of bufs, with as
// few syscalls as the platform allows. It returns the number of datagrams read
// and writes their lengths into the first n entries of sizes (which must be at
// least len(bufs) long).
func (b *BatchReader) ReadBatch(bufs [][]byte, sizes []int) (n int, err error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	if cap(b.messages) < len(bufs) {
		b.messages = make([]xipv4.Message, len(bufs))
	}
	messages := b.messages[:len(bufs)]
	for i := range bufs {
		messages[i].Buffers = append(messages[i].Buffers[:0], bufs[i])
	}
	n, err = b.conn.ReadBatch(messages, 0)
	for i := range n {
		sizes[i] = messages[i].N
	}
	return n, err
}
