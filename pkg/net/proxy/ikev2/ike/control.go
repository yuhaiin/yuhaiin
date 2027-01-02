package ike

import "context"

// Attach puts the client into post-handshake control mode: control exchanges
// (rekey, roam) now read the datagrams the data path feeds in through Deliver
// rather than reading the socket, which the data path now owns. It is called
// once, after Connect, before the caller starts pumping the data path.
func (c *Client) Attach() {
	c.inbox = make(chan []byte, 32)
	c.attached.Store(true)
}

// Deliver hands one received IKE datagram (the message bytes, the non-ESP
// marker already stripped) to whichever control exchange is awaiting a
// response. It never blocks: if no exchange is waiting the datagram is dropped,
// which is correct — an unmatched IKE message post-handshake is a retransmit or
// an unsolicited notify we do not act on. Safe to call from the data-path read
// loop.
func (c *Client) Deliver(pkt []byte) {
	if !c.attached.Load() {
		return
	}
	select {
	case c.inbox <- pkt:
	default:
	}
}

// recvControl reads one delivered datagram, honouring ctx's deadline. It is the
// attached-mode counterpart of readMessage.
func (c *Client) recvControl(ctx context.Context) func() ([]byte, error) {
	return func() ([]byte, error) {
		select {
		case pkt := <-c.inbox:
			return pkt, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
