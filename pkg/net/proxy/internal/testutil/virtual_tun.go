package testutil

import (
	"context"
	"io"
	"sync"
)

// VirtualTUN is an in-memory inner packet device.
type VirtualTUN struct {
	in    chan []byte
	out   chan []byte
	done  chan struct{}
	close sync.Once
}

func NewVirtualTUN() *VirtualTUN {
	return &VirtualTUN{in: make(chan []byte, 4), out: make(chan []byte, 4), done: make(chan struct{})}
}

// Send sends one packet from the local stack into the VPN.
func (t *VirtualTUN) Send(packet []byte) error {
	copyPacket := append([]byte(nil), packet...)
	select {
	case t.in <- copyPacket:
		return nil
	case <-t.done:
		return io.ErrClosedPipe
	}
}

// Receive returns one packet from the VPN, or ctx's error if it does not arrive.
func (t *VirtualTUN) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-t.out:
		return packet, nil
	case <-t.done:
		return nil, io.ErrClosedPipe
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (t *VirtualTUN) Read(p []byte) (int, error) {
	select {
	case packet := <-t.in:
		return copy(p, packet), nil
	case <-t.done:
		return 0, io.ErrClosedPipe
	}
}

func (t *VirtualTUN) Write(p []byte) (int, error) {
	packet := append([]byte(nil), p...)
	select {
	case t.out <- packet:
		return len(p), nil
	case <-t.done:
		return 0, io.ErrClosedPipe
	}
}

func (t *VirtualTUN) Close() error {
	t.close.Do(func() { close(t.done) })
	return nil
}
