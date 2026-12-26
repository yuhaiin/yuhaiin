package helper

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadFrame(t *testing.T) {
	// frame returns a request line of exactly size bytes, newline included.
	frame := func(size int) string {
		const head, tail = `{"id":1,"op":"`, "\"}\n"
		return head + strings.Repeat("x", size-len(head)-len(tail)) + tail
	}
	size := bufio.NewReader(nil).Size()

	t.Run("frames around the buffer size", func(t *testing.T) {
		sizes := []int{64, size - 1, size, size + 1, 2 * size, 3*size + 7, 1 << 20, maxFrame, 64}
		var in strings.Builder
		for _, n := range sizes {
			in.WriteString(frame(n))
		}
		r := bufio.NewReader(strings.NewReader(in.String()))
		for _, n := range sizes {
			var req Request
			if err := readFrame(r, &req); err != nil {
				t.Fatalf("frame of %d bytes: %v", n, err)
			}
			if want := n - len(`{"id":1,"op":""}`) - 1; req.ID != 1 || len(req.Op) != want {
				t.Fatalf("frame of %d bytes: id %d, op length %d", n, req.ID, len(req.Op))
			}
		}
		if err := readFrame(r, &Request{}); !errors.Is(err, io.EOF) {
			t.Fatalf("after the last frame: %v, want EOF", err)
		}
	})

	t.Run("too large", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader(frame(maxFrame + 1)))
		if err := readFrame(r, &Request{}); err == nil || err.Error() != "message too large" {
			t.Fatalf("err = %v, want message too large", err)
		}
	})

	t.Run("cut off", func(t *testing.T) {
		for _, n := range []int{64, 2 * size} {
			r := bufio.NewReader(strings.NewReader(strings.TrimSuffix(frame(n), "\n")))
			if err := readFrame(r, &Request{}); !errors.Is(err, io.EOF) {
				t.Fatalf("%d bytes without a newline: %v, want EOF", n, err)
			}
		}
	})
}
