package http2

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/register"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/pipe"
	"github.com/Asutorufa/yuhaiin/pkg/net/relay"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
)

type Server struct {
	listener net.Listener
	http     *http.Server

	closedCtx context.Context
	close     context.CancelFunc
	closeOnce sync.Once
	closeErr  error

	connChan chan net.Conn
	id       atomic.Uint64
}

type ServerConfig = contractinbound.HTTP2Transport

func init() {
	register.RegisterTransport(contractinbound.TransportHTTP2, NewServer)
}

func NewServer(_ ServerConfig, ii netapi.Listener) (netapi.Listener, error) {
	return netapi.NewListener(newServer(ii), ii), nil
}

func newServer(lis net.Listener) *Server {
	ctx, cancel := context.WithCancel(context.Background())

	// The preceding transports handle TLS independently. This layer always
	// accepts HTTP/2 prior knowledge, regardless of their ALPN configuration.
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)

	h := &Server{
		listener:  lis,
		closedCtx: ctx,
		close:     cancel,
		connChan:  make(chan net.Conn, 20),
	}

	h.http = &http.Server{
		Handler:   h,
		Protocols: protocols,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: int(^uint(0) >> 1),
			MaxReadFrameSize:     pool.DefaultSize,
		},
		BaseContext: func(net.Listener) context.Context {
			return h.closedCtx
		},
		IdleTimeout: time.Minute,
	}

	go func() {
		err := h.http.Serve(netapi.WithoutTLSMetadata(lis))
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
			select {
			case <-h.closedCtx.Done():
				return
			default:
			}
			log.Error("serve http2.v2 failed", "err", err)
		}
		h.close()
	}()

	return h
}

func (h *Server) Accept() (net.Conn, error) {
	select {
	case conn := <-h.connChan:
		return conn, nil
	case <-h.closedCtx.Done():
		return nil, net.ErrClosed
	}
}

func (h *Server) Addr() net.Addr {
	if h.listener != nil {
		return h.listener.Addr()
	}
	return netapi.EmptyAddr
}

func (h *Server) Close() error {
	h.closeOnce.Do(func() {
		h.close()
		h.closeErr = h.http.Close()
	})
	return h.closeErr
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}

	c1, c2 := pipe.Pipe()
	defer c1.Close() // Also release the request relay when response writes fail.
	c2.SetLocalAddr(s.Addr())
	c2.SetRemoteAddr(&addr{addr: r.RemoteAddr, id: s.id.Add(1)})

	select {
	case <-r.Context().Done():
		_ = c1.Close()
		_ = c2.Close()
		return
	case <-s.closedCtx.Done():
		_ = c1.Close()
		_ = c2.Close()
		return
	case s.connChan <- c2:
	}

	go func() {
		_, err := relay.Copy(c1, r.Body)
		if err != nil {
			if isExpectedRequestRelayError(err) {
				log.Debug("http2.v2 relay request ended", "err", err)
			} else {
				log.Error("http2.v2 relay request failed", "err", err)
			}
		}
		_ = c1.Close()
	}()

	_, err := relay.Copy(&flusher{w: w}, c1)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) && !errors.Is(err, net.ErrClosed) {
		log.Error("http2.v2 flush response failed", "err", err)
	}
}

// isExpectedRequestRelayError reports normal request-stream termination.
// net/http can close r.Body when ServeHTTP returns, while the copy goroutine
// is still reading it. The internal HTTP/2 error has no exported sentinel.
func isExpectedRequestRelayError(err error) bool {
	if err == nil ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.Canceled) {
		return true
	}

	switch err.Error() {
	case "client disconnected", "body closed by handler":
		return true
	}
	return strings.Contains(err.Error(), "stream error:")
}

type flusher struct {
	w http.ResponseWriter
}

func (f *flusher) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if flush, ok := f.w.(http.Flusher); ok {
		flush.Flush()
	}
	return n, err
}
