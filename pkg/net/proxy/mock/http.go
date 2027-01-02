//nolint:unused // listenerWrap is retained for optional HTTP protocol detection.
package mock

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"time"
	"unsafe"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"

	"github.com/Asutorufa/yuhaiin/pkg/configuration"
	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	shttp "github.com/Asutorufa/yuhaiin/pkg/net/sniff/http"
	"github.com/Asutorufa/yuhaiin/pkg/pool"
	"github.com/Asutorufa/yuhaiin/pkg/register"
)

func init() {
	register.RegisterTransport(contractinbound.TransportHTTPMock, NewServer)
	register.RegisterProtocol("http_mock", NewClient)
}

var mockData = "GET / HTTP/1.1\r\nHost: www.speedtest.cn\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"

type client struct {
	netapi.Proxy
}

type Config = contractnode.HTTPMock

func NewClient(_ Config, p netapi.Proxy) (netapi.Proxy, error) {
	return &client{Proxy: p}, nil
}

func (h *client) Conn(ctx context.Context, s netapi.Address) (net.Conn, error) {
	conn, err := h.Proxy.Conn(ctx, s)
	if err != nil {
		return nil, err
	}

	_, err = conn.Write([]byte(mockData))
	if err != nil {
		return nil, err
	}

	return conn, nil
}

type server struct {
	netapi.Listener
}

type ServerConfig = contractinbound.HTTPMockTransport

func NewServer(_ ServerConfig, lis netapi.Listener) (netapi.Listener, error) {
	return &server{Listener: lis}, nil
}

type listenerWrap struct {
	net.Listener
}

func (s *listenerWrap) Accept() (net.Conn, error) {
	conn, err := s.Listener.Accept()
	if err != nil {
		return nil, err
	}

	bufconn := pool.NewBufioConnSize(conn, configuration.SnifferBufferSize)

	err = bufconn.BufioRead(func(br *bufio.Reader) error {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second * 30))
		_, err := br.ReadByte()
		_ = conn.SetReadDeadline(time.Time{})
		if err == nil {
			_ = br.UnreadByte()
		}

		buf, _ := br.Peek(br.Buffered())

		before, _, ok := bytes.Cut(buf, []byte{' '})
		if !ok {
			return nil
		}

		if !shttp.Methods[unsafe.String(unsafe.SliceData(before), len(before))] {
			return nil
		}

		req, err := http.ReadRequest(br)
		fmt.Println(req.URL, req.Host, req.Header, err)
		return err
	})
	if err != nil {
		bufconn.Close()
		return nil, err
	}

	return bufconn, nil
}
