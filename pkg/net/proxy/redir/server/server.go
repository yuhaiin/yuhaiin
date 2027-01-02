package server

import (
	"io"
	"net"

	contractinbound "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/register"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

type redir struct {
	netapi.EmptyInterface
	lis     net.Listener
	handler netapi.Handler
}

func init() {
	register.RegisterServer(contractinbound.ProtocolRedir, func(c contractinbound.RedirProtocol, lis netapi.Listener, s register.Server) (netapi.Accepter, error) {
		return NewServer(lis, s.Handler)
	})
}

func (r *redir) Close() error {
	return r.lis.Close()
}

func (r *redir) AcceptPacket() (*netapi.Packet, error) {
	return nil, io.EOF
}

func NewServer(ii netapi.Listener, handler netapi.Handler) (netapi.Accepter, error) {
	t := &redir{
		lis:     ii,
		handler: handler,
	}

	go func() {
		for {
			conn, err := ii.Accept()
			if err != nil {
				log.Error("redir accept failed", "err", err)
				break
			}

			go func() {
				if err := t.handle(conn); err != nil {
					log.Error("redir handle failed", "err", err)
				}
			}()
		}
	}()

	return t, nil
}
