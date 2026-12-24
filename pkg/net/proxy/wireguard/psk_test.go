package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/contract/transport"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/peerrendezvous"
)

func TestRequirePreSharedKey(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	valid := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for _, tt := range []struct {
		key     string
		require bool
		ok      bool
	}{{"", false, true}, {valid, false, true}, {valid, true, true}, {"", true, false}, {zero, true, false}, {"!", false, false}} {
		server := testServer()
		for i := range server.Peers {
			server.Peers[i].PreSharedKey = tt.key
		}
		server.RequirePreSharedKey = tt.require
		if _, _, err := serverIPC(server); (err == nil) != tt.ok {
			t.Errorf("server key %q require %v: err = %v", tt.key, tt.require, err)
		}

		client, err := NewClient(Config{
			SecretKey: valid, Endpoint: []string{"10.0.0.2/32"}, RequirePreSharedKey: tt.require,
			Peers: []PeerConfig{{PublicKey: server.Peers[0].PublicKey, PreSharedKey: tt.key, Endpoint: "127.0.0.1:1"}},
		}, nil)
		if (err == nil) != tt.ok {
			t.Errorf("client key %q require %v: err = %v", tt.key, tt.require, err)
		}
		if client != nil {
			_ = client.Close()
		}
	}
}

// devicePreSharedKey reads the key the running tunnel uses.
func devicePreSharedKey(t *testing.T, link *managedLink) string {
	t.Helper()
	link.mu.Lock()
	peer := link.active
	link.mu.Unlock()
	if peer == nil {
		return ""
	}
	config, err := peer.device.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(config) {
		if key, ok := strings.CutPrefix(strings.TrimSpace(line), "preshared_key="); ok && key != hex.EncodeToString(make([]byte, 32)) {
			return key
		}
	}
	return ""
}

func TestLANLinkPreSharedKey(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := socket.LocalAddr().String()
	cfg := contract.LANLinkGateway{Networks: []string{"192.168.50.0/24"}, Listen: listen, PublicEndpoint: listen}
	if err := cfg.FillDefaults(); err != nil {
		t.Fatal(err)
	}
	client, err := cfg.AddClient(1, "")
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewLANLinkGateway(cfg, socket, echoHandler{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	var invitation string
	eventually(t, "invitation", func() error {
		invitation, err = gateway.Invitation(client)
		return err
	})
	invite, err := transport.ParseLANLinkInvitation(invitation)
	if err != nil {
		t.Fatal(err)
	}
	private, err := transport.NewLANLinkPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	link, err := newManagedLink(invite, private, nil, peerrendezvous.LinkOffer{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = link.Close() })
	link.start()

	gateway.mu.Lock()
	publisher := gateway.links[client.ID].link
	gateway.mu.Unlock()
	matched := func() error {
		key := devicePreSharedKey(t, link)
		if key == "" || key != devicePreSharedKey(t, publisher) {
			return errors.New("the tunnels do not share a preshared key")
		}
		return nil
	}
	eventually(t, "preshared key", matched)
	eventually(t, "traffic", func() error { return linkEcho(t, link) })
	if err := matched(); err != nil {
		t.Fatal(err)
	}
	if status := link.status(); !status.PostQuantum || status.State != "connected" {
		t.Fatalf("status = %+v", status)
	}
}

func eventually(t *testing.T, what string, f func() error) {
	t.Helper()
	var err error
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if err = f(); err == nil {
			return
		}
	}
	t.Fatalf("%s: %v", what, err)
}

func linkEcho(t *testing.T, link *managedLink) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	addr, err := netapi.ParseAddress("tcp", "192.168.50.10:80")
	if err != nil {
		return err
	}
	conn, err := link.Conn(ctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	_, err = io.ReadFull(conn, make([]byte, 4))
	return err
}

type echoHandler struct{}

// HandleStream owns the stream until it returns; the caller closes it then.
func (echoHandler) HandleStream(meta *netapi.StreamMeta) {
	defer meta.Src.Close()
	_, _ = io.Copy(meta.Src, meta.Src)
}

func (echoHandler) HandlePacket(*netapi.Packet) {}
func (echoHandler) HandlePing(*netapi.PingMeta) {}
