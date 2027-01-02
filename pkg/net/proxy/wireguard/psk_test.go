package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	contract "github.com/Asutorufa/yuhaiin/pkg/contract/inbound"
	"github.com/Asutorufa/yuhaiin/pkg/contract/transport"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/peerrendezvous"
)

func TestMissingPreSharedKeyWarning(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))
	valid := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	for _, tt := range []struct {
		key      string
		warn, ok bool
	}{{"", true, true}, {zero, true, true}, {valid, false, true}, {"!", false, false}} {
		var logs bytes.Buffer
		previous := slog.Default().Handler()
		log.SetDefault(slog.NewTextHandler(&logs, nil))
		err := CheckPreSharedKey("wireguard", 0, tt.key)
		log.SetDefault(previous)
		if (err == nil) != tt.ok {
			t.Errorf("key %q: err = %v", tt.key, err)
		}
		if got := strings.Contains(logs.String(), "no preshared key"); got != tt.warn {
			t.Errorf("key %q: warning = %v, want %v", tt.key, got, tt.warn)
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
