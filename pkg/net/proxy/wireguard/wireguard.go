/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2022 WireGuard LLC. All Rights Reserved.
 */

package wireguard

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/Asutorufa/yuhaiin/pkg/contract/transport"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/dialer"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/netstate"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"
	"github.com/Asutorufa/yuhaiin/pkg/register"
	"github.com/Asutorufa/yuhaiin/pkg/utils/semaphore"
	"github.com/Asutorufa/yuhaiin/pkg/utils/syncmap"
	"github.com/tailscale/wireguard-go/device"
)

type Wireguard struct {
	netapi.EmptyDispatch
	net             *LightweightNetTun
	diagnosticStack *lightweight.Stack
	bind            *netBindClient
	conf            Config
	device          *device.Device

	happyDialer *dialer.HappyEyeballsv2Dialer[net.Conn]
	once        sync.Once
	initErr     error
	lifecycleMu sync.Mutex
	closed      bool
	closeOnce   sync.Once
	// autoConnected is set once AutoConnect has started the handshake.
	autoConnected bool
	networkWake   chan *bindSocket
	networkStop   chan struct{}
	networkDone   chan struct{}
}

func init() {
	register.RegisterContractPoint("wireguard", func(config contractnode.Wireguard, p netapi.Proxy) (netapi.Proxy, error) {
		return NewClient(wireguardConfigFromContract(config), p)
	})
}

func wireguardConfigFromContract(config contractnode.Wireguard) Config {
	return Config{
		TCPSettings: config.TCPSettings,
		SecretKey:   config.SecretKey,
		Endpoint:    config.Endpoint,
		Peers:       wireguardPeersFromContract(config.Peers),
		MTU:         config.MTU,
		Reserved:    config.Reserved,

		RequirePreSharedKey: config.RequirePreSharedKey,
	}
}

func wireguardPeersFromContract(in []contractnode.WireguardPeer) []PeerConfig {
	out := make([]PeerConfig, 0, len(in))
	for _, peer := range in {
		out = append(out, PeerConfig{
			PublicKey:    peer.PublicKey,
			PreSharedKey: peer.PreSharedKey,
			Endpoint:     peer.Endpoint,
			KeepAlive:    peer.KeepAlive,
			AllowedIPs:   peer.AllowedIPs,
		})
	}
	return out
}

type Config struct {
	TCPSettings *transport.TCPSettings `json:"tcpSettings,omitzero"`
	SecretKey   string                 `json:"secretKey"`
	Endpoint    []string               `json:"endpoint,omitzero"`
	Peers       []PeerConfig           `json:"peers,omitzero"`
	MTU         int32                  `json:"mtu,omitzero"`
	Reserved    []byte                 `json:"reserved,omitzero"`
	// RequirePreSharedKey rejects peers without a preshared key.
	RequirePreSharedKey bool `json:"requirePreSharedKey,omitzero"`
}

type PeerConfig struct {
	PublicKey    string   `json:"publicKey"`
	PreSharedKey string   `json:"preSharedKey,omitzero"`
	Endpoint     string   `json:"endpoint"`
	KeepAlive    int32    `json:"keepAlive,omitzero"`
	AllowedIPs   []string `json:"allowedIps,omitzero"`
}

func NewClient(conf Config, _ netapi.Proxy) (netapi.Proxy, error) {
	for i, peer := range conf.Peers {
		if err := CheckPreSharedKey("wireguard", i, peer.PreSharedKey, conf.RequirePreSharedKey); err != nil {
			return nil, err
		}
	}
	return newClient(conf, newNetBindClient(conf.Reserved), false)
}

func newClient(conf Config, bind *netBindClient, inbound bool) (*Wireguard, error) {
	endpoints, err := ParseEndpoints(conf.Endpoint)
	if err != nil {
		return nil, err
	}

	tun, err := createLightweightNetTUN(endpoints, int(conf.MTU), inbound, conf.TCPSettings)
	if err != nil {
		return nil, err
	}

	w := &Wireguard{
		networkWake: make(chan *bindSocket, 1), networkStop: make(chan struct{}),
		conf:            conf,
		net:             tun,
		diagnosticStack: tun.Stack(),
		bind:            bind,
		happyDialer: dialer.NewHappyEyeballsv2Dialer(func(ctx context.Context, ip net.IP, port uint16) (net.Conn, error) {
			return tun.DialContextTCP(ctx, &net.TCPAddr{IP: ip, Port: int(port)})
		}, dialer.WithHappyEyeballsSemaphore[net.Conn](semaphore.NewEmptySemaphore())),
	}
	w.bind.changed = func(old *bindSocket) {
		old.invalid.Store(true)
		select {
		case w.networkWake <- old:
		default:
		}
	}

	return w, nil
}

func (w *Wireguard) init() error {
	w.once.Do(func() {
		w.lifecycleMu.Lock()
		defer w.lifecycleMu.Unlock()
		if w.closed {
			w.initErr = net.ErrClosed
			return
		}
		dev, err := makeVirtualTun(w.conf, w.bind, w.net)
		if err != nil {
			w.initErr = fmt.Errorf("start WireGuard tunnel: %w", err)
			return
		}

		w.device = dev
		w.networkDone = make(chan struct{})
		go w.recoverNetwork(dev)
	})
	return w.initErr
}

// autoConnectKeepAlive keeps an auto-connected tunnel's session and NAT
// mapping alive when its peer sets no keepalive of its own.
const autoConnectKeepAlive = 25

// AutoConnect brings the device up and handshakes with every peer right away,
// so the tunnel is reachable before this side sends traffic. Peers without a
// keepalive get one.
func (w *Wireguard) AutoConnect(context.Context) error {
	if err := w.init(); err != nil {
		return err
	}
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()
	if w.closed || w.device == nil || w.autoConnected {
		return nil
	}
	w.autoConnected = true
	request := bytes.NewBuffer(nil)
	for _, peer := range w.conf.Peers {
		if peer.KeepAlive == 0 {
			fmt.Fprintf(request, "public_key=%s\nupdate_only=true\npersistent_keepalive_interval=%d\n", base64ToHex(peer.PublicKey), autoConnectKeepAlive)
		}
	}
	if request.Len() != 0 {
		if err := w.device.IpcSetOperation(request); err != nil {
			return fmt.Errorf("enable WireGuard keepalive: %w", err)
		}
	}
	for _, peer := range w.conf.Peers {
		key, err := base64.StdEncoding.DecodeString(peer.PublicKey)
		if err != nil || len(key) != 32 {
			continue
		}
		if p := w.device.LookupPeer(device.NoisePublicKey(key)); p != nil {
			p.SendKeepalive()
		}
	}
	return nil
}

// setPreSharedKey changes the preshared key of a peer on the running device. It
// takes effect with the next handshake; a zero key removes it.
func (w *Wireguard) setPreSharedKey(peer, key [32]byte) error {
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()
	if w.closed || w.device == nil {
		return net.ErrClosed
	}
	return w.device.IpcSetOperation(strings.NewReader(
		fmt.Sprintf("public_key=%x\nupdate_only=true\npreshared_key=%x\n", peer, key)))
}

// StackDiagnostic reads an existing userspace TCP stack without a peer probe.
// The stable pointer is retained across shutdown to avoid racing mutable device fields.
func (w *Wireguard) StackDiagnostic(limit int) lightweight.StackDiagnostics {
	if w.diagnosticStack == nil {
		return lightweight.StackDiagnostics{}
	}
	return w.diagnosticStack.DiagnosticSnapshot(limit)
}

func (w *Wireguard) Close() error {
	w.closeOnce.Do(func() {
		w.lifecycleMu.Lock()
		w.closed = true
		close(w.networkStop)
		dev, done := w.device, w.networkDone
		w.bind.stopped.Store(true)
		w.lifecycleMu.Unlock()
		if done != nil {
			<-done
		}
		if dev != nil {
			dev.Close()
		}
		_ = w.bind.Close()
		if w.net != nil {
			_ = w.net.Close()
		}
	})
	return nil
}

// rebind replaces the UDP socket for a reason the network monitor cannot see,
// such as a discovery server that moved to another address.
func (w *Wireguard) rebind() {
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()
	if w.closed || w.device == nil {
		return
	}
	if err := w.device.BindUpdate(); err != nil {
		log.Debug("wireguard rebind failed", "err", err)
	}
}

// Rebind sockets through the native device API; keys, peers, packet stack and
// existing inner streams survive. A delayed event must still name the active
// bind socket before it can cause another rebind.
func (w *Wireguard) recoverNetwork(dev *device.Device) {
	defer close(w.networkDone)
	for {
		select {
		case <-w.networkStop:
			return
		case <-w.networkWake:
			w.bind.mu.Lock()
			current := w.bind.active.Load()
			w.bind.mu.Unlock()
			if current == nil || !current.invalid.Load() || w.bind.stopped.Load() {
				continue
			}
			// An unknown replacement path can be a transient race (the native
			// binder chose a Network not yet published) or a stable state where
			// no affinity is observable. Back off so the latter does not tear
			// down a working socket every few seconds indefinitely.
			delay := 5 * time.Second
			for !w.bind.stopped.Load() {
				netstate.RecoveryAttempts.Inc()
				err := dev.BindUpdate()
				known := true
				if state := w.bind.active.Load(); state != nil {
					if owner, ok := state.conn.(interface{ NetworkPath() netstate.Path }); ok {
						known = owner.NetworkPath().Known()
					}
				}
				if err == nil && known {
					netstate.RecoverySuccesses.Inc()
					break
				}
				netstate.RecoveryFailures.Inc()
				log.Debug("wireguard network rebind pending", "err", err, "retry", delay)
				timer := time.NewTimer(delay)
				delay = min(delay*2, 5*time.Minute)
				select {
				case <-w.networkStop:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
	}
}

func (w *Wireguard) Conn(ctx context.Context, addr netapi.Address) (net.Conn, error) {
	if err := w.init(); err != nil {
		return nil, err
	}

	conn, err := w.happyDialer.DialHappyEyeballsv2(ctx, addr)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func processErr(err error) {
	if err == nil {
		return
	}
	nerr, ok := err.(*net.OpError)
	if ok {
		if nerr.Timeout() {
			nerr.Err = os.ErrDeadlineExceeded
		}
	}
}

func (w *Wireguard) PacketConn(ctx context.Context, addr netapi.Address) (net.PacketConn, error) {
	if err := w.init(); err != nil {
		return nil, err
	}

	goUC, err := w.net.DialUDP(nil, nil)
	if err != nil {
		return nil, err
	}

	return NewWrapGoNetUdpConn(context.WithoutCancel(ctx), goUC), nil
}

func (w *Wireguard) Ping(ctx context.Context, addr netapi.Address) (uint64, error) {
	return 0, nil
}

type udpConn interface {
	net.Conn
	net.PacketConn
}

type wrapGoNetUdpConn struct {
	udpConn
	ctx        context.Context
	udpAddrMap syncmap.SyncMap[string, *net.UDPAddr]
}

func NewWrapGoNetUdpConn(ctx context.Context, conn udpConn) *wrapGoNetUdpConn {
	return &wrapGoNetUdpConn{udpConn: conn, ctx: ctx}
}

func (w *wrapGoNetUdpConn) WriteTo(buf []byte, addr net.Addr) (int, error) {
	a, err := netapi.ParseSysAddr(addr)
	if err != nil {
		processErr(err)
		return 0, err
	}

	var udpAddr *net.UDPAddr
	if !a.IsFqdn() {
		udpAddr = net.UDPAddrFromAddrPort(a.(netapi.IPAddress).AddrPort())
	} else {
		udpAddr, _, err = w.udpAddrMap.LoadOrCreate(addr.String(), func() (*net.UDPAddr, error) {
			ur, err := netapi.ResolverIP(w.ctx, a.Hostname())
			if err != nil {
				return nil, err
			}

			return ur.RandUDPAddr(a.Port()), nil
		})
		if err != nil {
			return 0, err
		}
	}

	n, err := w.udpConn.WriteTo(buf, udpAddr)
	if err != nil {
		return n, err
	}

	return n, nil
}

func (w *wrapGoNetUdpConn) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, addr, err := w.udpConn.ReadFrom(buf)
	processErr(err)
	return n, addr, err
}

// creates a tun interface on netstack given a configuration
func makeVirtualTun(h Config, bind *netBindClient, tun *LightweightNetTun) (*device.Device, error) {
	// dev := device.NewDevice(tun, conn.NewDefaultBind(), nil /* device.NewLogger(device.LogLevelVerbose, "") */)
	dev := device.NewDevice(
		tun,
		bind,
		&device.Logger{
			Verbosef: func(format string, args ...any) {
				_, file, line, _ := runtime.Caller(1)
				log.Debug(fmt.Sprintf(format, args...), "file", file, "line", line)
			},
			Errorf: func(format string, args ...any) {
				_, file, line, _ := runtime.Caller(1)
				log.Error(fmt.Sprintf(format, args...), "file", file, "line", line)
			},
		})

	// set wireguard config
	err := dev.IpcSetOperation(createIPCRequest(h))
	if err != nil {
		dev.Close()
		return nil, err
	}

	err = dev.Up()
	if err != nil {
		dev.Close()
		return nil, err
	}

	return dev, nil
}

func base64ToHex(s string) string {
	data, _ := base64.StdEncoding.DecodeString(s)
	return hex.EncodeToString(data)
}

// serialize the config into an IPC request
func createIPCRequest(conf Config) *bytes.Buffer {
	request := bytes.NewBuffer(nil)

	fmt.Fprintf(request, "private_key=%s\n", base64ToHex(conf.SecretKey))

	for _, peer := range conf.Peers {
		fmt.Fprintf(request, "public_key=%s\nendpoint=%s\n", base64ToHex(peer.PublicKey), peer.Endpoint)
		if peer.KeepAlive != 0 {
			fmt.Fprintf(request, "persistent_keepalive_interval=%d\n", peer.KeepAlive)
		}
		if peer.PreSharedKey != "" {
			fmt.Fprintf(request, "preshared_key=%s\n", base64ToHex(peer.PreSharedKey))
		}

		for _, ip := range peer.AllowedIPs {
			fmt.Fprintf(request, "allowed_ip=%s\n", ip)
		}
	}

	return request
}
