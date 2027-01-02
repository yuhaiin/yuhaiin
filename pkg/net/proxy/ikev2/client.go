// Package ikev2 implements the IKEv2 outbound: it performs the client handshake
// (PSK or EAP-MSCHAPv2) and runs a userspace ESP data path.
//
// Dial installs no host addresses, routes or DNS. It returns the negotiated
// client.Result for the caller to apply to its packet stack.
//
// The protocol internals (the state machine, wire codec, ESP and EAP) are in the
// subpackages.
package ikev2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/log"
	netdialer "github.com/Asutorufa/yuhaiin/pkg/net/dialer"
	"github.com/Asutorufa/yuhaiin/pkg/net/netstate"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/ikev2/ike"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/dataplane"
	client "github.com/Asutorufa/yuhaiin/pkg/net/proxy/vpnkit/session"
)

// Config describes how to reach and authenticate to an IKEv2 server.
type Config struct {
	DialUDP     func(*net.UDPAddr) (*net.UDPConn, error)
	DialContext func(context.Context, string, string) (net.Conn, error)
	// Server is the VPN server host or IP (required).
	Server string
	// Port is the server IKE port (default 500).
	Port int

	// PSK authenticates the server, and the client too unless EAP is used
	// (required).
	PSK string
	// LocalID is the identity presented to the server, e.g. "client.example.com"
	// or an IP literal (required).
	LocalID string
	// ServerID, if set, is verified against the server's presented identity.
	ServerID string

	// EAPUser/EAPPassword, if set, switch client authentication to
	// EAP-MSCHAPv2. The server still authenticates itself with the PSK.
	EAPUser     string
	EAPPassword string

	// Device exchanges inner packets with the tunnel. The session closes it.
	Device io.ReadWriteCloser

	// RekeyInterval is the Child SA soft lifetime: the client proactively
	// rekeys the ESP SA (a CREATE_CHILD_SA exchange, new keys, old SA deleted)
	// this often, so a long-lived tunnel never lets its data SA expire. Zero
	// uses defaultRekeyInterval; negative disables proactive rekey.
	RekeyInterval time.Duration

	// IKERekeyInterval is the IKE SA soft lifetime: the client proactively
	// rekeys the IKE SA itself (RFC 7296 2.18 — a fresh DH exchange for a new
	// control channel, the Child SAs inherited unchanged, the old SA deleted)
	// this often. Zero uses defaultIKERekeyInterval; negative disables it.
	IKERekeyInterval time.Duration

	// TCP carries IKE and ESP over one TCP connection instead of UDP (RFC 8229,
	// updated by RFC 9329), for a network that blocks UDP. RFC 8229 section 3
	// has no port-500 phase, so Port names the TCP port directly and defaults
	// to 4500 — the one knob that changes meaning, and the useful one, since a
	// network that blocks UDP often only permits 443.
	//
	// It is "use TCP", not "prefer TCP": there is no fallback to UDP, because
	// the deployments this exists for are exactly the ones where UDP does not
	// work, and a silent fallback there is a tunnel that cannot come up
	// pretending it might.
	TCP bool
}

// defaultRekeyInterval is the Child SA soft lifetime when Config.RekeyInterval
// is zero. IKEv2 does not negotiate lifetimes (RFC 7296), so this is local
// policy; one hour is a conservative default well under common byte ceilings.
const defaultRekeyInterval = time.Hour

// defaultIKERekeyInterval is the IKE SA soft lifetime when
// Config.IKERekeyInterval is zero. It is longer than the Child SA lifetime —
// the IKE SA carries only control traffic, so it ages far more slowly — and
// mirrors the common strongSwan default of a few hours.
const defaultIKERekeyInterval = 4 * time.Hour

// defaultNATTPort is the port RFC 3948 NAT-T floats to and the one RFC 8229
// TCP encapsulation uses from the first octet. It is named here because the
// TCP path has no other port to speak of.
const defaultNATTPort = 4500

func (cfg Config) validate() error {
	if cfg.Server == "" || cfg.LocalID == "" || cfg.PSK == "" {
		return errors.New("server, local ID and PSK are required")
	}
	return nil
}

// nattPort is the port ESP (and, over TCP, the whole exchange) runs on.
//
// Over UDP it is fixed at 4500: RFC 3948 defines the float and Config.Port
// names the port-500 phase, which is a different thing. Over TCP there is no
// float and no port-500 phase, so Config.Port names this port instead.
func nattPort(cfg Config) int {
	if cfg.TCP && cfg.Port != 0 {
		return cfg.Port
	}
	return defaultNATTPort
}

// Dial performs the handshake, and starts the ESP data path,
// returning a running session and the Result the caller must apply. It installs
// no routes or addresses. On error nothing is left running.
//
// The context bounds the setup; once Dial returns, use the session's Wait/Close
// for the tunnel lifetime.
func Dial(ctx context.Context, cfg Config) (client.Session, client.Result, error) {
	if err := cfg.validate(); err != nil {
		return nil, client.Result{}, fmt.Errorf("ikev2: %w", err)
	}
	ctx, setupCancel := context.WithCancelCause(ctx)
	defer setupCancel(context.Canceled)
	lifecycle := &udpDialLifecycle{manager: netstate.Default, cancel: setupCancel}
	lifecycle.pending.Store(true)
	defer func() { _ = lifecycle.finish() }()
	if cfg.DialUDP == nil {
		lifecycle.dial = func(remote *net.UDPAddr) (*net.UDPConn, netstate.Path, error) {
			parent := context.Background()
			if lifecycle.pending.Load() {
				parent = ctx
			}
			dialCtx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()
			return netdialer.DialUDPContextWithPath(dialCtx, remote.AddrPort())
		}
	} else {
		lifecycle.dial = func(remote *net.UDPAddr) (*net.UDPConn, netstate.Path, error) {
			raw, err := cfg.DialUDP(remote)
			if err != nil {
				return nil, netstate.Path{}, err
			}
			local := raw.LocalAddr().(*net.UDPAddr).AddrPort().Addr().WithZone("").Unmap()
			return raw, netstate.Default.Capture("", local, 0), nil
		}
	}

	ikeCfg := ike.ClientConfig{
		DialUDP:     lifecycle.Dial,
		ServerHost:  cfg.Server,
		ServerPort:  cfg.Port,
		NATTPort:    nattPort(cfg),
		PSK:         []byte(cfg.PSK),
		LocalID:     parseIdentity(cfg.LocalID),
		EAPUsername: cfg.EAPUser,
		EAPPassword: cfg.EAPPassword,
		TCP:         cfg.TCP,
		DialContext: cfg.DialContext,
		PostQuantum: true,
	}
	if cfg.ServerID != "" {
		id := parseIdentity(cfg.ServerID)
		ikeCfg.RemoteID = &id
	}
	// Handshake, honoring ctx cancellation. Connect has its own read
	// deadlines, but a caller (e.g. an NM Disconnect mid-handshake) must be able
	// to abort promptly rather than wait them out.
	c := ike.NewClient(ikeCfg)
	res, err := connect(ctx, c)
	if err != nil {
		return nil, client.Result{}, client.WrapAuth(
			fmt.Errorf("ikev2: connect: %w", err), ike.ErrAuthFailed)
	}
	// From here on, any failure must close the IKE client.
	fail := func(err error) (client.Session, client.Result, error) {
		c.Close()
		return nil, client.Result{}, err
	}
	if err := lifecycle.finish(); err != nil {
		return fail(err)
	}
	if err := context.Cause(ctx); err != nil {
		return fail(err)
	}

	// Switch the IKE client to post-handshake control mode: the data-path read
	// loop below now owns the socket, so it delivers received IKE datagrams
	// (rekey and roam responses) to the client instead of the client reading them
	// inline.
	c.Attach()

	tunnel, err := res.BuildTunnel()
	if err != nil {
		return fail(fmt.Errorf("ikev2: build tunnel: %w", err))
	}

	// ESP shares the IKE transport. Over UDP that is the IKE socket (already
	// floated to NAT-T port 4500), so ESP and IKE leave from one source port —
	// the standards-compliant NAT-T layout a responder relies on to route return
	// ESP back to us. Over TCP (RFC 8229/9329) it is the one stream, carrying
	// both length-prefixed. Exactly one of DataConn and DataStream is non-nil.
	stream := c.DataStream()
	s := &session{
		socketAffinity: lifecycle.path,
		ike:            c,
		device:         cfg.Device,
		tunnel:         tunnel,
		stream:         stream,
		childInSPI:     res.InboundSPI,
		done:           make(chan struct{}),
		stopKA:         make(chan struct{}),
		stopRekey:      make(chan struct{}),
		stopIKERekey:   make(chan struct{}),
	}

	send := func(packet []byte) {
		if err := stream.WriteESP(packet); err != nil && !s.closing.Load() {
			log.Debug("ikev2 packet was not sent", "err", err)
		}
	}
	if stream == nil {
		// MOBIKE swaps the socket under the running data path.
		s.conn.Store(c.DataConn())
		send = func(packet []byte) {
			if _, err := s.conn.Load().Write(packet); err != nil && !s.roaming.Load() && !s.closing.Load() {
				log.Debug("ikev2 packet was not sent", "err", err)
			}
		}
	}

	// The tunnel routes every destination to the server.
	pump := dataplane.NewPump(cfg.Device, send)
	pump.AddTunnel(tunnel)
	s.pump = pump
	go pump.Run()

	if stream != nil {
		go s.readStream(pump)
	} else {
		go s.readSocket(pump)
		// NAT keepalive: a single 0xFF byte every 20s holds the NAT binding
		// (RFC 3948). There is no such thing over TCP — the connection is the
		// binding, and the kernel's own TCP keepalive holds it.
		go func() {
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-s.stopKA:
					return
				case <-t.C:
					_, _ = s.conn.Load().Write([]byte{0xff})
				}
			}
		}()
	}

	// Proactive Child SA rekey: replace the ESP SA before its soft lifetime so a
	// long-lived tunnel never lets its data SA expire.
	rekeyEvery := cfg.RekeyInterval
	if rekeyEvery == 0 {
		rekeyEvery = defaultRekeyInterval
	}
	if rekeyEvery > 0 {
		go func() {
			t := time.NewTicker(rekeyEvery)
			defer t.Stop()
			for {
				select {
				case <-s.stopRekey:
					return
				case <-t.C:
					if err := s.rekeyChild(); err != nil {
						// A failed rekey leaves the current SA in place; the next
						// tick retries.
						log.Warn("ikev2 child SA rekey failed", "err", err)
					}
				}
			}
		}()
	}

	// Proactive IKE SA rekey: rotate the control channel itself (fresh DH, new
	// SK_* keys) before its soft lifetime, with the Child SAs inherited so the
	// data path never pauses.
	ikeRekeyEvery := cfg.IKERekeyInterval
	if ikeRekeyEvery == 0 {
		ikeRekeyEvery = defaultIKERekeyInterval
	}
	if ikeRekeyEvery > 0 {
		go func() {
			t := time.NewTicker(ikeRekeyEvery)
			defer t.Stop()
			for {
				select {
				case <-s.stopIKERekey:
					return
				case <-t.C:
					if err := s.rekeyIKE(); err != nil {
						// A failed IKE rekey leaves the current SA in place; the
						// next tick retries.
						log.Warn("ikev2 IKE SA rekey failed", "err", err)
					}
				}
			}
		}()
	}

	out := client.Result{
		AssignedIP:  res.AssignedIP,
		Netmask:     res.Netmask,
		AssignedIP6: res.AssignedIP6,
		Prefix6:     res.Prefix6,
		DNS:         res.DNS,
		MTU:         client.DefaultTunnelMTU,
	}
	log.Info("ikev2 tunnel is up", "address", out.AssignedIP, "address6", out.AssignedIP6, "tcp", stream != nil)
	s.startNetworkRecovery()
	return s, out, nil
}

// session is a running IKEv2 tunnel: the IKE SA, the inner packet device, and the ESP
// pump. It implements client.Session.
type session struct {
	ike    *ike.Client
	device io.Closer
	pump   *dataplane.Pump
	// conn is the IKE socket (floated to 4500), shared for the ESP data path so
	// ESP and IKE share one source port as RFC 3948 NAT-T requires. It is held
	// atomically because MOBIKE Roam swaps it under the running data path; it is
	// owned by ike, and Close closes the current one via ike.Close().
	conn atomic.Pointer[net.UDPConn]
	// stream is the RFC 8229/9329 TCP transport when this SA runs over TCP, and
	// nil otherwise. It is not atomic because nothing swaps it: MOBIKE does not
	// apply to a stream — the connection IS the address binding, so an address
	// change breaks it and the answer is to reconnect.
	stream *ike.TCPStream

	roamMu              sync.Mutex             // serializes Roam
	roaming             atomic.Bool            // a socket swap is in progress
	closing             atomic.Bool            // Close was called; read-loop errors are terminal
	networkRegistration *netstate.Registration // guarded by roamMu
	socketAffinity      func(*net.UDPConn) netstate.Path
	networkAffinity     atomic.Pointer[networkAffinity]
	networkWake         chan *net.UDPConn
	networkDone         chan struct{}

	// rekeyMu guards the Child SA data-path swap: tunnel and childInSPI track the
	// currently-installed ESP SA so a rekey can retire exactly the SA it
	// replaced. Only the rekey goroutine writes them, under the lock.
	rekeyMu    sync.Mutex
	tunnel     dataplane.Tunnel
	childInSPI uint32

	closeOnce    sync.Once
	closeErr     error
	done         chan struct{} // closed when the inbound loop exits (i.e. on Close)
	stopKA       chan struct{} // stops the NAT-keepalive goroutine
	stopRekey    chan struct{} // stops the proactive Child-SA-rekey goroutine
	stopIKERekey chan struct{} // stops the proactive IKE-SA-rekey goroutine
}

// readSocket is the inbound loop for a UDP-transported SA: ESP and any late IKE
// arrive on the shared NAT-T socket. It exits when the socket is closed (on
// Close, via ike.Close()). A 4-zero-octet prefix marks a non-ESP datagram (NAT
// keepalive, or IKE); everything else is ESP. Reads are batched
// (dataplane.BatchReader over the connected socket): one recvmmsg drains up to
// readBatch datagrams under load and blocks like a plain read when idle.
func (s *session) readSocket(pump *dataplane.Pump) {
	defer close(s.done)
	const readBatch = 16
	bufs := make([][]byte, readBatch)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	sizes := make([]int, readBatch)
	// A MOBIKE Roam swaps the socket, and the reader with it.
	var reader *dataplane.BatchReader
	var readerConn *net.UDPConn
	for {
		if conn := s.conn.Load(); conn != readerConn {
			reader = dataplane.NewBatchReader(conn)
			readerConn = conn
		}
		n, rerr := reader.ReadBatch(bufs, sizes)
		for i := range n {
			pkt := bufs[i][:sizes[i]]
			if len(pkt) >= 4 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
				// Non-ESP: a NAT keepalive (single 0xFF, too short) or an IKE
				// control message (DPD response, rekey, peer delete). Hand any
				// IKE message to the control channel; drop keepalives. Copied
				// out because the exchange may outlive this batch's buffer.
				if len(pkt) > 4 {
					ike := make([]byte, len(pkt)-4)
					copy(ike, pkt[4:])
					s.ike.Deliver(ike)
				}
				continue
			}
			pump.HandleInbound(pkt)
		}
		if rerr != nil {
			if s.closing.Load() {
				return
			}
			// A read error during a Roam is the old socket being closed as the
			// SA relocates. Wait for the new socket to be published, then keep
			// reading it rather than tearing the session down.
			if s.roaming.Load() {
				for s.roaming.Load() && !s.closing.Load() {
					time.Sleep(time.Millisecond)
				}
				if s.closing.Load() {
					return
				}
				continue
			}
			return
		}
	}
}

// readStream is the inbound loop for a TCP-transported SA (RFC 8229/9329): one
// frame at a time off the one stream, IKE or ESP by the non-ESP marker.
//
// There is no batching to do and none to miss. Batching on the UDP path saves
// syscalls per DATAGRAM; a stream has already coalesced whatever the network
// delivered together into one read inside the framer, so a frame loop over a
// buffered reader is the same win by a different route. The frame borrows the
// reader's buffer and is valid only until the next call — HandleInbound
// decrypts in place and writes the TUN before returning, which is the same
// contract the UDP batch above relies on.
func (s *session) readStream(pump *dataplane.Pump) {
	defer close(s.done)
	for {
		pkt, isIKE, err := s.stream.ReadFrame()
		if err != nil {
			if !s.closing.Load() {
				log.Warn("ikev2 TCP stream failed", "err", err)
			}
			return
		}
		if isIKE {
			// Copied out because the exchange may outlive the frame buffer.
			msg := make([]byte, len(pkt))
			copy(msg, pkt)
			s.ike.Deliver(msg)
			continue
		}
		pump.HandleInbound(pkt)
	}
}

// Roam relocates the tunnel to a fresh local address after the client's network
// changed, using MOBIKE (RFC 4555): it drives an UPDATE_SA_ADDRESSES exchange
// on a new socket and swaps the ESP data path onto it, all without tearing down
// the Child SA or re-authenticating. It is a no-op error if MOBIKE was not
// negotiated with the server. Safe to call from any goroutine; calls are
// serialized.
func (s *session) Roam() error {
	return s.roamFrom(nil)
}

func (s *session) roamFrom(expected *net.UDPConn) error {
	if !s.ike.MobikeEnabled() {
		return fmt.Errorf("ikev2: MOBIKE was not negotiated with the server")
	}
	s.roamMu.Lock()
	defer s.roamMu.Unlock()
	if s.closing.Load() {
		return fmt.Errorf("ikev2: session closed")
	}
	if expected != nil && s.conn.Load() != expected {
		return nil
	}

	// Signal the read loop that an imminent socket close is a roam, not a
	// shutdown, and suppress transient send errors on the old socket. Cleared
	// only after the new socket is published, so the read loop resumes on it.
	s.roaming.Store(true)
	defer s.roaming.Store(false)

	if err := s.ike.Roam(); err != nil {
		return fmt.Errorf("ikev2: roam: %w", err)
	}
	newConn := s.ike.DataConn()
	s.conn.Store(newConn)
	s.trackNetworkLocked()
	log.Info("ikev2 tunnel moved to another local address", "local", newConn.LocalAddr())
	return nil
}

// rekeyChild runs one Child SA rekey and swaps the data path onto the fresh SA
// without dropping traffic: the new SA is installed (its inbound SPI registered
// and the outbound route repointed) before the old one is torn down, so there
// is no window where packets have no SA. It serializes with itself via rekeyMu.
func (s *session) rekeyChild() error {
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()
	if s.closing.Load() {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	newRes, oldInSPI, err := s.ike.RekeyChild(ctx)
	if err != nil {
		return err
	}
	newTunnel, err := newRes.BuildTunnel()
	if err != nil {
		return fmt.Errorf("build rekeyed tunnel: %w", err)
	}
	// Install the new SA first: AddTunnel registers the new inbound SPI and
	// repoints the (shared) outbound route to the new tunnel, so outbound
	// immediately uses the new keys the responder just set up. The old inbound
	// SPI stays registered until we retire it below, so ESP already in flight
	// under the old SA still decrypts.
	oldTunnel := s.tunnel
	s.pump.AddTunnel(newTunnel)
	s.tunnel = newTunnel
	s.childInSPI = newRes.InboundSPI

	// Tell the peer to delete the old SA, then retire it here. RemoveTunnel
	// unregisters by identity — both tunnels claim the same 0.0.0.0/0 route, and
	// the successor already owns it — so this drops only the old inbound SPI.
	if err := s.ike.DeleteChildSA(ctx, oldInSPI); err != nil {
		log.Warn("ikev2 replaced child SA was not deleted", "err", err)
	}
	s.pump.RemoveTunnel(oldTunnel)
	log.Debug("ikev2 child SA was rekeyed")
	return nil
}

// rekeyIKE rotates the IKE SA (RFC 7296 2.18). Unlike a Child SA rekey it does
// not touch the data path: the ESP Child SAs are inherited by the new IKE SA
// unchanged, so no tunnel is swapped and no ESP packet is affected. Only the
// control-channel SPIs and keys change, inside the ike.Client. It shares
// rekeyMu with the Child rekey so the two never overlap: a Child rekey's
// install-then-delete pair completes as a unit before the IKE SA can rotate,
// and vice versa.
func (s *session) rekeyIKE() error {
	s.rekeyMu.Lock()
	defer s.rekeyMu.Unlock()
	if s.closing.Load() {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := s.ike.RekeyIKE(ctx); err != nil {
		return err
	}
	log.Debug("ikev2 IKE SA was rekeyed")
	return nil
}

// Wait blocks until the session is closed or ctx is cancelled. It returns
// ctx.Err() if the context ended first, else nil.
func (s *session) Wait(ctx context.Context) error {
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close tears down the pump, ESP socket, TUN and IKE SA. It is idempotent and
// safe to call from any goroutine.
func (s *session) Close() error {
	s.closeOnce.Do(func() {
		s.closing.Store(true)
		close(s.stopKA)
		close(s.stopRekey)
		close(s.stopIKERekey)
		if s.pump != nil {
			s.pump.Close()
		}
		if s.device != nil {
			_ = s.device.Close()
		}
		// Closing the IKE client closes the shared socket, which unblocks the
		// inbound read loop.
		if s.ike != nil {
			s.closeErr = s.ike.Close()
		}
		s.roamMu.Lock()
		_ = s.networkRegistration.Close()
		s.roamMu.Unlock()
		if s.networkDone != nil {
			<-s.networkDone
		}
	})
	return s.closeErr
}

// connect runs the IKE handshake but returns early if ctx is cancelled,
// interrupting the in-flight Connect by closing the client's socket so the
// caller does not have to wait out Connect's read deadlines.
func connect(ctx context.Context, c *ike.Client) (*ike.ClientResult, error) {
	type outcome struct {
		res *ike.ClientResult
		err error
	}
	ch := make(chan outcome, 1)
	go func() {
		res, err := c.Connect()
		ch <- outcome{res, err}
	}()
	select {
	case <-ctx.Done():
		c.Close() // unblocks Connect's socket read
		<-ch      // let the goroutine finish so nothing leaks
		return nil, ctx.Err()
	case o := <-ch:
		return o.res, o.err
	}
}

// parseIdentity interprets an identity string as an IP literal or an FQDN.
func parseIdentity(s string) ike.Identity {
	if ip := net.ParseIP(s); ip != nil {
		return ike.IPIdentity(ip)
	}
	return ike.FQDNIdentity(s)
}
