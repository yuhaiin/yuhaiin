// Package reconnect keeps a VPN outbound usable across dropped sessions.
package reconnect

import (
	"context"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/log"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"
)

const (
	initialDelay = time.Second
	maximumDelay = time.Minute
)

// Session is one established VPN session with its own user-mode stack.
type Session interface {
	netapi.Proxy
	lightweight.DiagnosticProvider
	contractnode.NodeRuntimeStatusProvider
	// Done is closed when the session ends.
	Done() <-chan struct{}
	// Err is nil while the session is usable.
	Err() error
}

type Options[S Session] struct {
	Name    string
	Connect func(context.Context) (S, error)
	// Fatal reports errors, such as rejected credentials, that retrying cannot
	// fix. The proxy then returns them instead of hammering the gateway.
	Fatal func(error) bool
	// Idle reports sessions the gateway ended for inactivity. They are replaced
	// by the next request instead of immediately.
	Idle func(error) bool
}

// Proxy replaces a dropped session with capped exponential backoff. Requests
// wait for the next session; connections of an older session do not migrate and
// nothing ever falls back to a direct dial.
type Proxy[S Session] struct {
	netapi.EmptyDispatch
	opts   Options[S]
	ctx    context.Context
	cancel context.CancelFunc
	demand chan struct{}
	wg     sync.WaitGroup

	mu      sync.Mutex // guards the fields below
	current S
	up      bool
	idle    bool // waiting for demand
	closed  bool
	failure error
	changed chan struct{} // closed on every state change
}

// New establishes the first session and fails if it cannot.
func New[S Session](opts Options[S]) (netapi.Proxy, error) {
	ctx, cancel := context.WithCancel(context.Background())
	first, err := opts.Connect(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	p := &Proxy[S]{opts: opts, ctx: ctx, cancel: cancel, demand: make(chan struct{}, 1),
		current: first, up: true, changed: make(chan struct{})}
	p.wg.Go(func() { p.supervise(first) })
	return p, nil
}

// set changes the state unless the proxy is closed.
func (p *Proxy[S]) set(change func()) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	change()
	close(p.changed)
	p.changed = make(chan struct{})
	return true
}

func (p *Proxy[S]) supervise(session S) {
	for ok := true; ok; {
		select {
		case <-p.ctx.Done():
			return
		case <-session.Done():
		}
		reason := session.Err()
		_ = session.Close()
		fatal := reason != nil && p.opts.Fatal != nil && p.opts.Fatal(reason)
		idle := !fatal && reason != nil && p.opts.Idle != nil && p.opts.Idle(reason)
		if !p.set(func() {
			var none S
			p.current, p.up, p.idle = none, false, idle
			if fatal {
				p.failure = reason
			}
		}) {
			return
		}
		if fatal {
			log.Error("vpn reconnect stopped; manual reconnect is required", "protocol", p.opts.Name, "err", reason)
			return
		}
		if idle {
			log.Info("vpn disconnected while idle; reconnecting on next request", "protocol", p.opts.Name)
		} else {
			log.Warn("vpn disconnected; reconnecting", "protocol", p.opts.Name, "err", reason)
		}
		session, ok = p.reconnect(idle)
	}
}

func (p *Proxy[S]) reconnect(idle bool) (none S, _ bool) {
	delay := initialDelay
	wait := jitter(delay)
	if idle {
		select {
		case <-p.ctx.Done():
			return none, false
		case <-p.demand:
		}
		p.set(func() {
			p.idle = false
			select {
			case <-p.demand:
			default:
			}
		})
		wait = 0
	}
	for {
		timer := time.NewTimer(wait)
		select {
		case <-p.ctx.Done():
			timer.Stop()
			return none, false
		case <-timer.C:
		}
		next, err := p.opts.Connect(p.ctx)
		if err == nil {
			if !p.set(func() { p.current, p.up = next, true }) {
				_ = next.Close()
				return none, false
			}
			log.Info("vpn reconnected", "protocol", p.opts.Name)
			return next, true
		}
		if p.ctx.Err() != nil {
			return none, false
		}
		if p.opts.Fatal != nil && p.opts.Fatal(err) {
			p.set(func() { p.failure = err })
			log.Error("vpn reconnect stopped; manual reconnect is required", "protocol", p.opts.Name, "err", err)
			return none, false
		}
		log.Warn("vpn reconnect failed", "protocol", p.opts.Name, "err", err)
		delay = nextDelay(delay)
		wait = jitter(delay)
	}
}

func nextDelay(delay time.Duration) time.Duration { return min(delay*2, maximumDelay) }

// jitter shortens a delay by up to a fifth.
func jitter(delay time.Duration) time.Duration {
	return delay - time.Duration(rand.Int64N(int64(delay/5)+1))
}

// Session returns the current session, waiting for a reconnect if necessary.
func (p *Proxy[S]) Session(ctx context.Context) (S, error) {
	for {
		session, changed, err := p.usable(netapi.IsBackgroundProbe(ctx))
		if err != nil || changed == nil {
			return session, err
		}
		select {
		case <-ctx.Done():
			return session, ctx.Err()
		case <-changed:
		}
	}
}

// usable returns the current session or, when there is none yet, the channel
// that reports the next state change. Background probes neither wait for a
// reconnect nor wake an idle VPN.
func (p *Proxy[S]) usable(background bool) (none S, changed <-chan struct{}, _ error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.closed:
		return none, nil, net.ErrClosed
	case p.failure != nil:
		return none, nil, p.failure
	case p.up && p.current.Err() == nil:
		return p.current, nil, nil
	case background:
		return none, nil, netapi.ErrBackgroundProbeUnavailable
	}
	if p.idle {
		select {
		case p.demand <- struct{}{}:
		default:
		}
	}
	return none, p.changed, nil
}

func (p *Proxy[S]) Conn(ctx context.Context, address netapi.Address) (net.Conn, error) {
	session, err := p.Session(ctx)
	if err != nil {
		return nil, err
	}
	return session.Conn(ctx, address)
}

func (p *Proxy[S]) PacketConn(ctx context.Context, address netapi.Address) (net.PacketConn, error) {
	session, err := p.Session(ctx)
	if err != nil {
		return nil, err
	}
	return session.PacketConn(ctx, address)
}

func (p *Proxy[S]) Ping(ctx context.Context, address netapi.Address) (uint64, error) {
	session, err := p.Session(ctx)
	if err != nil {
		return 0, err
	}
	return session.Ping(ctx, address)
}

// peek returns the usable session without waiting for or causing a reconnect.
func (p *Proxy[S]) peek() (session S, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current, p.up && p.current.Err() == nil
}

func (p *Proxy[S]) StackDiagnostic(limit int) lightweight.StackDiagnostics {
	session, ok := p.peek()
	if !ok {
		return lightweight.StackDiagnostics{}
	}
	return session.StackDiagnostic(limit)
}

func (p *Proxy[S]) NodeExtraInfo() contractnode.NodeExtraInfo {
	if session, ok := p.peek(); ok {
		if provider, ok := any(session).(interface {
			NodeExtraInfo() contractnode.NodeExtraInfo
		}); ok {
			return provider.NodeExtraInfo()
		}
	}
	return contractnode.NodeExtraInfo{}
}

func (p *Proxy[S]) NodeRuntimeStatus() contractnode.ProtocolRuntimeStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	status := contractnode.ProtocolRuntimeStatus{State: "reconnecting", UpdatedAt: time.Now().Unix()}
	switch {
	case p.closed:
		status.State = "closed"
	case p.failure != nil:
		status.State = "authentication_failed"
	case p.up:
		return p.current.NodeRuntimeStatus()
	case p.idle:
		status.State = "idle"
	}
	return status
}

func (p *Proxy[S]) Close() error {
	var session S
	var up bool
	p.set(func() {
		session, up = p.current, p.up
		p.up, p.closed = false, true
	})
	p.cancel()
	var err error
	if up {
		err = session.Close()
	}
	p.wg.Wait()
	return err
}
