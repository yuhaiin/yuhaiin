package reconnect

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	contractnode "github.com/Asutorufa/yuhaiin/pkg/contract/node"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight"
)

var (
	errAuth = errors.New("rejected")
	errIdle = errors.New("idle")
)

type session struct {
	netapi.Proxy
	mtu  int
	done chan struct{}
	once sync.Once
	err  atomic.Pointer[error]
}

func newSession(mtu int) *session { return &session{mtu: mtu, done: make(chan struct{})} }

func (s *session) end(err error) { s.once.Do(func() { s.err.Store(&err); close(s.done) }) }

func (s *session) Done() <-chan struct{} { return s.done }
func (s *session) Close() error          { s.end(net.ErrClosed); return nil }
func (s *session) Err() error {
	if err := s.err.Load(); err != nil {
		return *err
	}
	return nil
}
func (s *session) StackDiagnostic(int) lightweight.StackDiagnostics {
	return lightweight.StackDiagnostics{MTU: s.mtu}
}
func (s *session) NodeRuntimeStatus() contractnode.ProtocolRuntimeStatus {
	return contractnode.ProtocolRuntimeStatus{State: "connected"}
}

// start returns a proxy whose connection attempts return the given results.
func start(t *testing.T, results ...any) (*Proxy[*session], *atomic.Int32) {
	t.Helper()
	var attempts atomic.Int32
	p, err := New(Options[*session]{
		Name: "test",
		Connect: func(ctx context.Context) (*session, error) {
			n := int(attempts.Add(1))
			if n > len(results) {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if err, ok := results[n-1].(error); ok {
				return nil, err
			}
			return results[n-1].(*session), nil
		},
		Fatal: func(err error) bool { return errors.Is(err, errAuth) },
		Idle:  func(err error) bool { return errors.Is(err, errIdle) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p.(*Proxy[*session]), &attempts
}

func check(t *testing.T, p *Proxy[*session], state string, mtu int) {
	t.Helper()
	if got := p.NodeRuntimeStatus().State; got != state {
		t.Fatalf("state = %q, want %q", got, state)
	}
	if got := p.StackDiagnostic(1).MTU; got != mtu {
		t.Fatalf("diagnostic MTU = %d, want %d", got, mtu)
	}
}

func TestReplacesDroppedSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := newSession(1300), newSession(1400)
		p, attempts := start(t, first, errors.New("temporary"), second)
		check(t, p, "connected", 1300)
		first.end(errors.New("dropped"))
		synctest.Wait()
		check(t, p, "reconnecting", 0)

		if _, err := p.Session(netapi.WithBackgroundProbe(t.Context())); !errors.Is(err, netapi.ErrBackgroundProbeUnavailable) {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if _, err := p.Session(short); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if got, err := p.Session(t.Context()); err != nil || got != second || attempts.Load() != 3 {
			t.Fatalf("session = %v, %v after %d attempts", got, err, attempts.Load())
		}
		check(t, p, "connected", 1400)

		if err := p.Close(); err != nil {
			t.Fatal(err)
		}
		check(t, p, "closed", 0)
		if !errors.Is(second.Err(), net.ErrClosed) {
			t.Fatal("session outlived the proxy")
		}
		if _, err := p.Session(t.Context()); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	})
}

func TestIdleSessionWaitsForDemand(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := newSession(1300), newSession(1400)
		p, attempts := start(t, first, second)
		defer p.Close()
		first.end(errIdle)
		time.Sleep(time.Hour)
		if _, err := p.Session(netapi.WithBackgroundProbe(t.Context())); !errors.Is(err, netapi.ErrBackgroundProbeUnavailable) {
			t.Fatal(err)
		}
		synctest.Wait()
		check(t, p, "idle", 0)
		if got := attempts.Load(); got != 1 {
			t.Fatalf("%d attempts before demand", got)
		}
		begin := time.Now()
		if got, err := p.Session(t.Context()); err != nil || got != second || time.Since(begin) != 0 {
			t.Fatalf("session = %v, %v after %v", got, err, time.Since(begin))
		}
	})
}

func TestFatalErrorStopsReconnecting(t *testing.T) {
	for name, drop := range map[string]error{"on connect": errors.New("dropped"), "on drop": errAuth} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := newSession(1300)
				p, attempts := start(t, first, errAuth)
				first.end(drop)
				time.Sleep(time.Hour)
				synctest.Wait()
				check(t, p, "authentication_failed", 0)
				if _, err := p.Session(t.Context()); !errors.Is(err, errAuth) {
					t.Fatal(err)
				}
				if got := attempts.Load(); got > 2 {
					t.Fatalf("%d attempts", got)
				}
				_ = p.Close()
				check(t, p, "closed", 0)
			})
		})
	}
}

func TestBackoffCapsAndJitters(t *testing.T) {
	for delay, want := range map[time.Duration]time.Duration{
		time.Second: 2 * time.Second, 32 * time.Second: maximumDelay, maximumDelay: maximumDelay,
	} {
		if got := nextDelay(delay); got != want {
			t.Errorf("nextDelay(%s) = %s, want %s", delay, got, want)
		}
	}
	for range 100 {
		if got := jitter(10 * time.Second); got < 8*time.Second || got > 10*time.Second {
			t.Fatalf("jitter(10s) = %s", got)
		}
	}
}
