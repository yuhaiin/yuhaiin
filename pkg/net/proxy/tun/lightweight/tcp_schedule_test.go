package lightweight

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/fq"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight/recovery"
)

// scheduleTestConn has queued segments of 1000 bytes and no running workers.
func scheduleTestConn(t *testing.T, segments int) *TCPConn {
	t.Helper()
	s := &Stack{config: Config{MemoryLimit: 1 << 20, SendBuffer: 1 << 20, CongestionControl: "cubic"}, done: make(chan struct{})}
	s.scheduler = newScheduler(s.done)
	s.initOutput(fq.SchedulerFIFO, 64, 1<<20)
	s.buffers.init(s)
	s.buffers.cacheLimit = 0
	c := &TCPConn{stack: s, key: flowKey{local: netip.MustParseAddrPort("192.0.2.1:1000"), remote: netip.MustParseAddrPort("192.0.2.2:2000")}, state: Established, mss: 1000, pathMSS: 1460, sndUna: 1, sndNxt: 1, sndEnd: 1, peerWindow: 65535, receiveLimit: 65535, rto: time.Second}
	c.job = timerJob{index: -1, run: c.onTimer}
	err := c.newController()
	if err != nil {
		t.Fatal(err)
	}
	if c.detector, err = recovery.New("classic"); err != nil {
		t.Fatal(err)
	}
	for range segments {
		owner, err := s.buffers.get(1000)
		if err != nil || !s.reserve(segmentCharge) {
			t.Fatal(err)
		}
		v := s.buffers.takeSegment()
		*v = sendSegment{seq: c.sndEnd, flags: flagACK, data: owner.data, owner: owner}
		c.tx.push(v)
		c.sndEnd += 1000
	}
	return c
}

func TestSchedulePostponesOnlyNearDeadlines(t *testing.T) {
	c := scheduleTestConn(t, 0)
	now := time.Now()
	check := func(what string, want time.Time) {
		t.Helper()
		if c.job.index < 0 || !c.job.at.Equal(want) {
			t.Fatalf("%s: job=%d at %v, want %v", what, c.job.index, c.job.at.Sub(now), want.Sub(now))
		}
	}
	first := now.Add(time.Second)
	c.endAt = first
	c.schedule(now)
	check("first deadline", first)
	c.endAt = first.Add(time.Minute)
	c.schedule(now)
	check("a later deadline keeps the distant job", first)
	c.schedule(first.Add(-scheduleSlack / 2))
	check("a near job is postponed", c.endAt)
	c.endAt = now.Add(time.Millisecond)
	c.schedule(now)
	check("an earlier deadline is installed", c.endAt)
	c.endAt = now.Add(time.Hour)
	c.outputReady.Store(true)
	c.schedule(now)
	check("output capacity runs at once", now)
	c.outputReady.Store(false)
	c.endAt = time.Time{}
	c.schedule(now)
	if c.job.index >= 0 {
		t.Fatal("job left without a deadline")
	}
	c.schedule(now)
	c.endAt = first
	c.schedule(now)
	check("deadline after an idle period", first)
}

// An early run finds nothing due and must install the remaining deadline.
func TestScheduleEarlyRunInstallsDeadline(t *testing.T) {
	c := scheduleTestConn(t, 0)
	now := time.Now()
	c.endAt = now.Add(time.Second)
	c.schedule(now)
	c.endAt = now.Add(time.Minute)
	c.schedule(now)
	c.stack.scheduler.set(&c.job, time.Time{}) // the scheduler removes a job before it runs it
	c.onTimer(now)
	if c.job.index < 0 || !c.job.at.Equal(c.endAt) {
		t.Fatalf("job=%d at %v, want %v", c.job.index, c.job.at.Sub(now), time.Minute)
	}
}

func TestSentPrefixIsTracked(t *testing.T) {
	c := scheduleTestConn(t, 6)
	check := func(what string, want int) {
		t.Helper()
		sent := 0
		for _, v := range c.tx.values() {
			if v.transmissions > 0 {
				sent++
			}
		}
		if sent != want || c.txSent != want || c.nextSendIndex() != want && !c.repairPending {
			t.Fatalf("%s: txSent=%d next=%d, %d segments were sent, want %d", what, c.txSent, c.nextSendIndex(), sent, want)
		}
	}
	now := time.Now()
	for _, v := range c.tx.values()[:4] {
		if !c.transmit(v, now, false) {
			t.Fatal("transmit failed")
		}
	}
	check("sent", 4)
	c.transmit(c.tx.values()[0], now, true)
	check("retransmitted", 4)
	c.processAck(1001, 65535, 0, tcpOptions{}, now, true)
	check("acknowledged", 3)
	c.mss = 500
	c.resegment()
	check("split for a smaller MTU", 6)
	c.finish(nil)
	check("finished", 0)
}
