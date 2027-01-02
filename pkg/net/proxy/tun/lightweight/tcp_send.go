package lightweight

import (
	"encoding/binary"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight/congestion"
	"github.com/Asutorufa/yuhaiin/pkg/net/proxy/tun/lightweight/recovery"
)

func (c *TCPConn) receiveWindow() uint32 {
	free := uint32(max(0, c.receiveLimit-c.rxBytes))
	if before(c.rcvNxt+free, c.rcvAdv) {
		free = c.rcvAdv - c.rcvNxt
	}
	return free
}
func (c *TCPConn) headerOptions(dst []byte, syn bool) []byte {
	if syn {
		b := dst[:12]
		copy(b, []byte{2, 4, byte(c.pathMSS >> 8), byte(c.pathMSS), 4, 2, 1, 3, 3, byte(c.ownScale), 1, 1})
		return b
	}
	if !c.sack || len(c.ooo) == 0 && !c.dsackPending {
		return nil
	}
	var ranges [128]sackBlock
	rangeCount := 0
	for _, v := range c.ooo {
		end := v.seq + uint32(len(v.data))
		if rangeCount > 0 && ranges[rangeCount-1].end == v.seq {
			ranges[rangeCount-1].end = end
			continue
		}
		if rangeCount == len(ranges) {
			break
		}
		ranges[rangeCount] = sackBlock{v.seq, end}
		rangeCount++
	}
	var blocks [4]sackBlock
	n := 0
	base := 0
	if c.dsackPending {
		blocks[0] = c.dsack
		n++
		base = 1
	}
	for _, seq := range c.sackRecent[:c.sackRecentCount] {
		if n == len(blocks) {
			break
		}
		for _, block := range ranges[:rangeCount] {
			if !before(seq, block.start) && before(seq, block.end) && !slices.Contains(blocks[base:n], block) {
				blocks[n] = block
				n++
				break
			}
		}
	}
	for _, block := range ranges[:rangeCount] {
		if n == len(blocks) {
			break
		}
		if !slices.Contains(blocks[base:n], block) {
			blocks[n] = block
			n++
		}
	}
	b := dst[:4+8*n]
	b[0] = 1
	b[1] = 1
	b[2] = 5
	b[3] = byte(2 + 8*n)
	for i := range n {
		binary.BigEndian.PutUint32(b[4+8*i:], blocks[i].start)
		binary.BigEndian.PutUint32(b[8+8*i:], blocks[i].end)
	}
	return b
}
func (c *TCPConn) output(seq uint32, flags uint8, data []byte) bool {
	return c.outputSegment(seq, flags, data, 0)
}
func (c *TCPConn) outputSegment(seq uint32, flags uint8, data []byte, segmentSize int) bool {
	syn := flags&flagSYN != 0
	var options [40]byte
	opts := c.headerOptions(options[:], syn)
	// SACK blocks occupy TCP option space and reduce this packet's usable MSS.
	// A full-sized data segment can omit SACK; the cumulative ACK still applies.
	if len(data) > c.pathMSS-len(opts) {
		opts = nil
	}
	// Bound the untrusted payload before adding header sizes. This also makes
	// allocation arithmetic safe on 32-bit targets.
	maxData := 65535 - 20 - len(opts)
	if c.key.local.Addr().Is4() {
		maxData -= 20
	}
	if segmentSize == 0 {
		maxData = min(maxData, c.pathMSS-len(opts))
	} else {
		ipSize := 40
		if c.key.local.Addr().Is4() {
			ipSize = 20
		}
		maxData = min(maxData, c.stack.gsoMax-ipSize-20-len(opts))
		if segmentSize > c.pathMSS || segmentSize != c.mss || flags & ^uint8(flagACK|flagPSH) != 0 {
			c.finish(ErrMTU)
			return false
		}
	}
	if len(data) > maxData {
		c.finish(ErrMTU)
		return false
	}
	packet, ih, err := c.stack.ipBuffer(c.key.local.Addr(), c.key.remote.Addr(), 6, 20+len(opts)+len(data))
	if err != nil {
		if errors.Is(err, ErrLimit) {
			c.waitOutput(ih + 20 + len(opts) + len(data))
			if flags == flagACK && len(data) == 0 {
				c.ackPending = max(c.ackPending, 1)
			}
		} else {
			c.finish(err)
		}
		return false
	}
	b := packet.data[ih:]
	clear(b[:20])
	binary.BigEndian.PutUint16(b[:2], c.key.local.Port())
	binary.BigEndian.PutUint16(b[2:4], c.key.remote.Port())
	binary.BigEndian.PutUint32(b[4:8], seq)
	if c.state != SynSent || !syn {
		flags |= flagACK
		binary.BigEndian.PutUint32(b[8:12], c.rcvNxt)
	}
	b[12] = byte((20+len(opts))/4) << 4
	b[13] = flags
	window := c.receiveWindow()
	shift := c.ownScale
	if syn {
		shift = 0
	}
	scaled := min(window>>shift, 65535)
	binary.BigEndian.PutUint16(b[14:16], uint16(scaled))

	copy(b[20:], opts)
	copy(b[20+len(opts):], data)
	if segmentSize == 0 {
		binary.BigEndian.PutUint16(b[16:18], transportChecksum(c.key.local.Addr(), c.key.remote.Addr(), 6, b))
	} else {
		// CHECKSUM_PARTIAL starts with the non-complemented pseudo-header sum.
		// The kernel completes TCP checksums after segmenting to segmentSize.
		binary.BigEndian.PutUint16(b[16:18], fold(pseudoHeaderSum(c.key.local.Addr(), c.key.remote.Addr(), 6, len(b))))
		packet.segmentSize = segmentSize
	}
	if err := c.stack.emitOwned(packet); err != nil {
		packet.release()
		if errors.Is(err, ErrLimit) {
			h := 20
			if c.key.local.Addr().Is6() {
				h = 40
			}
			c.waitOutput(c.stack.headroom + len(b) + h)
			if flags == flagACK && len(data) == 0 {
				c.ackPending = max(c.ackPending, 1)
			}
		} else {
			c.finish(err)
		}
		return false
	}
	if !syn {
		// Window scaling rounds the wire field down. Keep the greatest right
		// edge already offered: older in-flight data remains acceptable even
		// when this ACK's quantized field represents a slightly smaller edge.
		edge := c.rcvNxt + (scaled << shift)
		if after(edge, c.rcvAdv) {
			c.rcvAdv = edge
		}
	}
	if flags&flagACK != 0 {
		if len(opts) > 0 && !syn && c.dsackPending {
			c.dsackPending = false
			c.dsackSent++
		}
		c.ackPending = 0
		c.ackAt = time.Time{}
	}
	return true
}
func (c *TCPConn) sendACK() {
	if !c.output(c.sndNxt, flagACK, nil) {
		c.schedule(time.Now())
	}
}
func (c *TCPConn) sendReset() {
	if c.output(c.sndNxt, flagRST|flagACK, nil) {
		c.stack.rstSent.Add(1)
	}
}
func (c *TCPConn) flight() uint64 { return c.bytesInFlight }

func (c *TCPConn) setSACK(v *sendSegment, sacked bool) {
	if v.sacked == sacked {
		return
	}
	if v.transmissions > 0 && !v.lossReported {
		if sacked {
			c.bytesInFlight -= uint64(v.length())
		} else {
			c.bytesInFlight += uint64(v.length())
		}
	}
	v.sacked = sacked
	if sacked {
		v.lossReported = false
		v.resend = false
	}
}
func (c *TCPConn) transmit(v *sendSegment, now time.Time, retrans bool) bool {
	if !c.output(v.seq, v.flags, v.data) {
		return false
	}
	c.recordTransmission(v, now, retrans)
	return true
}
func (c *TCPConn) recordTransmission(v *sendSegment, now time.Time, retrans bool) {
	newTransmission := v.transmissions == 0
	restoring := !newTransmission && v.lossReported && !v.sacked
	idle := newTransmission && c.sndUna == c.sndNxt
	if idle {
		c.firstFlight = now
		c.deliveredAt = now
	}
	intentionalLimit := false
	if limiter, ok := c.controller.(congestion.RateSampleLimiter); ok {
		intentionalLimit = limiter.RateSampleLimited()
	}
	if intentionalLimit || newTransmission && len(v.data) > 0 && !c.writePending && v.seq+v.length() == c.sndEnd && c.flight() < c.controller.CongestionWindow() {
		outstanding := uint64(c.sndEnd - (c.iss + uint32(c.delivered)))
		pending := c.flight()
		if newTransmission {
			pending += uint64(v.length())
		}
		c.appLimitedUntil = max(c.delivered+min(pending, outstanding), 1)
	}
	v.delivered = c.delivered
	v.deliveredAt = c.deliveredAt
	v.firstFlight = c.firstFlight
	v.lostAtSend = c.lost
	v.txInFlight = c.flight()
	if newTransmission || restoring {
		v.txInFlight += uint64(v.length())
	}
	if newTransmission {
		v.firstSent = now
	}
	v.appLimited = c.appLimitedUntil > 0
	c.controller.OnPacketSent(congestion.SentPacket{Now: now, Bytes: uint64(v.length()), BytesInFlight: c.flight(), Delivered: c.delivered, AppLimited: v.appLimited, IdleRestart: idle, Retransmission: retrans})
	if newTransmission || restoring {
		c.bytesInFlight += uint64(v.length())
	}
	v.lossReported = false
	if retrans {
		v.retransmitEnd = c.sndNxt
	}
	v.sent = now
	v.resend = false
	v.transmissions++
	if retrans {
		c.retransmitted++
		c.stack.retransmissions.Add(1)
	} else {
		c.sndNxt = v.seq + v.length()
	}
	if c.detector != nil {
		c.detector.Sent(recovery.SentEvent{Segment: recoverySegment(v), Next: c.sndNxt})
	}
	// A byte cwnd need not be an MSS multiple. If the next packet does not
	// fit, the sender is cwnd limited even though flight is slightly below cwnd.
	if before(c.sndNxt, c.sndEnd) {
		next := min(c.mss, int(c.sndEnd-c.sndNxt))
		if c.flight()+uint64(next) > c.controller.CongestionWindow() {
			c.cwndLimited = true
		}
	}
	rate := c.controller.PacingRate()
	if rate > 0 {
		c.paceAt = pacingDeadline(now, c.paceAt, v.length(), rate)
	}
	if c.rtoAt.IsZero() {
		c.rtoAt = now.Add(c.rto)
	}
}
func pacingDeadline(now, previous time.Time, bytes uint32, rate uint64) time.Time {
	spacing := time.Duration(float64(bytes) / float64(rate) * float64(time.Second))
	// Preserve earned pacing credit when the shared timer runs late. Restarting
	// from now on every packet turns timer granularity into a throughput cap.
	// At most one millisecond of credit is retained; cwnd and the 64-packet pump
	// budget independently bound a catch-up burst. Idle time cannot accumulate.
	base := now
	if !previous.IsZero() {
		base = maxTime(now.Add(-congestion.DefaultPacingQuantum), previous)
	}
	return base.Add(max(spacing, time.Nanosecond))
}
func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
func (c *TCPConn) pump(now time.Time) {
	if c.outputWaiting || c.state == Closed || c.state == TimeWait {
		c.schedule(now)
		return
	}
	sent := 0
	for sent < congestion.DefaultMaxBurstPackets {
		i := c.nextSendIndex()
		if i == c.tx.len() {
			break
		}
		v := c.tx.values()[i]
		if v.resend || v.lossReported {
			if v.lossReported && c.flight()+uint64(v.length()) > c.controller.CongestionWindow() {
				break
			}
			// PMTU replacements reuse already admitted sequence space. They do not
			// consume a new congestion/window allowance or advance sndNxt.
			if !c.paceAt.IsZero() && now.Before(c.paceAt) {
				break
			}
			if !c.transmit(v, now, true) {
				break
			}
			sent++
			continue
		}
		if v.flags&flagSYN == 0 {
			if c.state == SynSent || c.state == SynReceived {
				break
			}
			if !c.paceAt.IsZero() && now.Before(c.paceAt) {
				break
			}
			right := c.sndUna + c.peerWindow
			if !before(v.seq, right) {
				break
			}
			available := uint64(right - v.seq)
			flight := c.flight()
			cwnd := c.controller.CongestionWindow()
			if flight >= cwnd {
				break
			}
			available = min(available, cwnd-flight, uint64(c.mss))
			if available < uint64(v.length()) {
				if len(v.data) == 0 || available == 0 || flight > 0 {
					break
				}
				// Split only untransmitted buffers. Ownership/accounting stays with the
				// backing allocation; both read-only views retain it until ACKed.
				n := int(available)
				if n >= len(v.data) {
					break
				}
				if c.tx.len() >= maxSendSegments || !c.stack.reserve(segmentCharge) {
					c.finish(ErrLimit)
					return
				}
				v.owner.hold()
				tail := c.stack.buffers.takeSegment()
				*tail = sendSegment{seq: v.seq + uint32(n), flags: v.flags, data: v.data[n:], owner: v.owner}
				v.data = v.data[:n]
				c.tx.insert(i+1, tail)
			}
		}
		if count := c.transmitGroup(i, now, congestion.DefaultMaxBurstPackets-sent); count != 0 {
			if count < 0 {
				break
			}
			sent += count
			continue
		}
		if !c.transmit(v, now, false) {
			break
		}
		sent++
	}
	if c.peerWindow == 0 && c.tx.len() > 0 && c.persistAt.IsZero() {
		c.persistAt = now.Add(c.rto)
	}
	if c.peerWindow > 0 {
		c.persistAt = time.Time{}
	}
	if sent > 0 && c.detectLoss(recovery.Transmit, now, 0, false, nil, false) {
		c.detectorAt = now
	}
	c.schedule(now)
}

// Group only contiguous immutable views belonging to one Write allocation.
// Wire MSS, cwnd, rwnd, pacing quantum and the logical-packet work budget still
// bound the group. Retransmissions retain individual descriptors and wire MSS.
func (c *TCPConn) transmitGroup(index int, now time.Time, budget int) int {
	if c.stack.gsoMax == 0 || budget < 2 {
		return 0
	}
	values := c.tx.values()[index:]
	first := values[0]
	if first.transmissions != 0 || first.owner == nil || len(first.data) != c.mss || first.flags & ^uint8(flagACK|flagPSH) != 0 {
		return 0
	}
	h := 40
	if c.key.local.Addr().Is6() {
		h = 60
	}
	limit := min(c.stack.gsoMax-h, int(c.sndUna+c.peerWindow-first.seq), int(c.controller.CongestionWindow()-c.flight()))
	if rate := c.controller.PacingRate(); rate > 0 {
		quantum := int(min(float64(limit), float64(rate)*congestion.DefaultPacingQuantum.Seconds()))
		limit = min(limit, max(c.mss, quantum))
	}
	length, count := len(first.data), 1
	for _, next := range values[1:] {
		if count == budget || next.transmissions != 0 || next.owner != first.owner || next.flags != first.flags || next.seq != first.seq+uint32(length) || len(next.data) == 0 || len(next.data) > c.mss || length+len(next.data) > limit {
			break
		}
		length += len(next.data)
		count++
		if len(next.data) < c.mss {
			break
		}
	}
	if count == 1 {
		return 0
	}
	if !c.outputSegment(first.seq, first.flags, first.data[:length], c.mss) {
		return -1
	}
	for _, v := range values[:count] {
		c.recordTransmission(v, now, false)
	}
	return count
}

// New transmissions form a suffix. Only loss and PMTU feedback can make a
// sent entry runnable again; scan that prefix only while such repair is pending.
// Binary search remains valid across ACK pops, partial splits and queue compaction.
func (c *TCPConn) nextSendIndex() int {
	values := c.tx.values()
	n := len(c.sentSegments())
	if c.repairPending {
		for i, v := range values[:n] {
			if v.resend || v.lossReported {
				return i
			}
		}
		c.repairPending = false
	}
	return n
}

// Transmissions always form a prefix. Do not scan megabytes of queued,
// untransmitted application data for every SACK at a remote bottleneck.
func (c *TCPConn) sentSegments() []*sendSegment {
	values := c.tx.values()
	n := sort.Search(len(values), func(i int) bool { return values[i].transmissions == 0 })
	return values[:n]
}

// deliverySample keeps a value snapshot: ACK processing can release or mutate
// the source descriptor before the controller consumes its timing information.
type deliverySample struct {
	segment sendSegment
	valid   bool
	bytes   uint64
}

func (s *deliverySample) credit(v *sendSegment, n uint32) {
	fresh := n - min(n, v.deliveredBytes)
	if fresh == 0 {
		return
	}
	s.bytes += uint64(fresh)
	if !s.valid || !v.sent.Before(s.segment.sent) {
		s.segment = *v
		s.valid = true
	}
}
func (c *TCPConn) processAck(ack, wnd, seq uint32, o tcpOptions, now time.Time, pure bool) {
	if after(ack, c.sndNxt) {
		return
	}
	var dsack *sackBlock
	if c.sack {
		o, dsack = splitDSACK(o, ack)
	}
	if dsack != nil {
		c.dsackReceived++
	}
	if before(ack, c.sndUna) {
		if dsack != nil {
			c.detectLoss(recovery.ACK, now, 0, o.count > 0, dsack, false)
			c.proveSpurious(*dsack, now)
		}
		return
	}
	priorFlight := c.flight()
	oldWindow := c.peerWindow
	if c.state != SynSent && c.peerScale > 0 {
		wnd <<= c.peerScale
	}
	if after(seq, c.sndWL1) || seq == c.sndWL1 && !before(ack, c.sndWL2) || c.state == SynSent {
		c.peerWindow = wnd
		c.sndWL1 = seq
		c.sndWL2 = ack
	}
	var sample deliverySample
	validSACK := c.sack && o.count > 0
	for i := range o.count {
		b := o.blocks[i]
		if !before(b.start, b.end) || before(b.start, ack) || after(b.end, c.sndNxt) {
			validSACK = false
		}
	}
	if validSACK {
		for _, v := range c.sentSegments() {
			for i := range o.count {
				b := o.blocks[i]
				if !before(v.seq, b.start) && !after(v.seq+v.length(), b.end) {
					c.creditDelivery(&sample, v, v.length(), now)
					v.deliveredBytes = v.length()
					c.setSACK(v, true)
					break
				}
			}
		}
	}
	acked := uint64(ack - c.sndUna)
	rtt := time.Duration(0)
	ambiguous := false
	if acked > 0 {
		c.sndUna = ack
		c.dupACKs = 0
		c.retries = 0
		for c.tx.len() > 0 {
			v := c.tx.values()[0]
			if v.transmissions == 0 || !after(ack, v.seq) {
				break
			}
			n := min(uint32(ack-v.seq), v.length())
			c.creditDelivery(&sample, v, n, now)
			if v.transmissions == 1 {
				rtt = now.Sub(v.firstSent)
			} else {
				ambiguous = true
			}
			if !v.sacked && !v.lossReported {
				c.bytesInFlight -= uint64(n)
			}
			if n == v.length() {
				c.tx.pop()
				c.txBytes -= len(v.data)
				fin := v.flags&flagFIN != 0
				c.stack.buffers.releaseSegment(v)
				if fin {
					c.finAcked(now)
				}
			} else {
				if n > uint32(len(v.data)) {
					break
				}
				v.deliveredBytes -= min(n, v.deliveredBytes)
				v.data = v.data[n:]
				v.seq = ack
				c.txBytes -= int(n)
				break
			}
		}
	}
	// An advancing ACK stopping at a SACKed head suggests receiver reneging.
	// ACKs themselves can reorder: give a newer ACK a bounded grace period.
	suspectReneging := acked > 0 && c.tx.len() > 0 && c.tx.values()[0].sacked
	c.delivered += sample.bytes
	if c.tx.len() == 0 || !c.tx.values()[0].sacked {
		c.renegeAt = time.Time{}
	}
	if suspectReneging && c.renegeAt.IsZero() {
		c.renegeAt = now.Add(max(c.srtt/2, 10*time.Millisecond))
	}
	if sample.bytes > 0 {
		c.deliveredAt = now
	}
	if c.appLimitedUntil > 0 && c.delivered > c.appLimitedUntil {
		c.appLimitedUntil = 0
	}
	if ambiguous {
		rtt = 0
	}
	if rtt > 0 {
		c.updateRTT(rtt)
	}
	duplicateACK := acked == 0 && pure && wnd == oldWindow && c.sndUna != c.sndNxt
	if duplicateACK {
		c.dupACKs++
	}
	newLoss := c.detectLoss(recovery.ACK, now, acked, validSACK, dsack, duplicateACK)
	event := congestion.AckEvent{Now: now, AckedBytes: acked, PriorInFlight: priorFlight, NewlyDelivered: sample.bytes, BytesInFlight: c.flight(), Delivered: c.delivered, PriorDelivered: c.delivered - sample.bytes, RTT: rtt, ACK: ack, NextSeq: c.sndNxt, CwndLimited: c.cwndLimited || priorFlight >= c.controller.CongestionWindow(), PacingDelay: max(c.paceAt.Sub(now), 0)}
	c.cwndLimited = false
	if sample.valid {
		v := &sample.segment
		interval := max(now.Sub(v.deliveredAt), v.sent.Sub(v.firstFlight))
		event.PriorDelivered = v.delivered
		event.SampleDelivered = c.delivered - v.delivered
		event.SampleLost = c.lost - v.lostAtSend
		event.TxInFlight = v.txInFlight
		event.AppLimited = v.appLimited
		if interval > 0 {
			event.DeliveryRate = uint64(float64(event.SampleDelivered) / interval.Seconds())
			event.RateSample = event.DeliveryRate > 0
			c.firstFlight = v.sent
		}
	}
	if suspectReneging {
		event.RateSample = false
		event.DeliveryRate = 0
	}
	if newLoss {
		c.retransmit(now)
	}
	if dsack != nil {
		c.proveSpurious(*dsack, now)
	}
	if acked == 0 {
		if c.recovering && duplicateACK {
			event.InRecovery = true
			c.ackController(event)
			return
		}
		if sample.bytes > 0 {
			event.InRecovery = c.recovering
			c.ackController(event)
		}
		return
	}
	recovered := c.recovering && !before(ack, c.recover)
	event.InRecovery = c.recovering
	event.RecoveryDone = recovered
	c.ackController(event)
	if recovered {
		c.recovering = false
	}
	if c.sndUna == c.sndNxt {
		c.rtoAt = time.Time{}
	} else {
		c.rtoAt = now.Add(c.rto)
	}
	// Wake a blocked writer for a worthwhile chunk, not for every ACK.
	if free := c.stack.config.SendBuffer - c.txBytes; free >= min(c.stack.config.SendBuffer/4, 65536) && c.tx.len() <= maxSendSegments*3/4 {
		c.notifyWrite()
	}
}
func (c *TCPConn) ackController(event congestion.AckEvent) {
	event.BytesInFlight = c.flight()
	event.LostBytes = c.lost - c.lossAtACK
	c.lossAtACK = c.lost
	c.controller.OnAck(event)
}
func (c *TCPConn) updateRTT(r time.Duration) {
	if c.srtt == 0 {
		c.srtt = r
		c.rttvar = r / 2
	} else {
		delta := c.srtt - r
		if delta < 0 {
			delta = -delta
		}
		c.rttvar = (3*c.rttvar + delta) / 4
		c.srtt = (7*c.srtt + r) / 8
	}
	c.rto = min(time.Minute, max(time.Second, c.srtt+max(time.Millisecond, 4*c.rttvar)))
}
func (c *TCPConn) finAcked(now time.Time) {
	switch c.state {
	case FinWait1:
		if c.recvFIN {
			c.enterTimeWait(now)
		} else {
			c.state = FinWait2
			c.endAt = now.Add(teardownTimeout)
		}
	case Closing:
		c.enterTimeWait(now)
	case LastAck:
		c.finish(nil)
	}
}
func (c *TCPConn) enterTimeWait(now time.Time) {
	c.state = TimeWait
	c.stack.timeWait.push(c)
	c.endAt = now.Add(c.stack.config.TimeWait)
	c.rtoAt = time.Time{}
	c.persistAt = time.Time{}
	c.paceAt = time.Time{}
}
