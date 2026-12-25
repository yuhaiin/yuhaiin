package lightweight

import "sync"

// timeWaitQueue orders TIME-WAIT connections by entry time. Links are embedded
// in the connection. Lock order: connection -> queue; eviction releases the
// queue before it takes the connection lock.
type timeWaitQueue struct {
	mu         sync.Mutex
	head, tail *TCPConn
}

func (q *timeWaitQueue) push(c *TCPConn) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if c.timeWaitQueued {
		return
	}
	c.timeWaitQueued = true
	c.timeWaitPrev = q.tail
	if q.tail == nil {
		q.head = c
	} else {
		q.tail.timeWaitNext = c
	}
	q.tail = c
}
func (q *timeWaitQueue) remove(c *TCPConn) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.unlink(c)
}
func (q *timeWaitQueue) pop() *TCPConn {
	q.mu.Lock()
	defer q.mu.Unlock()
	c := q.head
	if c != nil {
		q.unlink(c)
	}
	return c
}
func (q *timeWaitQueue) unlink(c *TCPConn) {
	if !c.timeWaitQueued {
		return
	}
	if c.timeWaitPrev == nil {
		q.head = c.timeWaitNext
	} else {
		c.timeWaitPrev.timeWaitNext = c.timeWaitNext
	}
	if c.timeWaitNext == nil {
		q.tail = c.timeWaitPrev
	} else {
		c.timeWaitNext.timeWaitPrev = c.timeWaitPrev
	}
	c.timeWaitPrev, c.timeWaitNext = nil, nil
	c.timeWaitQueued = false
}

// evictTimeWait frees the slot of the oldest TIME-WAIT connection. Its owner
// can still read data that was already received.
func (s *Stack) evictTimeWait() bool {
	c := s.timeWait.pop()
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == TimeWait {
		c.finish(nil)
		s.remove(c)
	}
	return true
}

// yieldTuple reports whether a new SYN may replace this connection. RFC 9293
// section 3.10.7.4 permits it in TIME-WAIT when the SYN lies beyond the old
// sequence space. A closed connection only retains unread data for its owner.
func (c *TCPConn) yieldTuple(seq uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.state == TimeWait && !before(seq, c.rcvNxt):
		c.finish(nil)
	case c.state != Closed:
		return false
	}
	c.stack.remove(c)
	return true
}
