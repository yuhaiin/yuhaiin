package lightweight

import "github.com/Asutorufa/yuhaiin/pkg/net/fq"

func (s *Stack) initOutput(mode fq.SchedulerMode, packets int, bytes int64) {
	s.output = fq.NewOutputQueue(fq.OutputOptions[*ownedBuffer]{
		Limits: fq.FairConfig{MaxPackets: packets, MaxBytes: bytes}, Mode: mode,
		Size:     func(p *ownedBuffer) int { return len(outputBytes(p)) },
		Classify: func(p *ownedBuffer) fq.Classification { return fq.Classify(outputBytes(p)) },
		Release:  func(p *ownedBuffer) { p.release(); s.drops.Add(1) },
	})
}
func (s *Stack) dequeueOutputBatch(dst []*ownedBuffer) int {
	n := s.output.DequeueBatch(dst, true)
	for range n {
		if s.outputCount.Load() == 0 {
			break
		}
		s.wakeOutput()
	}
	return n
}
func outputBytes(p *ownedBuffer) []byte {
	if p == nil || p.offset < 0 || p.offset >= len(p.data) {
		return nil
	}
	return p.data[p.offset:]
}
