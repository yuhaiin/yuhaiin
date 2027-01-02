package trafficcontrol

import (
	"github.com/Asutorufa/yuhaiin/pkg/net/admission"
	"github.com/Asutorufa/yuhaiin/pkg/net/fq"
)

// Status contains only bounded aggregate counters; never publish dynamic
// source IPs, users, destinations or per-flow IDs as metric labels.
type Status struct {
	Queues        []QueueStatus      `json:"queues,omitempty"`
	Global        admission.Counters `json:"global"`
	NAT           admission.Counters `json:"nat"`
	Shaping       Usage              `json:"shaping"`
	InboundScopes []ScopeStatus      `json:"inboundScopes"`
	Truncated     bool               `json:"truncated"`
}

type ScopeStatus struct {
	ID       string             `json:"id"`
	Counters admission.Counters `json:"counters"`
}

type QueueStatus struct {
	ID       string       `json:"id"`
	Counters fq.FairStats `json:"counters"`
}

func (s *Status) AddQueue(id string, counters fq.FairStats) bool {
	if len(s.Queues) >= 64 {
		s.Truncated = true
		return false
	}
	s.Queues = append(s.Queues, QueueStatus{ID: id, Counters: counters})
	return true
}
