package netapi

import (
	"fmt"
	"slices"
	"testing"
)

func TestDialForkIsolatesOptionsAndHistoryButRetainsRoutingIdentity(t *testing.T) {
	parent := WithContext(t.Context())
	parent.SetInboundID("inbound").SetMatchedRule("rule", "Work").SetSelector("selector", "Shared").SetGeo("JP")
	parent.NewRuleMatch("rule", "Work")
	parent.AddConditionHistory("list", "sites", "Websites", true)
	parent.ConnOptions().Resolver().SetMode(ResolverModePreferIPv4)
	child := ForkContext(parent)
	child.SetGeo("US")
	child.SetMatchedRule("nested", "Nested")
	child.ConnOptions().Resolver().SetMode(ResolverModePreferIPv6)
	child.ConnOptions().SetBindInterface("winner-interface")
	child.AddConditionHistory("list", "other", "Other data", false)
	child.Hash, child.NodeName = "winner", "Winning node"
	if parent.GetGeo() != "JP" || parent.ConnOptions().Resolver().Mode() != ResolverModePreferIPv4 || len(parent.MatchHistory()[0].History) != 1 {
		t.Fatal("attempt mutated parent metadata")
	}
	if child.GetInboundID() != "inbound" {
		t.Fatal("attempt lost inbound identity")
	}
	parent.AcceptDialResult(child)
	id, _ := parent.MatchedRule()
	selector, _ := parent.Selector()
	if parent.Hash != "winner" || parent.NodeName != "Winning node" || parent.ConnOptions().BindInterface() != "winner-interface" || id != "rule" || selector != "selector" {
		t.Fatal("winner metadata or routing identity lost")
	}
}

func TestRuleMatchReserveAndCompact(t *testing.T) {
	c := GetContext(WithContext(t.Context()))
	c.ReserveRuleMatches(20)
	allocs := testing.AllocsPerRun(1, func() {
		c.ruleChain = c.ruleChain[:0]
		for range 20 {
			c.NewRuleMatch("", "r")
		}
	})
	if allocs != 0 {
		t.Fatalf("reserved chain reallocated %v times", allocs)
	}

	c.ruleChain = c.ruleChain[:3]
	c.CompactRuleMatches()
	if len(c.ruleChain) != 3 || cap(c.ruleChain) != 3 {
		t.Fatalf("len=%d cap=%d after compact", len(c.ruleChain), cap(c.ruleChain))
	}

	// A forked child must not write into the parent's shared backing array.
	parent := GetContext(WithContext(t.Context()))
	parent.NewRuleMatch("p", "p")
	parent.ReserveRuleMatches(4)
	child := ForkContext(parent)
	child.ReserveRuleMatches(4)
	child.NewRuleMatch("c", "c")
	parent.NewRuleMatch("p2", "p2")
	if child.MatchHistory()[1].RuleID != "c" || parent.MatchHistory()[1].RuleID != "p2" {
		t.Fatalf("shared history corrupted: parent=%+v child=%+v", parent.MatchHistory(), child.MatchHistory())
	}
}

func TestAcceptDialResultCopiesBindings(t *testing.T) {
	// Neither side recorded options: nothing to copy, nothing to allocate.
	parent, child := WithContext(t.Context()), WithContext(t.Context())
	parent.AcceptDialResult(child)
	if parent.connOptions != nil || child.connOptions != nil {
		t.Fatal("allocated unused options")
	}

	child.ConnOptions().SetBindAddress("192.0.2.1").SetBindInterface("eth0")
	parent.AcceptDialResult(child)
	if o := parent.ConnOptions(); o.BindAddress() != "192.0.2.1" || o.BindInterface() != "eth0" {
		t.Fatal("lost winner bindings")
	}

	// A winner without bindings clears those of an earlier dial.
	parent.AcceptDialResult(WithContext(t.Context()))
	if o := parent.ConnOptions(); o.BindAddress() != "" || o.BindInterface() != "" {
		t.Fatal("kept stale bindings")
	}
}

func TestResolverOptionsOpts(t *testing.T) {
	for _, test := range []struct {
		mode    ResolverMode
		reverse bool
		want    ResolverMode
	}{
		{ResolverModeNoSpecified, false, ResolverModeNoSpecified},
		{ResolverModeNoSpecified, true, ResolverModeNoSpecified},
		{ResolverModePreferIPv4, false, ResolverModePreferIPv4},
		{ResolverModePreferIPv4, true, ResolverModePreferIPv4},
		{ResolverModePreferIPv6, false, ResolverModePreferIPv6},
		{ResolverModePreferIPv6, true, ResolverModePreferIPv4},
	} {
		var got LookupIPOption
		for _, opt := range (ResolverOptions{mode: test.mode}).Opts(test.reverse) {
			opt(&got)
		}
		if got.Mode != test.want {
			t.Errorf("mode %v reverse %v: got %v, want %v", test.mode, test.reverse, got.Mode, test.want)
		}
	}
}

// Rules share chunks of history, which must not mix up results of rules, forks
// or conditions.
func TestRuleHistoriesShareStorageSafely(t *testing.T) {
	parent := WithContext(t.Context())
	want := map[string][]string{}
	record := func(c *Context, rule string, conditions int) {
		c.NewRuleMatch(rule, rule)
		for i := range conditions {
			name := fmt.Sprint(rule, "/", i)
			c.AddConditionHistory("list", name, name, false)
			want[rule] = append(want[rule], name)
		}
	}
	check := func(c *Context, rules int) {
		t.Helper()
		if len(c.MatchHistory()) != rules {
			t.Fatalf("got %d rules, want %d", len(c.MatchHistory()), rules)
		}
		for _, entry := range c.MatchHistory() {
			var got []string
			for _, result := range entry.History {
				got = append(got, result.ID)
			}
			if !slices.Equal(got, want[entry.RuleID]) {
				t.Errorf("rule %s: got %v, want %v", entry.RuleID, got, want[entry.RuleID])
			}
			if len(entry.History) == 0 && entry.History != nil {
				t.Errorf("rule %s: empty history is not nil", entry.RuleID)
			}
		}
	}

	parent.ReserveRuleMatches(4)
	for i := range 40 {
		record(parent, fmt.Sprint("p", i), i%5)
	}
	child := ForkContext(parent)
	reserved := ForkContext(parent)
	reserved.ReserveRuleMatches(8)
	for i := range 10 {
		record(child, fmt.Sprint("c", i), 1+i%3)
		record(reserved, fmt.Sprint("r", i), 1+i%2)
		record(parent, fmt.Sprint("q", i), i%4)
	}
	record(parent, "empty", 0)
	for _, c := range []*Context{parent, child, reserved} {
		c.CompactRuleMatches()
	}
	check(parent, 51)
	check(child, 50)
	check(reserved, 50)
}
