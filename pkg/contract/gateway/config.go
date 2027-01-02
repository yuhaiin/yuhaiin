package gateway

import (
	"fmt"
	"iter"
	"slices"
)

// Validate checks the version and that every resource belongs to one Gateway.
// The Gateway engine validates the settings themselves when it compiles them.
func (c Config) Validate() error {
	if c.Version != Version {
		return fmt.Errorf("unsupported Gateway configuration version %d (expected %d)", c.Version, Version)
	}
	gateways, rules, pools, filters := ids{}, ids{}, ids{}, ids{}
	for _, g := range c.Gateways {
		if !gateways.add(g.ID) {
			return fmt.Errorf("duplicate or empty Gateway ID %q", g.ID)
		}
		own := ids{}
		for _, pool := range g.BackendPools {
			if !pools.add(pool.ID) {
				return fmt.Errorf("duplicate or empty backend pool %q", pool.ID)
			}
			own.add(pool.ID)
		}
		for _, filter := range g.Filters {
			if !filters.add(filter.ID) {
				return fmt.Errorf("duplicate or empty URL filter %q", filter.ID)
			}
		}
		for _, rule := range g.Policies {
			if !rules.add(rule.ID) {
				return fmt.Errorf("duplicate or empty HTTP policy %q", rule.ID)
			}
		}
		for action := range g.Actions() {
			if action.Type == "reverse_proxy" && !own[action.Upstream] {
				return fmt.Errorf("gateway %s references foreign backend pool %q", g.ID, action.Upstream)
			}
		}
	}
	return nil
}

type ids map[string]bool

func (s ids) add(id string) bool {
	if id == "" || s[id] {
		return false
	}
	s[id] = true
	return true
}

// Actions yields the fallback and the action of every policy.
func (g Gateway) Actions() iter.Seq[Action] {
	return func(yield func(Action) bool) {
		if !yield(g.Fallback) {
			return
		}
		for _, rule := range g.Policies {
			if !yield(rule.Action) {
				return
			}
		}
	}
}

// Normalize returns c with its legacy spellings replaced. It does not modify c.
func (c Config) Normalize() Config {
	c.Gateways = slices.Clone(c.Gateways)
	for i := range c.Gateways {
		g := &c.Gateways[i]
		if g.Listener != nil && g.Listener.Listen == "" {
			g.Listener = nil
		}
		g.Policies = slices.Clone(g.Policies)
		for j := range g.Policies {
			g.Policies[j].Match = NormalizeCondition(g.Policies[j].Match)
		}
	}
	return c
}

// PreserveDisabledGuards prevents an older editor from removing an import
// safety guard. Explicitly enabling the Gateway releases the guard.
func PreserveDisabledGuards(old, next []Gateway) []Gateway {
	guarded := make(map[string]bool, len(old))
	for _, g := range old {
		guarded[g.ID] = g.RejectWhenDisabled
	}
	result := slices.Clone(next)
	for i := range result {
		g := &result[i]
		if g.Enabled {
			g.RejectWhenDisabled = false
		} else if guarded[g.ID] {
			g.RejectWhenDisabled = true
		}
	}
	return result
}

// NormalizeCondition converts legacy single-value leaves to the canonical
// multi-value representation. The result owns its child slices and never
// exposes deprecated "value" in a newly serialized configuration.
func NormalizeCondition(c Condition) Condition {
	if c.Field != "" {
		if len(c.Values) == 0 && c.Value != "" {
			c.Values = []string{c.Value}
		}
		c.Value = ""
		return c
	}
	if c.All != nil {
		children := make([]Condition, len(c.All))
		for i, child := range c.All {
			children[i] = NormalizeCondition(child)
		}
		c.All = children
	}
	if c.Any != nil {
		children := make([]Condition, len(c.Any))
		for i, child := range c.Any {
			children[i] = NormalizeCondition(child)
		}
		c.Any = children
	}
	if c.Not != nil {
		child := NormalizeCondition(*c.Not)
		c.Not = &child
	}
	c.Value = ""
	return c
}
