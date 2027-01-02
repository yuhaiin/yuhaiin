package route

import (
	"context"

	contractroute "github.com/Asutorufa/yuhaiin/pkg/contract/route"
	"github.com/Asutorufa/yuhaiin/pkg/net/netapi"
)

// matchValue uses strong Kleene three-valued logic: an unavailable list is
// unknown, not false. In particular, NOT unknown must not become true.
type matchValue uint8

const (
	matchFalse matchValue = iota
	matchTrue
	matchUnknown
)

type unavailableListMatcher string

func (m unavailableListMatcher) Match(ctx context.Context, _ netapi.Address) bool {
	store := netapi.GetContext(ctx)
	id := string(m)
	store.AddConditionHistory("list-unavailable", id, store.ConnOptions().ListName(id), false)
	return false
}

// An incomplete list can prove a positive match from its loaded sources,
// but a miss is UNKNOWN because another source could have matched.
type incompleteListMatcher string

func (m incompleteListMatcher) Match(ctx context.Context, addr netapi.Address) bool {
	store := netapi.GetContext(ctx)
	id := string(m)
	if store.ConnOptions().HasList(id) {
		store.AddConditionHistory("list", id, store.ConnOptions().ListName(id), true)
		return true
	}
	store.AddConditionHistory("list-incomplete", id, store.ConnOptions().ListName(id), false)
	return false
}

type threeValuedMatcher struct{ matcher Matcher }

func (m threeValuedMatcher) Match(ctx context.Context, addr netapi.Address) bool {
	return new(evaluation).evaluate(ctx, m.matcher, addr) == matchTrue
}

// evaluation is one evaluation of a rule.
type evaluation struct {
	// unresolved is set while the addresses of a domain are not looked up. Its
	// lists with IP rules are unknown instead of false.
	unresolved *hostMatcher
	// geoUnknown is set while the country of a domain is not looked up, for the
	// same reason.
	geoUnknown bool
	// needIPs reports that such a list or a country condition was reached.
	needIPs bool
}

// listMiss returns the value of a list that matches neither by name nor by a
// known address.
func (e *evaluation) listMiss(id string) matchValue {
	if e.unresolved != nil && e.unresolved.HasIPRules(id) {
		e.needIPs = true
		return matchUnknown
	}
	return matchFalse
}

// evaluate short-circuits only after a definitive answer. If one branch
// is unknown, a later true OR branch or false AND branch can still decide.
func (e *evaluation) evaluate(ctx context.Context, m Matcher, addr netapi.Address) matchValue {
	switch matcher := m.(type) {
	case threeValuedMatcher:
		return e.evaluate(ctx, matcher.matcher, addr)
	case List:
		if matcher.Match(ctx, addr) {
			return matchTrue
		}
		return e.listMiss(string(matcher))
	case *Geoip:
		if e.geoUnknown {
			e.needIPs = true
			return matchUnknown
		}
		if matcher.Match(ctx, addr) {
			return matchTrue
		}
		return matchFalse
	case unavailableListMatcher:
		matcher.Match(ctx, addr)
		return matchUnknown
	case incompleteListMatcher:
		if matcher.Match(ctx, addr) {
			return matchTrue
		}
		e.listMiss(string(matcher))
		return matchUnknown
	case *And:
		unknown := false
		for _, child := range matcher.matchers {
			switch e.evaluate(ctx, child, addr) {
			case matchFalse:
				return matchFalse
			case matchUnknown:
				unknown = true
			}
		}
		if unknown {
			return matchUnknown
		}
		return matchTrue
	case *Or:
		unknown := false
		for _, child := range matcher.matchers {
			switch e.evaluate(ctx, child, addr) {
			case matchTrue:
				return matchTrue
			case matchUnknown:
				unknown = true
			}
		}
		if unknown {
			return matchUnknown
		}
		return matchFalse
	case notMatcher:
		switch e.evaluate(ctx, matcher.child, addr) {
		case matchTrue:
			return matchFalse
		case matchFalse:
			return matchTrue
		default:
			return matchUnknown
		}
	default:
		if matcher.Match(ctx, addr) {
			return matchTrue
		}
		return matchFalse
	}
}

// possibleKnownMatch conservatively checks whether an expression can ever
// resolve to a definite true/false using the remaining healthy conditions.
// Leaves other than constant and unavailable lists may yield either result.
func possibleKnownMatch(m Matcher) (canTrue, canFalse bool) {
	switch matcher := m.(type) {
	case unavailableListMatcher:
		return false, false
	case incompleteListMatcher:
		return true, false
	case constantMatcher:
		return bool(matcher), !bool(matcher)
	case *And:
		canTrue = true
		for _, child := range matcher.matchers {
			ct, cf := possibleKnownMatch(child)
			canTrue = canTrue && ct
			canFalse = canFalse || cf
		}
		return canTrue, canFalse
	case *Or:
		canFalse = true
		for _, child := range matcher.matchers {
			ct, cf := possibleKnownMatch(child)
			canTrue = canTrue || ct
			canFalse = canFalse && cf
		}
		return canTrue, canFalse
	case notMatcher:
		ct, cf := possibleKnownMatch(matcher.child)
		return cf, ct
	default:
		return true, true
	}
}

func parseMatcherWithUnavailable(rule contractroute.RouteRule, unavailable, incomplete map[string]bool) Matcher {
	children := make([]Matcher, 0, len(rule.Rules))
	for _, expr := range rule.Rules {
		children = append(children, parseConditionWithDegraded(expr, unavailable, incomplete))
	}
	return NewOr(rule.Name, children...)
}
