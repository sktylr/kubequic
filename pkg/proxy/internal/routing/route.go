package routing

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

type RuleSets []*RuleSet

// RuleSet defines a collection of routing rules attached to 1 or more
// listeners.
type RuleSet struct {
	// The name of the HTTPRoute in Kubernetes. Used to determine precedence
	// whenever [RuleSet.CreatedAt] is equal.
	Name string
	// The namespace of the HTTPRoute in Kubernetes. Used to determine
	// precedence whenever [RuleSet.CreatedAt] is equal.
	Namespace string
	// The time the object was created in Kubernetes. Used to determine
	// precedence when multiple HTTPRoutes are tied.
	CreatedAt time.Time
	// The set of hostnames the RuleSet matches against. If empty, it is
	// understood to match against any hostnames.
	Hostnames sets.Set[cmp.StringMatcher]
	// rules are the list of rules used in this specific [RuleSet].
	rules []*rule
}

// ResolvedRoute is the routing context that the request has been resolved to.
type ResolvedRoute struct {
	// DestinationAddr is the target backend the request should be sent to,
	// typically in the form "service.namespace:port".
	DestinationAddr string
}

// ruleSetMatch defines a match for a single [RuleSet]. This is needed in order
// to track the ruleset the match originated from, which allows us to determine
// precedence ties.
type ruleSetMatch struct {
	Match   *ruleMatch
	RuleSet *RuleSet
}

// ruleMatch stores information about the best matching rule for the [RuleSet].
type ruleMatch struct {
	// Match is the most specific match of the [RuleSet] and is used to
	// separate ties when multiple [RuleSet]s attached to a single listener
	// match the request.
	Match *match
	// Backend resolves the backend selected by the match.
	Backend backendResolver
}

// Route attempts to resolve the destination address for the given request per
// the routing rules defined across the [RuleSets]. On success, it returns a
// [ResolvedRoute] and true, otherwise the boolean return is false. Where a
// request matches multiple rules, the match with the highest specificity and
// precedence as defined by Kubernetes is selected deterministically.
func (rs *RuleSets) Route(req *http.Request) (ResolvedRoute, bool) {
	rc := routingContext{PathContext: newPathContext(req.URL)}

	host := (&url.URL{Host: req.Host}).Hostname()
	chosen := make([]*RuleSet, 0, len(*rs))
	for _, r := range *rs {
		if r.MatchesHost(host) {
			chosen = append(chosen, r)
		}
	}

	var best *ruleSetMatch
	for _, r := range chosen {
		rm, ok := r.BestMatch(rc)
		if !ok {
			continue
		}
		replace := best == nil
		if !replace {
			mPrec := best.Match.Match.CompareTo(rm.Match)
			replace = (mPrec == 0 && r.HasGreaterPrecedence(best.RuleSet)) ||
				mPrec < 0
		}
		if replace {
			best = &ruleSetMatch{
				Match:   rm,
				RuleSet: r,
			}
		}
	}

	if best != nil {
		return best.Match.Backend.Resolve(), true
	}

	return ResolvedRoute{}, false
}

// MatchesHost indicates whether the owning [RuleSet] matches the provided
// host, which is expected to be a port-stripped HTTP Host header.
func (rs *RuleSet) MatchesHost(host string) bool {
	if rs.Hostnames == nil || rs.Hostnames.Size() == 0 {
		return true
	}
	match := false
	rs.Hostnames.ForEachUntil(func(m cmp.StringMatcher) bool {
		match = m.Matches(host)
		return match
	})
	return match
}

// HasGreaterPrecedence determines whether the provided [RuleSet] has strictly
// greater precedence than the other per Kubernetes guidelines. It should be
// used to break ties across multiple [RuleSet]s.
func (rs *RuleSet) HasGreaterPrecedence(other *RuleSet) bool {
	if rs == nil || other == nil {
		return rs != nil && rs != other
	}
	if rs.CreatedAt.Before(other.CreatedAt) {
		return true
	}
	if other.CreatedAt.Before(rs.CreatedAt) {
		return false
	}
	if rs.Namespace == other.Namespace {
		return strings.Compare(rs.Name, other.Name) < 0
	}
	return strings.Compare(rs.Namespace, other.Namespace) < 0
}

// BestMatch finds the best match per the rules given the [routingContext]. If
// no match can be found, we return false. Where multiple matches are found, we
// return the match with the greatest specificity, per the Kubernetes
// guidelines.
func (rs *RuleSet) BestMatch(rc routingContext) (*ruleMatch, bool) {
	var best *ruleMatch
	found := false
	for _, rule := range rs.rules {
		bm, ok := rule.BestMatch(rc)
		if ok && (best == nil || bm.CompareTo(best.Match) > 0) {
			found = true
			best = &ruleMatch{
				Match:   bm,
				Backend: rule.Backends,
			}
		}
	}
	return best, found
}
