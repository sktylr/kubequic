package routing

import (
	"strings"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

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
}

// ResolvedRoute is the routing context that the request has been resolved to.
type ResolvedRoute struct {
	// DestinationAddr is the target backend the request should be sent to,
	// typically in the form "service.namespace:port".
	DestinationAddr string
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
