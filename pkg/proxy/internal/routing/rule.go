package routing

type rule struct {
	Matches  []*match
	Backends backendResolver
}

type match struct {
	Path *pathMatcher
}

// backendResolver resolves to a single [ResolvedRoute]. Destinations may be
// selected from a pool of possible options, and may be weighted.
type backendResolver interface {
	Resolve() ResolvedRoute
}

// routingContext stores the necessary information needed to route the request
// per the rules defined.
type routingContext struct {
	PathContext pathContext
}

func (m *match) Matches(rc routingContext) bool {
	return m.Path.Matches(rc.PathContext)
}

// CompareTo evaluates Kubernetes precedence rules to determine which of the
// two [match]es has greatest precedence, returning 0 if both are logically
// equivalent. It returns a positive number if m has greater precedence than
// other, and a negative number in the opposite case.
func (m *match) CompareTo(other *match) int {
	if n := compareForNil(m, other); n != 0 {
		return n
	}
	if p := m.Path.CompareTo(other.Path); p != 0 {
		return p
	}
	return 0
}

// BestMatch attempts to find the best match for a given rule. "Best" in this
// context refers to the match with the greatest precedence in Kubernetes.
func (m *rule) BestMatch(rc routingContext) (*match, bool) {
	var best *match
	found := false
	for _, match := range m.Matches {
		if !match.Matches(rc) {
			continue
		}
		if match.CompareTo(best) > 0 {
			found = true
			best = match
		}
	}
	return best, found
}

// compareForNil returns 0 if both arguments are nil, -1 if b is non-nil and a
// is nil, and 1 in the opposite case.
func compareForNil[T any](a, b *T) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return -1
	}
	if b == nil {
		return 1
	}
	return 0
}
