package routing

import (
	"strconv"
	"strings"

	"github.com/mroth/weightedrand/v2"
	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

// BuildRuleSet constructs a [RuleSet] from the given [client.Route].
func BuildRuleSet(in client.Route) *RuleSet {
	out := &RuleSet{
		Name:      in.Name,
		Namespace: in.Namespace,
		CreatedAt: in.CreatedAt,
		Hostnames: sets.NewSimpleSet[cmp.StringMatcher](),
		rules:     make([]*rule, 0, len(in.Rules)),
	}

	for _, hn := range in.Hostnames {
		if strings.HasPrefix(hn, "*.") {
			out.Hostnames.Add(cmp.NewSuffixMatcher(hn[1:]))
		} else {
			out.Hostnames.Add(cmp.NewExactMatcher(hn))
		}
	}

	for _, r := range in.Rules {
		next := &rule{
			Matches:  buildMatches(r.Matches),
			Backends: buildBackendResolver(r.BackendRefs),
		}
		out.rules = append(out.rules, next)
	}

	return out
}

// buildMatches consumes the given [client.RouteRuleMatch]es and constructs
// internal [match] objects representing them.
func buildMatches(matches []client.RouteRuleMatch) []*match {
	result := make([]*match, 0, len(matches))
	for _, m := range matches {
		path := &pathMatcher{}
		if m.Path.Exact != "" {
			segments := strings.Split(m.Path.Exact, "/")
			path.SegmentMatcher = cmp.NewExactSliceMatcher(segments)
			path.Exact = true
		} else if m.Path.Prefix != "" {
			segments := strings.Split(m.Path.Prefix, "/")
			path.SegmentMatcher = cmp.NewPrefixSliceMatcher(segments)
			path.NumSegments = uint(len(segments))
		} else {
			// TODO: should avoid swallowing this error
			path.RawMatcher, _ = cmp.NewRegexMatcher(m.Path.Regex)
		}
		result = append(result, &match{Path: path})
	}
	return result
}

// buildBackendResolver constructs a [backendResolver] given the slice of
// backend refs. Where only 1 ref is present, we return a constant resolver,
// otherwise we use a weighted random resolver.
func buildBackendResolver(brs []client.RouteRuleBackendRef) backendResolver {
	if len(brs) == 1 {
		return &constantBackendResolver{Address: resolveBackendAddress(brs[0])}
	}
	choices := make([]weightedrand.Choice[string, int32], len(brs))
	for i, br := range brs {
		addr := resolveBackendAddress(br)
		choices[i] = weightedrand.NewChoice(addr, br.Weight)
	}
	// TODO: should avoid swallowing this!
	chooser, _ := weightedrand.NewChooser(choices...)
	return &weightedBackendResolver{Chooser: chooser}
}

// resolveBackendAddress produces a single string representing the hostname and
// port to look the backend service up by.
func resolveBackendAddress(br client.RouteRuleBackendRef) string {
	return br.Name + "." + br.Namespace + ":" + strconv.Itoa(int(br.Port))
}
