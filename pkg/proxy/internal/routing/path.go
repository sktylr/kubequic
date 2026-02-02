package routing

import (
	"net/url"
	"strings"

	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

// pathMatcher matches against the request's URL path.
type pathMatcher struct {
	// SegmentMatcher is either an exact or prefix match over
	// [pathContext.Segments].
	SegmentMatcher cmp.SliceMatcher[string]
	// RawMatcher is a regular expression matcher over [pathContext.Raw].
	RawMatcher cmp.StringMatcher
	// Exact is used to denote if this match is an exact match, which holds the
	// greatest precedence.
	Exact bool
	// NumSegments denotes the total number of path segments in a prefix match.
	// It is used to determine precedence and is always 0 for exact or regex
	// matches.
	NumSegments uint
}

// pathContext tracks the information needed to route the request based on the
// URL path.
type pathContext struct {
	// Segments are the individual segments of the path, split on the /
	// character before being URL-decoded.
	Segments []string
	// Raw is the raw decoded path.
	Raw string
}

// newPathContext constructs a [pathContext] from the given [url.URL].
func newPathContext(u *url.URL) pathContext {
	segments, raw := splitPathIntoSegments(u.Path)
	decoded := make([]string, 0, len(segments))
	for _, seg := range segments {
		// TODO: we currently swallow this error, should fix
		dseg, _ := url.PathUnescape(seg)
		decoded = append(decoded, dseg)
	}
	return pathContext{
		Raw:      raw,
		Segments: decoded,
	}
}

// newExactPathMatcher defines a [pathMatcher] that only accepts exactly the
// given string.
func newExactPathMatcher(p string) *pathMatcher {
	segments, _ := splitPathIntoSegments(p)
	return &pathMatcher{
		SegmentMatcher: cmp.NewExactSliceMatcher(segments),
		Exact:          true,
	}
}

// newPrefixPathMatcher defines a [pathMatcher] accepting any path with the
// given prefix, including the prefix itself.
func newPrefixPathMatcher(p string) *pathMatcher {
	segments, _ := splitPathIntoSegments(p)
	return &pathMatcher{
		SegmentMatcher: cmp.NewPrefixSliceMatcher(segments),
		Exact:          false,
		NumSegments:    uint(len(segments)),
	}
}

// newRegexPathMatcher defines a [pathMatcher] that is satisfied if the request
// path matches the given regex pattern.
func newRegexPathMatcher(p string) (*pathMatcher, error) {
	m, err := cmp.NewRegexMatcher(p)
	if err != nil {
		return nil, err
	}
	return &pathMatcher{RawMatcher: m}, nil
}

func (m *pathMatcher) Matches(pc pathContext) bool {
	if m.SegmentMatcher != nil {
		return m.SegmentMatcher.Matches(pc.Segments)
	} else {
		return m.RawMatcher.Matches(pc.Raw)
	}
}

// CompareTo compares two [pathMatcher] instances. It returns 0 when both
// instances are logically equivalent in terms of precedence within Kubernetes.
// It returns a negative number when other has greater precedence than m, and a
// positive number in the opposite case.
func (m *pathMatcher) CompareTo(other *pathMatcher) int {
	if n := compareForNil(m, other); n != 0 {
		return n
	}
	if m.Exact {
		if other.Exact {
			return 0
		}
		return 1
	}
	if other.Exact {
		return -1
	}
	if m.NumSegments > 0 {
		return int(m.NumSegments - other.NumSegments)
	}
	if other.NumSegments > 0 {
		return -1
	}
	return 0
}

// splitPathIntoSegments splits a path into segments over the / character,
// returning the segments and normalised path.
func splitPathIntoSegments(p string) ([]string, string) {
	if p == "" || p == "/" {
		if p == "" {
			p = "/"
		}
		return []string{""}, p
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.Split(p, "/"), p
}
