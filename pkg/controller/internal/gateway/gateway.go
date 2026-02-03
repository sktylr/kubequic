package gateway

import (
	"maps"
	"slices"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

const (
	// The status of the class is unknown - the controller has likely not seen
	// it before.
	GatewayClassStatusUnknown GatewayClassStatus = iota
	// The controller is aware of the gateway class, but it does not manage it.
	GatewayClassStatusUnmanaged
	// The controller is aware of the class and manages it.
	GatewayClassStatusManaged
)

// BlockForwardingWeight can be used in [RuleBackendRef.Weight] to indicate
// that no traffic should flow to this backend ref. It is only relevant if a
// single [RuleBackendRef] is included in a [RouteRule].
const BlockForwardingWeight = -1

const namespaceDefault = "default"

// Hostname defines a virtual hostname that the Gateway accepts traffic on. It
// is logically equivalent to a TLS SNI or a HTTP Host header. It can either be
// an exact match (e.g, "example.com"), or a wildcard match (e.g.
// "*.example.com"), where the wildcard character may only appear once and must
// appear as the leftmost character, immediately followed by a separator (".").
// The wildcard can match any number of segments - e.g. "foo.test.example.com"
// and "test.example.com" would match "*.example.com", but "example.com" would
// not.
type Hostname string

// GatewayRef defines the name and namespace under which a [Gateway] is known.
type GatewayRef struct {
	Name      string
	Namespace string
}

// GatewayClassRef defines the name under which a [GatewayClass] is known.
type GatewayClassRef string

// GatewayClass is described as the template under which [Gateway]s should be
// created. A class may have multiple gateways attached to it, and for our
// purposes we combine all gateways and classes into one single data plane.
type GatewayClass struct {
	// The time at which the class was created in Kubernetes.
	CreatedAt time.Time
	// The name of the controller the gateway class uses as an implementation.
	ControllerName string
}

// GatewayClassStatus describes the status of the gateway class as the
// controller sees it.
type GatewayClassStatus uint8

type gatewayClass struct {
	CreatedAt time.Time
	Gateways  sets.Set[GatewayRef]
	Status    GatewayClassStatus
}

// Gateway is a config that instructs the data plane how to accept traffic.
type Gateway struct {
	// CreatedAt references the time the Gateway was created in Kubernetes.
	CreatedAt time.Time
	// Listeners are the (hostname, port) pairs that the Gateway "binds" to and
	// includes listener-specific information, such as client-facing TLS
	// configs.
	Listeners map[ListenerRef]Listener
	// The class that the gateway belongs to.
	Class GatewayClassRef
	// The client certificate to use when using mTLS between the gateway and
	// backend services.
	InternalClientCertificate *tls.CertificateRef
}

// ListenerRef defines the (hostname, pair) that a listener binds to.
type ListenerRef struct {
	Hostname Hostname
	Port     uint16
}

// Listener contains information about how the Gateway should accept traffic on
// the specific (hostname, port) pair.
type Listener struct {
	// Certificates is the list of certificates that the server should present
	// to a client during the TLS handshake. Although Certificates is a
	// [sets.Set], behaviour is ambiguous whenever more than 1 certificate is
	// present. In such cases, the data plane will present one of the
	// certificates to the client during the handshake, but there is no control
	// over which of those are chosen.
	Certificates sets.Set[tls.CertificateRef]
}

// RouteRef defines the name and namespace pair under which a [Route] is known.
type RouteRef struct {
	Name      string
	Namespace string
}

// Route defines routing rules that can be attached to gateway listeners.
type Route struct {
	// CreatedAt is the time at which the [Route] was created in Kubernetes.
	CreatedAt time.Time
	// Hostnames is the set of hostnames that this route matches against. When
	// empty, the route matches against all incoming hostnames but will only be
	// selected for comparison if a parent listener matches against the
	// incoming request.
	Hostnames sets.Set[Hostname]
	// Rules defines the list of rule that the Route matches against. The
	// insertion order must be the same order the rules appear in Kubernetes.
	Rules []RouteRule
	// ParentRefs defines the parent objects this route should be attached to.
	// Successful attachment occurs if the referenced object is already stored.
	ParentRefs sets.Set[RouteParentRef]
}

type route struct {
	CreatedAt time.Time
	Hostnames sets.Set[Hostname]
	Rules     []RouteRule
	// Listeners defines the set of listeners the route is attached to. The
	// route is only considered for matching purposes if the request matches
	// against the parent listener.
	Listeners sets.Set[ListenerRef]
}

// RouteParentRef defines the parent that the [Route] wishes to be attached to.
// Currently only gateways are supported (Kind must be "Gateway" and Group must
// be "gateway.networking.k8s.io" or "").
type RouteParentRef struct {
	// Name is the name of the referenced object in Kubernetes.
	Name string
	// Namespace is the namespace the referenced object resides in.
	Namespace string
	// Kind is the Kubernetes kind of the object. Currently supported:
	// "Gateway".
	Kind string
	// Group is the Kubernetes group of the resource. Currently supported is ""
	// or "gateway.networking.k8s.io".
	Group string
}

type RouteRule struct {
	// Matches defines the list of matches this rule matches against. The
	// matches are treated as a logical OR, meaning only 1 needs to be
	// satisfied for this rule to match.
	Matches []RuleMatch
	// BackendRefs defines the set of backend refs this rule resolves to.
	BackendRefs sets.Set[RuleBackendRef]
}

// RuleMatch defines the specific rules that a request must match.
type RuleMatch struct {
	// Path defines the rule that the path must conform to.
	Path PathRuleMatch
}

// PathRuleMatch defines a rule over the request's path. Only exactly one of
// Prefix, Exact or Regex should be populated. In the case where more than one
// is populated, Exact takes precedence over Prefix which takes precedence over
// Regex.
type PathRuleMatch struct {
	// Exact indicates the exact string the request's path must match
	Exact string
	// Prefix indicates the exact string the request's path must start with.
	// Matching is performed on a segment basis. Given the Prefix /abc, the
	// paths /abc, /abc/ and /abc/def would all match, but /abcd would not.
	Prefix string
	// Regex denotes the regular expression that the path must match.
	Regex string
}

// RuleBackendRef defines a backend target for a given route. Multiple backend
// refs may be attached to a single [RouteRule].
type RuleBackendRef struct {
	// The name of the referenced object.
	Name string
	// The namespace the referenced object resides in.
	Namespace string
	// The kind of the target. Accepted values: "Service".
	Kind string
	// The group of the target. Accepted values: "", "core".
	Group string
	// The service port to target. Must be supplied.
	Port uint16
	// The weighting to assign to this target. If only one [RuleBackendRef]
	// exists in a single [RouteRule], all traffic is sent to that target
	// regardless of weight, unless the weight is set to -1. If multiple
	// targets exist for a single rule, the proportion of traffic sent to each
	// backend is calculated as weight/(sum of all weights in
	// [RouteRule.BackendRefs]). Negative values, apart from the aforementioned
	// case are not allowed and will be ignored.
	Weight int32
}

// watchedCertificate is used to store references to the certificates of
// interest to the gateway store.
type watchedCertificate struct {
	Gateways sets.Set[GatewayRef]
}

// equal compares two [Gateway] objects to determine if they are logically
// equivalent.
func (g Gateway) equal(other Gateway) bool {
	return g.CreatedAt.Equal(other.CreatedAt) &&
		areClientCertificatesEqual(g.InternalClientCertificate, other.InternalClientCertificate) &&
		maps.EqualFunc(g.Listeners, other.Listeners, func(a, b Listener) bool {
			return sets.Equal(a.Certificates, b.Certificates)
		})
}

// normalise substitutes an empty namespace for the "default" namespace.
func (gr *GatewayRef) normalise() {
	if gr.Namespace == "" {
		gr.Namespace = namespaceDefault
	}
}

// Equal compares two [route] objects for equivalence.
func (r route) Equal(other route) bool {
	return r.CreatedAt.Equal(other.CreatedAt) &&
		sets.Equal(r.Hostnames, other.Hostnames) &&
		sets.Equal(r.Listeners, other.Listeners) &&
		slices.EqualFunc(r.Rules, other.Rules, func(a, b RouteRule) bool {
			return sets.Equal(a.BackendRefs, b.BackendRefs) &&
				slices.Equal(a.Matches, b.Matches)
		})
}

// normalise substitutes an empty namespace for the "default" namespace.
func (rr *RouteRef) normalise() {
	if rr.Namespace == "" {
		rr.Namespace = namespaceDefault
	}
}

// normalise substitutes an empty namespace for the "default" namespace.
func (be *RuleBackendRef) normalise() {
	if be.Namespace == "" {
		be.Namespace = namespaceDefault
	}
}

// isGateway indicates whether the [RouteParentRef] refers to a gwv1.Gateway
// object.
func (ref RouteParentRef) isGateway() bool {
	return ref.Kind == "Gateway" && ref.Group == "" || ref.Group == "gateway.networking.k8s.io"
}

// areClientCertificatesEqual indicates whether the two given certificate refs
// are equivalent. They are equivalent if both are nil, or if both are non-nil
// and have the same value.
func areClientCertificatesEqual(a, b *tls.CertificateRef) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
