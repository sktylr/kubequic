package gateway

import (
	"maps"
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

// equal compares two [Gateway] objects to determine if they are logically
// equivalent.
func (g Gateway) equal(other Gateway) bool {
	return g.CreatedAt.Equal(other.CreatedAt) &&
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
