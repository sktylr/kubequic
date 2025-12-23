package tls

import (
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

// CACertificateRef stores metadata about the source of a CA certificate
type CACertificateRef ref

// A TargetRef is a reference to a backend TLS target, typically a service.
type TargetRef ref

// TLSPolicy stores metadata about a backend's TLS policy.
type TLSPolicy struct {
	// The time that the policy was created at. Used to determine precedence of
	// conflicting policies.
	CreatedAt time.Time
	// The backend objects that this policy targets, typically services.
	// Currently, this is limited to just 1 object by K8s, however we support
	// multiple to prepare for when that restriction will lift.
	TargetRefs sets.Set[TargetRef]
	// The CA(s) that can be used to trust the identity of the service. When
	// empty, we assume that the service should use the system CA to verify its
	// identity, since TLS will be needed in any case.
	CACertificates sets.Set[CACertificateRef]
	// Determines whether the TLS policy should be based on the system CA
	// certificates, or should start from an empty slate.
	UseSystemCertificates bool
	// The Server Name Indication (SNI) the Gateway should use when connecting
	// to the backend. Where no SubjectAltNames are provided, this must also
	// match the name of the server within the certificate presented by the
	// backend during TLS negotiation.
	Hostname string
	// Alternative subject names, of which at least 1 must match the provided
	// server name within the certificate presented by the backend. At most 5
	// are permitted.
	SubjectAltNames sets.Set[string]
}

// A Certificate stores a raw PEM-encoded certificate.
type Certificate struct {
	raw []byte
}

type namespacedName struct {
	Name      string
	Namespace string
}

type ref struct {
	Namespace string
	Name      string
	Kind      string
	Group     string
}
