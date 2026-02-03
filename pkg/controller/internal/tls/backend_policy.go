package tls

import (
	"strings"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

// BackendTLSPolicyName stores the name and namespace for a given
// [BackendTLSPolicy].
type BackendTLSPolicyName namespacedName

// ServiceName stores the name and namespace for a given Service.
type ServiceName namespacedName

// A TargetRef is a reference to a backend TLS target, typically a service.
type TargetRef struct {
	Namespace   string
	Name        string
	Group       string
	Kind        string
	SectionName string
}

// BackendTLSPolicy stores metadata about a backend's TLS policy.
type BackendTLSPolicy struct {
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
	CACertificates sets.Set[CertificateRef]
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

type service struct {
	Sections map[string]serviceSection
	// BasePolicies are policies that are not associated with a specific
	// section of the service. They are to be used when a more specific section
	// cannot be determined for the service.
	BasePolicies sets.Set[BackendTLSPolicyName]
}

type serviceSection struct {
	Port     uint16
	Policies sets.Set[BackendTLSPolicyName]
}

type namespacedName struct {
	Name      string
	Namespace string
}

type targetRef struct {
	Namespace string
	Name      string
	Kind      string
	Group     string
}

// watchedCertificate is used to store references to the certificates of
// interest to the backend store.
type watchedCertificate struct {
	Policies sets.Set[BackendTLSPolicyName]
}

// normalise ensures that [targetRef.Group] is always non-empty. In Kubernetes,
// an empty group is synonymous with a "core" group. However for equality
// checks and hashing for map keys, we need to explicitly normalise this so
// that two otherwise identical [targetRef]s are deemed to be equal if they
// both have "core" group.
func (t *targetRef) normalise() {
	if t.Group == "" {
		t.Group = groupCore
	}
}

// policyHasGreaterPrecedence determines whether the first policy ("a") has
// strictly greater precedence than the second policy ("b"). This is done per
// the GEP-1897 guidelines (https://gateway-api.sigs.k8s.io/geps/gep-1897/#api)
// and first compares the creation timestamp of the policies. If "a" has a
// creation timestamp strictly less than "b", then "a" has greater precedence
// than "b". If both creation timestamps are the same, we then compare the
// policies' names. "a" must have a name that appears before "b" when sorted
// lexicographically.
func policyHasGreaterPrecedence(nameA string, polA BackendTLSPolicy, nameB string, polB BackendTLSPolicy) bool {
	if polA.CreatedAt.Before(polB.CreatedAt) {
		return true
	}
	if polA.CreatedAt.After(polB.CreatedAt) {
		return false
	}
	// Kubernetes enforces lower-case object names conforming to DNS-1123
	// (https://kubernetes.io/docs/concepts/overview/working-with-objects/names/#dns-subdomain-names),
	// so both nameA and nameB should be lowercase already. However, we ensure
	// they are before comparing to be safe.
	return strings.ToLower(nameA) < strings.ToLower(nameB)
}

// Equal compares two [BackendTLSPolicy] objects for equality by value. A
// [BackendTLSPolicy] object is equal to another if they share the hostname, CA
// certificates and subject alternate names.
func (p BackendTLSPolicy) Equal(other BackendTLSPolicy) bool {
	return p.Hostname == other.Hostname &&
		p.UseSystemCertificates == other.UseSystemCertificates &&
		p.CreatedAt.Equal(other.CreatedAt) &&
		sets.Equal(p.TargetRefs, other.TargetRefs) &&
		sets.Equal(p.CACertificates, other.CACertificates) &&
		sets.Equal(p.SubjectAltNames, other.SubjectAltNames)
}
