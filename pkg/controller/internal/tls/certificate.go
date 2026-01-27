package tls

import (
	"bytes"

	corev1 "k8s.io/api/core/v1"
)

const groupCore = "core"

// CertificateRef contains named metadata about a certificate location in
// Kubernetes. The certificate itself may be a leaf certificate or CA
// certificate.
type CertificateRef struct {
	Namespace string
	Name      string
	Kind      string
	Group     string
}

// LeafCertificate represents a (certificate, key) pair used as a leaf
// certificate.
type LeafCertificate struct {
	Cert []byte
	Key  []byte
}

// CACertificate represents a single certificate used to issue or verify leaf
// certificates.
type CACertificate struct {
	Cert []byte
}

type certificate struct {
	Cert []byte
	Key  []byte
	IsCA bool
}

// certificateHolder stores a Kubernetes object that represents a certificate.
type certificateHolder interface {
	// GetBytes performs a lookup on the underlying object against the given
	// key.
	GetBytes(key string) ([]byte, bool)
}

type configMapCertificateHolder struct {
	cm corev1.ConfigMap
}

type secretCertificateHolder struct {
	s corev1.Secret
}

// normalise ensures that [CertificateRef.Group] is always non-empty. In
// Kubernetes, an empty group is synonymous with a "core" group. However for
// equality checks and hashing for map keys, we need to explicitly normalise
// this so that two otherwise identical [CertificateRef]s are deemed to be
// equal if they both have "core" group.
func (r *CertificateRef) Normalise() {
	if r.Group == "" {
		r.Group = groupCore
	}
}

func (r CertificateRef) IsValid() bool {
	return (r.Group == "" || r.Group == groupCore) && (r.Kind == "Secret" || r.Kind == "ConfigMap")
}

func (c certificate) Equal(other certificate) bool {
	return c.IsCA == other.IsCA && bytes.Equal(c.Cert, other.Cert) && bytes.Equal(c.Key, other.Key)
}

func (h configMapCertificateHolder) GetBytes(key string) ([]byte, bool) {
	val, ok := h.cm.Data[key]
	if !ok {
		return nil, ok
	}
	return []byte(val), true
}

func (h secretCertificateHolder) GetBytes(key string) ([]byte, bool) {
	val, ok := h.s.Data[key]
	return val, ok
}
