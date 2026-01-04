package client

import (
	"context"
	"encoding/base64"
)

// Client defines the interface the control plane should use to push updates to
// the data plane.
type Client interface {
	// UpsertTLSPool instructs the data plane to atomically swap the provided
	// TLS configuration for the cluster's backend services to the provided TLS
	// configuration.
	UpsertTLSPool(context.Context, UpsertTLSPoolRequest) (UpsertTLSPoolResponse, error)
}

type UpsertTLSPoolRequest struct {
	Services     []ServiceTLS            `json:"services"`
	Backends     []BackendTLS            `json:"backends"`
	Version      uint64                  `json:"version"`
	Certificates []BackendTLSCertificate `json:"certificates"`
}

type UpsertTLSPoolResponse struct {
	Success bool `json:"success"`
}

// TODO: rename to BackendTLS
type DefaultBackendTLS struct {
	// Certificates represents the index of the certificate object within
	// [UpsertTLSPoolRequest.Certificates]
	Certificates          []uint   `json:"certificates"`
	UseSystemCertificates bool     `json:"use_system_certificates"`
	ServerName            string   `json:"server_name"`
	SubjectAltNames       []string `json:"subject_alt_names"`
}

type ServiceTLS struct {
	Name      string                       `json:"name"`
	Namespace string                       `json:"namespace"`
	Default   DefaultBackendTLS            `json:"default"`
	Ports     map[uint16]DefaultBackendTLS `json:"ports"`
}

type BackendTLS struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Port      uint16 `json:"port"`
	// Certificates represents the index of the certificate object within
	// [UpsertTLSPoolRequest.Certificates]
	Certificates          []uint   `json:"certificates"`
	UseSystemCertificates bool     `json:"use_system_certificates"`
	ServerName            string   `json:"server_name"`
	SubjectAltNames       []string `json:"subject_alt_names"`
}

type BackendTLSCertificate []byte

// Decode decodes the TLS certificate to a PEM-encoded byte slice.
func (b BackendTLSCertificate) Decode() ([]byte, error) {
	res := make([]byte, base64.StdEncoding.DecodedLen(len(b)))
	if _, err := base64.StdEncoding.Decode(res, b); err != nil {
		return nil, err
	}

	return res, nil
}
