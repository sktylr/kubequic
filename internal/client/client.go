package client

import (
	"context"
	"encoding/base64"
	"time"
)

// Client defines the interface the control plane should use to push updates to
// the data plane.
type Client interface {
	// UpsertTLSPool instructs the data plane to atomically swap the provided
	// TLS configuration for the cluster's backend services to the provided TLS
	// configuration.
	UpsertTLSPool(context.Context, UpsertTLSPoolRequest) (UpsertTLSPoolResponse, error)
	// UpsertGateway instructs the data plane to atomically swap the data
	// plane's gateway TLS configuration for the cluster's ingress traffic to
	// the provided config.
	UpsertGateway(context.Context, UpsertGatewayRequest) (UpsertGatewayResponse, error)
}

type UpsertTLSPoolRequest struct {
	Services     []ServiceTLS            `json:"services"`
	Version      uint64                  `json:"version"`
	Certificates []BackendTLSCertificate `json:"certificates"`
}

type UpsertTLSPoolResponse struct {
	Success bool `json:"success"`
}

type UpsertGatewayRequest struct {
	Version      uint64                  `json:"version"`
	Certificates []GatewayTLSCertificate `json:"certificates"`
	Gateways     map[string]GatewayTLS   `json:"gateways"`
	Fallback     *GatewayTLS             `json:"fallback,omitempty"`
	Routes       []Route                 `json:"routes"`
}

type UpsertGatewayResponse struct {
	Success bool `json:"success"`
}

type BackendTLS struct {
	// Certificates represents the index of the certificate object within
	// [UpsertTLSPoolRequest.Certificates]
	Certificates          []uint   `json:"certificates"`
	UseSystemCertificates bool     `json:"use_system_certificates"`
	ServerName            string   `json:"server_name"`
	SubjectAltNames       []string `json:"subject_alt_names"`
	// Invalid should be used to indicate to the data plane that the control
	// plane has deemed the TLS config to be invalid in some way.
	Invalid bool `json:"invalid"`
}

type ServiceTLS struct {
	Name      string                `json:"name"`
	Namespace string                `json:"namespace"`
	Default   BackendTLS            `json:"default"`
	Ports     map[uint16]BackendTLS `json:"ports"`
}

type BackendTLSCertificate []byte

type GatewayTLS struct {
	// ServerCertificates represents the index of the certificate object within
	// [UpsertGatewayRequest.Certificates]
	ServerCertificates []uint `json:"server_certificates"`
	// ClientCertificate represents the index of the certificate object in
	// [UpsertGatewayRequest.Certificates]. It should be used during an mTLS
	// handshake when communicating with a backend.
	ClientCertificate *uint `json:"client_certificate,omitempty"`
	// Routes represents the index of the route object within
	// [UpsertGatewayRequest.Routes].
	Routes []uint `json:"routes"`
}

type GatewayTLSCertificate struct {
	Cert []byte
	Key  []byte
}

type Route struct {
	CreatedAt time.Time
	Name      string
	Namespace string
	Hostnames []string
	Rules     []RouteRule
}

type RouteRule struct {
	BackendRefs []RouteRuleBackendRef
	Matches     []RouteRuleMatch
}

type RouteRuleBackendRef struct {
	Name      string
	Namespace string
	Port      uint16
	Weight    int32
}

type RouteRuleMatch struct {
	Path RouteRuleMatchPath
}

type RouteRuleMatchPath struct {
	Exact  string
	Prefix string
	Regex  string
}

// Decode decodes the TLS certificate to a PEM-encoded byte slice.
func (b BackendTLSCertificate) Decode() ([]byte, error) {
	return decodeB64(b)
}

// Decode decodes the TLS certificate to a PEM-encoded byte-array.
func (c GatewayTLSCertificate) DecodeCert() ([]byte, error) {
	return decodeB64(c.Cert)
}

// Decode decodes the private key to a PEM-encoded byte-array.
func (c GatewayTLSCertificate) DecodeKey() ([]byte, error) {
	return decodeB64(c.Key)
}

func decodeB64(b []byte) ([]byte, error) {
	res := make([]byte, base64.StdEncoding.DecodedLen(len(b)))
	if _, err := base64.StdEncoding.Decode(res, b); err != nil {
		return nil, err
	}
	return res, nil
}
