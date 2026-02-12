package events

import (
	"context"
	stdtls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/logging"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

var (
	ErrSystemCertPoolFailed        = errors.New("receiver: failed to load system cert pool")
	ErrInvalidCertificate          = errors.New("receiver: invalid certificate")
	ErrCertificateIndexOutOfBounds = errors.New("receiver: certificate index is out of bounds")
	ErrNoCertificatesForListener   = errors.New("receiver: no certificates present for listener")
	ErrRouteIndexOutOfBounds       = errors.New("receiver: route index is out of bounds")

	logger = logging.Named("receiver")
)

// EventReceiver handles events pushed from the control plane to the data
// plane, such as TLS policies and routing rules. It should be used as a
// singleton.
type EventReceiver struct {
	tlsRec         tlsReceiver
	systemCertPool func() (*x509.CertPool, error)
	gwRec          gatewayReceiver
}

type tlsReceiver interface {
	UpsertTLSPool(context.Context, tls.Configs, uint64) error
}

type gatewayReceiver interface {
	CompareAndSwapListeners(context.Context, gateway.GatewayConfig, uint64) error
}

func NewEventReceiver(tlsRec tlsReceiver, gwRec gatewayReceiver) *EventReceiver {
	return &EventReceiver{
		tlsRec: tlsRec,
		systemCertPool: sync.OnceValues(func() (*x509.CertPool, error) {
			pool, err := x509.SystemCertPool()
			if err != nil {
				return nil, errors.Join(ErrSystemCertPoolFailed, err)
			}
			return pool, nil
		}),
		gwRec: gwRec,
	}
}

func (r *EventReceiver) UpsertTLSPool(ctx context.Context, req client.UpsertTLSPoolRequest) error {
	l := logger.With(slog.Uint64("version", req.Version))
	l.Info("Handling UpsertTLSPool request")
	services := make(tls.Configs, len(req.Services))
	for _, svcConf := range req.Services {
		hc := tls.HostConfig{
			Ports: make(map[uint16]tls.Config),
		}

		for port, conf := range svcConf.Ports {
			tlsConf, err := r.backendTLSToConfig(conf, req.Certificates)
			if err != nil {
				l.Error("Failed to generate TLS config, marking as invalid", "err", err)
				tlsConf.Invalid = true
			}
			hc.Ports[port] = tlsConf
		}

		if isBackendTLSSet(svcConf.Default) {
			tlsConf, err := r.backendTLSToConfig(svcConf.Default, req.Certificates)
			if err != nil {
				l.Error("Failed to generate TLS config, marking as invalid", "err", err)
				tlsConf.Invalid = true
			}
			hc.Default = tlsConf
		}

		host := fmt.Sprintf("%s.%s", svcConf.Name, svcConf.Namespace)
		services[host] = hc
	}

	err := r.tlsRec.UpsertTLSPool(ctx, services, req.Version)
	if errors.Is(err, tls.ErrVersionAlreadyApplied) {
		l.Error("Requested version has already been applied", "err", err)
		return nil
	}
	return err
}

func (r *EventReceiver) UpsertGateway(ctx context.Context, req client.UpsertGatewayRequest) error {
	l := logger.With(slog.Uint64("version", req.Version))
	l.Info("Handling UpsertGateway request")
	conf := gateway.GatewayConfig{
		PerHostListeners: make(map[string]*gateway.Listener, len(req.Gateways)),
	}

	routes := make([]*routing.RuleSet, len(req.Routes))
	for i, route := range req.Routes {
		routes[i] = routing.BuildRuleSet(route)
	}

	for host, gw := range req.Gateways {
		i, err := serverCertificateIndexForGateway(gw, req.Certificates)
		if err != nil {
			return err
		}
		cert, err := certificateForGateway(i, req.Certificates)
		if err != nil {
			return errors.Join(ErrInvalidCertificate, err)
		}
		rs, err := routingRuleSetForGateway(gw, routes)
		if err != nil {
			return err
		}
		ln := gateway.Listener{
			ServerCertificate: cert,
			Routing:           rs,
		}
		if gw.ClientCertificate != nil {
			clientCert, err := certificateForGateway(*gw.ClientCertificate, req.Certificates)
			if err != nil {
				return errors.Join(ErrInvalidCertificate, err)
			}
			ln.ClientCertificate = clientCert
		}
		conf.PerHostListeners[host] = &ln
	}

	if req.Fallback != nil {
		i, err := serverCertificateIndexForGateway(*req.Fallback, req.Certificates)
		if err != nil {
			return err
		}
		fb, err := certificateForGateway(i, req.Certificates)
		if err != nil {
			return errors.Join(ErrInvalidCertificate, err)
		}
		rs, err := routingRuleSetForGateway(*req.Fallback, routes)
		if err != nil {
			return err
		}
		conf.Fallback = &gateway.Listener{
			ServerCertificate: fb,
			Routing:           rs,
		}
		if req.Fallback.ClientCertificate != nil {
			clientCert, err := certificateForGateway(*req.Fallback.ClientCertificate, req.Certificates)
			if err != nil {
				return errors.Join(ErrInvalidCertificate, err)
			}
			conf.Fallback.ClientCertificate = clientCert
		}
	}

	err := r.gwRec.CompareAndSwapListeners(ctx, conf, req.Version)
	if errors.Is(err, gateway.ErrVersionAlreadyApplied) {
		l.Error("Requested version has already been applied", "err", err)
		return nil
	}
	return err
}

func (r *EventReceiver) backendTLSToConfig(conf client.BackendTLS, certs []client.BackendTLSCertificate) (tls.Config, error) {
	if conf.Invalid {
		return tls.Config{Invalid: true}, nil
	}
	tlsConf := tls.Config{
		ServerName:      conf.ServerName,
		SubjectAltNames: sets.NewSimpleSetOf(conf.SubjectAltNames...),
	}
	if conf.UseSystemCertificates {
		system, err := r.systemCertPool()
		if err != nil {
			return tls.Config{}, err
		}
		tlsConf.CAPool = system
	} else {
		tlsConf.CAPool = x509.NewCertPool()
		for _, certIndex := range conf.Certificates {
			if l := uint(len(certs)); certIndex >= l {
				return tls.Config{}, fmt.Errorf("%w: index %d in %d", ErrCertificateIndexOutOfBounds, certIndex, l)
			}
			cert := certs[certIndex]
			// TODO: could also cache the decodings if we have O(large) services and O(small) certs
			pem, err := cert.Decode()
			if err != nil {
				// The certificate is validated on the control plane before
				// being pushed here. Receiving an error here is therefore
				// unexpected so we fail fast.
				return tls.Config{}, errors.Join(ErrInvalidCertificate, err)
			}
			tlsConf.CAPool.AppendCertsFromPEM(pem)
		}
	}

	return tlsConf, nil
}

// isBackendTLSSet determines whether a [client.BackendTLS] is a zero-value or
// not. Go by default cannot infer this due to the fact that we store a slice
// of uint.
func isBackendTLSSet(conf client.BackendTLS) bool {
	return conf.Certificates != nil ||
		conf.ServerName != "" ||
		conf.SubjectAltNames != nil ||
		conf.UseSystemCertificates ||
		conf.Invalid
}

// serverCertificateIndexForGateway extracts the index for the certificate for
// the gateway to use. If the [client.GatewayTLS.ServerCertificates] slice is
// empty, we return an error. We then check the first element of the slice, if
// that is in bounds we returns it otherwise we return an error.
func serverCertificateIndexForGateway(gw client.GatewayTLS, certs []client.GatewayTLSCertificate) (uint, error) {
	if len(gw.ServerCertificates) == 0 {
		return 0, ErrNoCertificatesForListener
	} else {
		i := gw.ServerCertificates[0]
		// The K8s spec allows multiple certificates to be selected for a given
		// listener, however it notes the behaviour is ambiguous and is left up
		// to the implementation. We take the fist certificate presented for a
		// host, though it is worth noting that since the control plane stores
		// these in [sets.Set], the iteration order is non-deterministic, so
		// the certificate selected in two consecutive upsertions is not
		// guaranteed to be the same.
		if l := uint(len(certs)); i >= l {
			return 0, fmt.Errorf("%w: index %d in %d", ErrCertificateIndexOutOfBounds, i, l)
		}
		return i, nil
	}
}

// certificateForGateway finds and decodes the certificate under the given
// index. It assumes the index has already been validated.
func certificateForGateway(certIndex uint, certs []client.GatewayTLSCertificate) (*stdtls.Certificate, error) {
	rawCert := certs[certIndex]
	certPem, err := rawCert.DecodeCert()
	if err != nil {
		return nil, err
	}
	keyPem, err := rawCert.DecodeKey()
	if err != nil {
		return nil, err
	}
	cert, err := stdtls.X509KeyPair(certPem, keyPem)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

// routingRuleSetForGateway attempts to construct a [routing.RuleSets] from the
// given routing config. An error is reported where an index is out of bounds.
func routingRuleSetForGateway(gw client.GatewayTLS, routes []*routing.RuleSet) (*routing.RuleSets, error) {
	rs := routing.RuleSets{}
	total := uint(len(routes))
	for _, i := range gw.Routes {
		if i >= total {
			return nil, fmt.Errorf("%w: index %d in %d", ErrRouteIndexOutOfBounds, i, total)
		}
		rs = append(rs, routes[i])
	}
	return &rs, nil
}
