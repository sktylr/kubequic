package events

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

var (
	ErrSystemCertPoolFailed        = errors.New("receiver: failed to load system cert pool")
	ErrInvalidCertificate          = errors.New("receiver: invalid certificate")
	ErrCertificateIndexOutOfBounds = errors.New("receiver: certificate index is out of bounds")
)

// EventReceiver handles events pushed from the control plane to the data
// plane, such as TLS policies and routing rules. It should be used as a
// singleton.
type EventReceiver struct {
	tlsRec         tlsReceiver
	systemCertPool func() (*x509.CertPool, error)
}

type tlsReceiver interface {
	UpsertTLSPool(context.Context, tls.Configs, uint64) error
}

func NewEventReceiver(tlsRec tlsReceiver) *EventReceiver {
	return &EventReceiver{
		tlsRec: tlsRec,
		systemCertPool: sync.OnceValues(func() (*x509.CertPool, error) {
			pool, err := x509.SystemCertPool()
			if err != nil {
				return nil, errors.Join(ErrSystemCertPoolFailed, err)
			}
			return pool, nil
		}),
	}
}

func (r *EventReceiver) UpsertTLSPool(ctx context.Context, req client.UpsertTLSPoolRequest) error {
	hosts := make(tls.Configs, len(req.Backends))
	totalCerts := uint(len(req.Certificates))
	for _, backendConf := range req.Backends {
		tlsConf := tls.Config{}
		if backendConf.UseSystemCertificates {
			system, err := r.systemCertPool()
			if err != nil {
				return err
			}
			tlsConf.CAPool = system
		} else {
			tlsConf.CAPool = x509.NewCertPool()
			for _, certIndex := range backendConf.Certificates {
				if certIndex >= totalCerts {
					return fmt.Errorf("%w: index %d in %d", ErrCertificateIndexOutOfBounds, certIndex, totalCerts)
				}
				cert := req.Certificates[certIndex]
				pem, err := cert.Decode()
				if err != nil {
					// The certificate is validated on the control plane before
					// being pushed here. Receiving an error here is therefore
					// unexpected so we fail fast.
					return errors.Join(ErrInvalidCertificate, err)
				}
				tlsConf.CAPool.AppendCertsFromPEM(pem)
			}
		}
		host := fmt.Sprintf("%s.%s", backendConf.Name, backendConf.Namespace)
		tlsConf.ServerName = backendConf.ServerName
		tlsConf.SubjectAltNames = sets.NewSimpleSetOf(backendConf.SubjectAltNames...)

		hostConf, exists := hosts[host]
		if !exists {
			hostConf = tls.HostConfig{Ports: make(map[uint16]tls.Config)}
		}
		if backendConf.Port == 0 {
			hostConf.Default = tlsConf
		} else {
			hostConf.Ports[backendConf.Port] = tlsConf
		}
		hosts[host] = hostConf
	}

	return r.tlsRec.UpsertTLSPool(ctx, hosts, req.Version)
}
