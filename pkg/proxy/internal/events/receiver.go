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
	ErrSystemCertPoolFailed = errors.New("receiver: failed to load system cert pool")
	ErrInvalidCertificate   = errors.New("receiver: invalid certificate")
)

// EventReceiver handles events pushed from the control plane to the data
// plane, such as TLS policies and routing rules. It should be used as a
// singleton.
type EventReceiver struct {
	tlsRec         tlsReceiver
	systemCertPool func() (*x509.CertPool, error)
}

type tlsReceiver interface {
	UpsertTLSPool(context.Context, map[string]tls.Config, uint64) error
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
	hosts := make(map[string]tls.Config, len(req.CertificatesByBackend))
	for _, backendConf := range req.CertificatesByBackend {
		tlsConf := tls.Config{}
		if backendConf.UseSystemCertificates {
			system, err := r.systemCertPool()
			if err != nil {
				return err
			}
			tlsConf.CAPool = system
		} else {
			tlsConf.CAPool = x509.NewCertPool()
			for _, cert := range backendConf.Certificates {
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
		host := fmt.Sprintf("%s.%s:%d", backendConf.Name, backendConf.Namespace, backendConf.Port)
		tlsConf.ServerName = backendConf.ServerName
		tlsConf.SubjectAltNames = sets.NewSimpleSetOf(backendConf.SubjectAltNames...)
		hosts[host] = tlsConf
	}

	return r.tlsRec.UpsertTLSPool(ctx, hosts, req.Version)
}
