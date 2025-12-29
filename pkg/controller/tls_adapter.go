package controller

import (
	"github.com/go-logr/logr"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// A tlsAdapter acts as a bridge between events pushed by a [tls.Manager] and
// control plane logic. Its main functionality is to propagate changes to the
// data plane.
type tlsAdapter struct {
	log    logr.Logger
	mgr    tls.Manager
	client client.Client
}

func newTLSAdapter(dpClient client.Client, k8sClient kclient.Client, log logr.Logger) *tlsAdapter {
	adapter := &tlsAdapter{client: dpClient, log: log.WithName("tlsadapter")}
	adapter.mgr = tls.NewTLSManager(k8sClient, log.WithName("tlsmanager"), adapter)
	return adapter
}

// OnBackendChange is called whenever a backend's TLS setup changes per our
// internal TLS store.
func (a *tlsAdapter) OnBackendChange() {
	a.log.Info("Backend TLS change noticed, doing nothing ...")
}

// OnBackendChange is called whenever a CA certificate is modified by our
// internal TLS store.
func (a *tlsAdapter) OnCertificateChange() {
	a.log.Info("CA Certificate change noticed, doing nothing ...")
}
