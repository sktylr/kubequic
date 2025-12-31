package controller

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var errResponseUnsuccessful = errors.New("controller/tls: response is unsuccessful")

// A tlsAdapter acts as a bridge between events pushed by a
// [tls.BackendManager] and control plane logic. Its main functionality is to
// propagate changes to the data plane.
type tlsAdapter struct {
	log    logr.Logger
	mgr    tls.BackendManager
	client client.Client
}

func newTLSAdapter(dpClient client.Client, k8sClient kclient.Client, log logr.Logger) *tlsAdapter {
	adapter := &tlsAdapter{client: dpClient, log: log.WithName("tlsadapter")}
	adapter.mgr = tls.NewBackendTLSManager(k8sClient, log.WithName("tlsmanager"), adapter)
	return adapter
}

// OnBackendChange is called whenever a backend's TLS setup changes per our
// internal TLS store.
func (a *tlsAdapter) OnBackendChange() {
	a.log.Info("Backend TLS change noticed, propagating change ...")
	a.propagateToDataPlane()
}

// OnBackendChange is called whenever a CA certificate is modified by our
// internal TLS store.
func (a *tlsAdapter) OnCertificateChange() {
	a.log.Info("CA Certificate change noticed, propagating change ...")
	a.propagateToDataPlane()
}

func (a *tlsAdapter) propagateToDataPlane() {
	req := a.mgr.SnapshotToRequest()
	// TODO: see if we can do something about the context here
	res, err := a.client.UpsertTLSPool(context.Background(), req)
	l := a.log.WithValues("version", req.Version)
	if err != nil {
		l.Error(err, "failed to push change to data plane")
	} else if !res.Success {
		l.Error(errResponseUnsuccessful, "failed to push change to data plane")
	} else {
		l.Info("successfully pushed change to data plane")
	}
}
