package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/go-logr/logr"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/controller/internal/certs"
	"github.com/sktylr/kubequic/pkg/controller/internal/reconcilers"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrControllerConfigurationFailed = errors.New("controller configuration failed")
	errResponseUnsuccessful          = errors.New("controller/tls: response is unsuccessful")
)

type Controller struct {
	client      client.Client
	log         logr.Logger
	mgr         ctrl.Manager
	backendTLS  tls.BackendManager
	frontendTLS tls.FrontendManager
}

func newScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(gwv1.Install(scheme))
	return scheme
}

func NewController(client client.Client) *Controller {
	return &Controller{client: client}
}

func (c *Controller) Configure() error {
	ctrl.SetLogger(zap.New())
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: newScheme(),
		Metrics: metricsserver.Options{
			BindAddress: fmt.Sprintf(":%d", config.ControllerMetricsPort),
		},
		LeaderElection:          true,
		LeaderElectionID:        config.LeaderElectionID,
		LeaderElectionNamespace: config.Namespace,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrControllerConfigurationFailed, err)
	}

	c.log = ctrl.Log.WithName("controllers")
	certMgr := certs.NewCertificateManager(mgr.GetClient(), c.log.WithName("certificatemanager"))
	c.backendTLS = tls.NewBackendTLSManager(mgr.GetClient(), c.log.WithName("backendtlsmanager"), c.onBackendTLSChange)
	c.frontendTLS = tls.NewFrontendManager(mgr.GetClient(), c.log.WithName("frontendtlsmanager"), c.onFrontendTLSChange)
	if err = reconcilers.ConfigureReconcilers(mgr, c.log, certMgr, c.backendTLS, c.frontendTLS); err != nil {
		return err
	}

	c.mgr = mgr
	return nil
}

func (c *Controller) Start() error {
	return c.mgr.Start(ctrl.SetupSignalHandler())
}

// onBackendTLSChange is invoked whenever a [tls.BackendManager] notices a
// meaningful change to the backend's TLS state that should be propagated to
// the data plane.
func (c *Controller) onBackendTLSChange() {
	c.log.Info("Backend TLS change noticed, propagating change ...")
	req := c.backendTLS.SnapshotToRequest()
	// TODO: see if we can do something about the context here
	res, err := c.client.UpsertTLSPool(context.Background(), req)
	l := c.log.WithValues("version", req.Version)
	if err != nil {
		l.Error(err, "Failed to push change to data plane")
	} else if !res.Success {
		l.Error(errResponseUnsuccessful, "Failed to push change to data plane")
	} else {
		l.Info("Successfully pushed change to data plane")
	}
}

// onFrontendTLSChange is invoked whenever a [tls.FrontendManager] processes a
// change that is meaningful to the TLS state of the data plane.
func (c *Controller) onFrontendTLSChange() {
	c.log.Info("Frontend TLS change noticed, propagating change ...")
	req := c.frontendTLS.SnapshotToRequest()
	res, err := c.client.UpsertGateway(context.Background(), req)
	l := c.log.WithValues("version", req.Version)
	if err != nil {
		l.Error(err, "Failed to push change to data plane")
	} else if !res.Success {
		l.Error(errResponseUnsuccessful, "Failed to push change to data plane")
	} else {
		l.Info("Successfully pushed change to data plane")
	}
}
