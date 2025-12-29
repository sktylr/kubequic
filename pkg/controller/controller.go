package controller

import (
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
	"github.com/sktylr/kubequic/pkg/controller/internal/reconcilers"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrControllerConfigurationFailed = errors.New("controller configuration failed")

type Controller struct {
	client client.Client
	log    logr.Logger
	mgr    ctrl.Manager
	tlsMgr tls.Manager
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
	c.tlsMgr = tls.NewTLSManager(mgr.GetClient(), c.log, &tlsAdapter{log: c.log})
	if err = reconcilers.ConfigureReconcilers(mgr, c.log, c.tlsMgr); err != nil {
		return err
	}

	c.mgr = mgr
	return nil
}

func (c *Controller) Start() error {
	return c.mgr.Start(ctrl.SetupSignalHandler())
}
