package controller

import (
	"errors"
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/config"
)

var ErrControllerConfigurationFailed = errors.New("controller configuration failed")

type Controller struct {
	mgr ctrl.Manager
}

func newScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	return scheme
}

func NewController() *Controller {
	return &Controller{}
}

func (c *Controller) Configure() error {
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

	c.mgr = mgr
	return nil
}

func (c *Controller) Start() error {
	return c.mgr.Start(ctrl.SetupSignalHandler())
}
