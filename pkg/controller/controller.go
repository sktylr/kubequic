package controller

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/config"
)

type Controller struct{}

func newScheme() *runtime.Scheme {
	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	return scheme
}

func (c *Controller) Start() error {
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
		return err
	}

	return mgr.Start(ctrl.SetupSignalHandler())
}
