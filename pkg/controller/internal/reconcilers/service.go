package reconcilers

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrServiceReconcilerSetupFailed = errors.New("reconcilers/service: failed to setup reconciler")

type ServiceReconciler struct {
	c       client.Client
	log     logr.Logger
	manager tls.BackendManager
}

// NewServiceReconciler returns a reconciler that watches for changes to
// [corev1.Service] objects. These objects contain port definitions, which are
// needed for TLS policy selection.
func NewServiceReconciler(c client.Client, log logr.Logger, manager tls.BackendManager) *ServiceReconciler {
	return &ServiceReconciler{c: c, log: log, manager: manager}
}

func (r *ServiceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("service", req.NamespacedName)
	l.Info("Reconciling Service object...")

	name := tls.ServiceName{Namespace: req.Namespace, Name: req.Name}
	if !r.manager.IsWatchedService(name) {
		l.Info("Skipping as Service is not watched")
		return ctrl.Result{}, nil
	}

	var service corev1.Service
	if err := r.c.Get(ctx, req.NamespacedName, &service); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch Service")
			return ctrl.Result{}, err
		}
		l.Info("Deleting Service")
		r.manager.DeleteService(name)
		return ctrl.Result{}, nil
	}

	ports := make(map[string]uint16, len(service.Spec.Ports))
	for _, port := range service.Spec.Ports {
		// #nosec G115 - TCP and UDP both have a maximum number of ports of
		// 2^16 - 1 which is covered by an unsigned 16-bit integer.
		ports[port.Name] = uint16(port.Port)
	}

	r.manager.UpsertServicePorts(name, ports)
	l.Info("Pushed updated ports to store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *ServiceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&corev1.Service{}).Complete(r); err != nil {
		return errors.Join(ErrServiceReconcilerSetupFailed, err)
	}
	return nil
}
