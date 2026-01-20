package reconcilers

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrServiceReconcilerSetupFailed = errors.New("reconcilers/service: failed to setup reconciler")

type serviceReconciler struct {
	c       client.Client
	log     logr.Logger
	manager tls.BackendManager
}

// newServiceReconciler returns a reconciler that watches for changes to
// [corev1.Service] objects. These objects contain port definitions, which are
// needed for TLS policy selection.
func newServiceReconciler(c client.Client, log logr.Logger, manager tls.BackendManager) *serviceReconciler {
	return &serviceReconciler{c: c, log: log, manager: manager}
}

func (r *serviceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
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

func (r *serviceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Service{}).
		Watches(&gwv1.BackendTLSPolicy{}, handler.EnqueueRequestsFromMapFunc(r.servicesForBackendPolicy)).
		Complete(r)
	if err != nil {
		return errors.Join(ErrServiceReconcilerSetupFailed, err)
	}
	return nil
}

// servicesForBackendPolicy finds the services referenced in a
// [gwv1.BackendTLSPolicy] and returns a list of requests for the services to
// be enqueued onto the [serviceReconciler].
func (r *serviceReconciler) servicesForBackendPolicy(_ context.Context, o client.Object) []ctrl.Request {
	l := r.log.WithValues("namespace", o.GetNamespace(), "name", o.GetName())
	pol, ok := o.(*gwv1.BackendTLSPolicy)
	if !ok {
		l.Error(fmt.Errorf("%w: type=%T", errObjectIsNotBackendTLSPolicy, o), "Object has unexpected type")
		return []ctrl.Request{}
	}

	reqs := make([]ctrl.Request, 0, len(pol.Spec.TargetRefs))
	for _, ref := range pol.Spec.TargetRefs {
		if ref.Kind != "Service" || (ref.Group != "" && ref.Group != "core") {
			continue
		}
		req := ctrl.Request{
			NamespacedName: types.NamespacedName{
				Name:      string(ref.Name),
				Namespace: pol.Namespace,
			},
		}
		reqs = append(reqs, req)
	}

	return reqs
}
