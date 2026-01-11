package reconcilers

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrGatewayClassReconcilerSetupFailed = errors.New("reconciler/gatewayclasses: failed to setup reconciler")

type GatewayClassReconciler struct {
	c       client.Client
	log     logr.Logger
	manager tls.FrontendManager
}

// NewGatewayClassReconciler returns a reconciler that watches for changes to
// [gwv1.GatewayClass] objects. These objects may own multiple [gwv1.Gateway]
// objects which dictate how traffic is expected to arrive at the data plane.
func NewGatewayClassReconciler(c client.Client, log logr.Logger, manager tls.FrontendManager) *GatewayClassReconciler {
	return &GatewayClassReconciler{c: c, log: log, manager: manager}
}

func (r *GatewayClassReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("gatewayclass", req.NamespacedName)
	l.Info("Reconciling GatewayClass object...")

	ref := tls.GatewayClassRef(req.Name)
	var gwc gwv1.GatewayClass
	if err := r.c.Get(ctx, req.NamespacedName, &gwc); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch GatewayClass")
			return ctrl.Result{}, err
		}
		l.Info("Deleting GatewayClass")
		r.manager.DeleteGatewayClass(ref)
		return ctrl.Result{}, nil
	}

	r.manager.UpsertGatewayClass(ref, tls.GatewayClass{
		CreatedAt:      gwc.CreationTimestamp.Time,
		ControllerName: string(gwc.Spec.ControllerName),
	})
	l.Info("Pushed GatewayClass to store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *GatewayClassReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&gwv1.GatewayClass{}).Complete(r); err != nil {
		return errors.Join(ErrGatewayClassReconcilerSetupFailed, err)
	}
	return nil
}
