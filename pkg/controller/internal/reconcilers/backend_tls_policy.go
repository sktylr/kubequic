package reconcilers

import (
	"context"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// BackendTlsPolicyReconcile reconciles changes to [gatewayv1.BackendTLSPolicy]
// objects.
type BackendTlsPolicyReconciler struct {
	client.Client
	Log logr.Logger
}

// Reconcile reconciles changes made to BackendTLSPolicy objects and is invoked
// by controller-runtime automatically whenever these changes occur. It reads
// the BackendTLSPolicy and correspondingly updates the controller's config,
// which may potentially push changes to the data plane.
func (r *BackendTlsPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.Log.WithValues("backendtlspolicy", req.NamespacedName)
	var tlsPol gatewayv1.BackendTLSPolicy

	if err := r.Get(ctx, req.NamespacedName, &tlsPol); err != nil {
		l.Error(err, "unable to fetch BackendTLSPolicy")
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	l.Info("Observed BackendTLSPolicy change", "tlsPol", tlsPol)
	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *BackendTlsPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).For(&gatewayv1.BackendTLSPolicy{}).Complete(r)
}
