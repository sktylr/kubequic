package reconcilers

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

var ErrBackendTLSPolicyReconcilerFailed = errors.New("backend tls policy reconciler failed")

// BackendTLSPolicyReconciler reconciles changes to [gwv1.BackendTLSPolicy]
// objects.
type BackendTLSPolicyReconciler struct {
	c   client.Client
	log logr.Logger
}

func NewBackendTLSPolicyReconciler(client client.Client, log logr.Logger) *BackendTLSPolicyReconciler {
	return &BackendTLSPolicyReconciler{c: client, log: log}
}

// Reconcile reconciles changes made to BackendTLSPolicy objects and is invoked
// by controller-runtime automatically whenever these changes occur. It reads
// the BackendTLSPolicy and correspondingly updates the controller's config,
// which may potentially push changes to the data plane.
func (r *BackendTLSPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("backendtlspolicy", req.NamespacedName)
	var tlsPol gwv1.BackendTLSPolicy

	if err := r.c.Get(ctx, req.NamespacedName, &tlsPol); err != nil {
		l.Error(err, "unable to fetch BackendTLSPolicy")
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	l.Info("Observed BackendTLSPolicy change", "tlsPol", tlsPol)
	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *BackendTLSPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&gwv1.BackendTLSPolicy{}).Complete(r); err != nil {
		return fmt.Errorf("%w: %v", ErrBackendTLSPolicyReconcilerFailed, err)
	}
	return nil
}
