package reconcilers

import (
	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

const groupCore = "core"

type reconciler interface {
	reconcile.Reconciler
	// SetupWithManager wires up the controller.
	SetupWithManager(mgr ctrl.Manager) error
}

// ConfigureReconcilers configures the reconcilers needed by this controller,
// returning an error if any setups fail. When an error is returned, it is the
// first error that was caused.
func ConfigureReconcilers(
	mgr ctrl.Manager,
	l logr.Logger,
	certMgr tls.CertificateManager,
	backendTLS tls.BackendManager,
	gwMgr gateway.GatewayManager,
) error {
	client := mgr.GetClient()
	reconcilers := []reconciler{
		newBackendTLSPolicyReconciler(client, l.WithName("BackendTLSPolicy"), backendTLS),
		newSecretReconciler(client, l.WithName("Secret"), certMgr, gwMgr),
		newConfigMapReconciler(client, l.WithName("ConfigMap"), certMgr, gwMgr),
		newServiceReconciler(client, l.WithName("Service"), backendTLS),
		newGatewayClassReconciler(client, l.WithName("GatewayClass"), gwMgr),
		newGatewayReconciler(client, l.WithName("Gateway"), gwMgr),
		newHTTPRouteReconciler(client, l.WithName("HTTPRoute"), gwMgr),
	}

	for _, rec := range reconcilers {
		if err := rec.SetupWithManager(mgr); err != nil {
			return err
		}
	}

	return nil
}

// isGroupCore indicates whether the given reference is part of the "core"
// group of resources.
func isGroupCore(group gwv1.Group) bool {
	return group == "" || group == groupCore
}
