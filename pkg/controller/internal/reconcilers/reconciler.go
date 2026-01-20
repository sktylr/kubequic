package reconcilers

import (
	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/sktylr/kubequic/pkg/controller/internal/certs"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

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
	certMgr certs.CertificateManager,
	backendTLS tls.BackendManager,
	frontendTLS tls.FrontendManager,
) error {
	client := mgr.GetClient()
	reconcilers := []reconciler{
		newBackendTLSPolicyReconciler(client, l.WithName("BackendTLSPolicy"), backendTLS),
		newSecretReconciler(client, l.WithName("Secret"), certMgr, frontendTLS),
		newConfigMapReconciler(client, l.WithName("ConfigMap"), backendTLS, frontendTLS),
		newServiceReconciler(client, l.WithName("Service"), backendTLS),
		newGatewayClassReconciler(client, l.WithName("GatewayClass"), frontendTLS),
		newGatewayReconciler(client, l.WithName("Gateway"), frontendTLS),
	}

	for _, rec := range reconcilers {
		if err := rec.SetupWithManager(mgr); err != nil {
			return err
		}
	}

	return nil
}
