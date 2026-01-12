package reconcilers

import (
	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// ConfigureReconcilers configures the reconcilers needed by this controller,
// returning an error if any setups fail. When an error is returned, it is the
// first error that was caused.
func ConfigureReconcilers(mgr ctrl.Manager, l logr.Logger, backendTLS tls.BackendManager, frontendTLS tls.FrontendManager) error {
	client := mgr.GetClient()
	tlsPol := NewBackendTLSPolicyReconciler(client, l.WithName("BackendTLSPolicy"), backendTLS)
	secret := NewSecretReconciler(client, l.WithName("Secret"), backendTLS, frontendTLS)
	configmap := NewConfigMapReconciler(client, l.WithName("ConfigMap"), backendTLS, frontendTLS)
	service := NewServiceReconciler(client, l.WithName("Service"), backendTLS)
	gwc := NewGatewayClassReconciler(client, l.WithName("GatewayClass"), frontendTLS)
	gw := NewGatewayReconciler(client, l.WithName("Gateway"), frontendTLS)

	if err := tlsPol.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := secret.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := configmap.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := service.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := gwc.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := gw.SetupWithManager(mgr); err != nil {
		return err
	}

	return nil
}
