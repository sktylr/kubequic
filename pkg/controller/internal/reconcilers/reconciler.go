package reconcilers

import (
	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// ConfigureReconcilers configures the reconcilers needed by this controller,
// returning an error if any setups fail. When an error is returned, it is the
// first error that was caused.
func ConfigureReconcilers(mgr ctrl.Manager, l logr.Logger, tlsMgr tls.BackendManager) error {
	client := mgr.GetClient()
	tlsPol := NewBackendTLSPolicyReconciler(client, l.WithName("BackendTLSPolicy"), tlsMgr)
	secret := NewSecretReconciler(client, l.WithName("Secret"), tlsMgr)
	configmap := NewConfigMapReconciler(client, l.WithName("ConfigMap"), tlsMgr)
	service := NewServiceReconciler(client, l.WithName("Service"), tlsMgr)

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

	return nil
}
