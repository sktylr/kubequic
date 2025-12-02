package reconcilers

import (
	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// ConfigureReconcilers configures the reconcilers needed by this controller,
// returning an error if any setups fail. When an error is returned, it is the
// first error that was caused.
func ConfigureReconcilers(mgr ctrl.Manager, l logr.Logger, store *tls.CACertificateStore) error {
	betp := NewBackendTLSPolicyReconciler(mgr.GetClient(), l.WithName("BackendTLSPolicy"), store)

	if err := betp.SetupWithManager(mgr); err != nil {
		return err
	}

	return nil
}
