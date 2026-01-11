package reconcilers

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrSecretReconcilerSetupFailed = errors.New("reconciler/secrets: failed to setup reconciler")
	errSecretCACertKeyMissing      = errors.New(`reconciler/secrets: expected key "ca.crt" is missing`)
)

type SecretReconciler struct {
	c          client.Client
	log        logr.Logger
	backendTLS tls.BackendManager
}

// NewSecretReconciler returns a reconciler that watches for changes to
// [corev1.Secret] objects. Each object is checked to determine whether it is a
// secret that we are interested in. If it is, we attempt to extract the
// content from the `ca.crt` key. The value is expected to be a bas64 encoded
// PEM encoded CA certificate. We then reconcile changes with our internal TLS
// store, potentially triggering other events.
func NewSecretReconciler(client client.Client, log logr.Logger, backendTLS tls.BackendManager) *SecretReconciler {
	return &SecretReconciler{c: client, log: log, backendTLS: backendTLS}
}

func (r *SecretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("secret", req.NamespacedName)
	l.Info("Reconciling Secret object...")

	if err := r.reconcileBackendCertificate(ctx, l, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller
func (r *SecretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&corev1.Secret{}).Complete(r); err != nil {
		return errors.Join(ErrSecretReconcilerSetupFailed, err)
	}
	return nil
}

// reconcileBackendCertificate attempts to reconcile the given certificate as a
// backend certificate, exiting early if the certificate is not watched by the
// backend manager.
func (r *SecretReconciler) reconcileBackendCertificate(ctx context.Context, l logr.Logger, nn types.NamespacedName) error {
	ref := tls.CACertificateRef{
		Namespace: nn.Namespace,
		Name:      nn.Name,
		// TODO: should see if we can define types for this
		Kind: "Secret",
	}
	if !r.backendTLS.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as Secret is not watched")
		return nil
	}

	var secret corev1.Secret
	if err := r.c.Get(ctx, nn, &secret); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch secret")
			return err
		}
		l.Info("Deleting Secret")
		r.backendTLS.DeleteCertificate(ref)
		return nil
	}

	cert, exists := secret.Data["ca.crt"]
	if !exists {
		l.Error(errSecretCACertKeyMissing, "Unable to extract CA cert from secret")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return nil
	}

	r.backendTLS.UpsertCertificate(ref, cert)
	l.Info("Pushed certificate to CA store")

	return nil
}
