package reconcilers

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrSecretReconcilerSetupFailed = errors.New("reconciler/secrets: failed to setup reconciler")
	errSecretCACertKeyMissing      = errors.New(`reconciler/secrets: expected key "ca.crt" is missing`)
)

type SecretReconciler struct {
	c       client.Client
	log     logr.Logger
	manager tls.BackendManager
}

// NewSecretReconciler returns a reconciler that watches for changes to
// [corev1.Secret] objects. Each object is checked to determine whether it is a
// secret that we are interested in. If it is, we attempt to extract the
// content from the `ca.crt` key. The value is expected to be a bas64 encoded
// PEM encoded CA certificate. We then reconcile changes with our internal TLS
// store, potentially triggering other events.
func NewSecretReconciler(client client.Client, log logr.Logger, manager tls.BackendManager) *SecretReconciler {
	return &SecretReconciler{c: client, log: log, manager: manager}
}

func (r *SecretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("secret", req.NamespacedName)
	l.Info("Reconciling Secret object...")

	ref := tls.CACertificateRef{
		Namespace: req.Namespace,
		Name:      req.Name,
		// TODO: should see if we can define types for this
		Kind:  "Secret",
		Group: "core",
	}
	if !r.manager.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as Secret is not watched")
		return ctrl.Result{}, nil
	}

	var secret corev1.Secret
	if err := r.c.Get(ctx, req.NamespacedName, &secret); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch secret")
			return ctrl.Result{}, err
		}
		l.Info("Deleting Secret")
		r.manager.DeleteCertificate(ref)
		return ctrl.Result{}, nil
	}

	cert, exists := secret.Data["ca.crt"]
	if !exists {
		l.Error(errSecretCACertKeyMissing, "Unable to extract CA cert from secret")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return ctrl.Result{}, nil
	}

	r.manager.UpsertCertificate(ref, cert)
	l.Info("Pushed certificate to CA store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller
func (r *SecretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&corev1.Secret{}).Complete(r); err != nil {
		return errors.Join(ErrSecretReconcilerSetupFailed, err)
	}
	return nil
}
