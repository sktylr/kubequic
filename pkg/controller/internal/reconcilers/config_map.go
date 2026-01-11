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
	ErrConfigMapReconcilerSetupFailed = errors.New("reconciler/configmaps: failed to setup reconciler")
	errConfigMapCACertKeyMissing      = errors.New(`reconciler/configmaps: expected key "ca.crt" is missing`)
	errConfigMapTLSCertKeyMissing     = errors.New(`reconciler/configmaps: expected key "tls.crt" is missing`)
	errConfigMapTLSKeyKeyMissing      = errors.New(`reconciler/configmaps: expected key "tls.key" is missing`)
)

type ConfigMapReconciler struct {
	c           client.Client
	log         logr.Logger
	backendTLS  tls.BackendManager
	frontendTLS tls.FrontendManager
}

// NewConfigMapReconciler returns a reconciler that watches for changes to
// [corev1.ConfigMap] objects that may contain CA certificate objects. It is
// similar in functionality to the [SecretReconciler].
func NewConfigMapReconciler(client client.Client, log logr.Logger, backendTLS tls.BackendManager, frontendTLS tls.FrontendManager) *ConfigMapReconciler {
	return &ConfigMapReconciler{c: client, log: log, backendTLS: backendTLS, frontendTLS: frontendTLS}
}

func (r *ConfigMapReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("configmap", req.NamespacedName)
	l.Info("Reconciling ConfigMap object...")

	if err := r.reconcileBackendCertificate(ctx, l, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}
	err := r.reconcileFrontendCertificate(ctx, l, req.NamespacedName)

	return ctrl.Result{}, err
}

// SetupWithManager wires up the controller
func (r *ConfigMapReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&corev1.ConfigMap{}).Complete(r); err != nil {
		return errors.Join(ErrConfigMapReconcilerSetupFailed, err)
	}
	return nil
}

// reconcileBackendCertificate attempts to reconcile the given certificate as a
// backend certificate, exiting early if the certificate is not watched by the
// backend manager.
func (r *ConfigMapReconciler) reconcileBackendCertificate(ctx context.Context, l logr.Logger, nn types.NamespacedName) error {
	ref := tls.CACertificateRef{
		Namespace: nn.Namespace,
		Name:      nn.Name,
		// TODO: should see if we can define types for this
		Kind: "ConfigMap",
	}
	if !r.backendTLS.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as ConfigMap is not watched for backend")
		return nil
	}

	var cm corev1.ConfigMap
	if err := r.c.Get(ctx, nn, &cm); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch ConfigMap")
			return err
		}
		l.Info("Deleting ConfigMap")
		r.backendTLS.DeleteCertificate(ref)
		return nil
	}

	cert, exists := cm.Data["ca.crt"]
	if !exists {
		l.Error(errConfigMapCACertKeyMissing, "Unable to extract CA cert from ConfigMap")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return nil
	}

	r.backendTLS.UpsertCertificate(ref, []byte(cert))
	l.Info("Pushed certificate to CA store")

	return nil
}

// reconcileFrontendCertificate attempts to reconcile the given certificate as
// a frontend certificate.
func (r *ConfigMapReconciler) reconcileFrontendCertificate(ctx context.Context, l logr.Logger, nn types.NamespacedName) error {
	ref := tls.CertificateRef{
		Namespace: nn.Namespace,
		Name:      nn.Name,
		// TODO: should see if we can define types for this
		Kind: "ConfigMap",
	}
	if !r.frontendTLS.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as ConfigMap is not watched for frontend")
		return nil
	}

	var cm corev1.ConfigMap
	if err := r.c.Get(ctx, nn, &cm); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch ConfigMap")
			return err
		}
		l.Info("Deleting ConfigMap")
		r.frontendTLS.DeleteCertificate(ref)
		return nil
	}

	cert, exists := cm.Data["tls.crt"]
	if !exists {
		l.Error(errConfigMapTLSCertKeyMissing, "Unable to extract TLS cert from ConfigMap")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return nil
	}
	key, exists := cm.Data["tls.key"]
	if !exists {
		l.Error(errConfigMapTLSKeyKeyMissing, "Unable to extract private key from ConfigMap")
		return nil
	}

	r.frontendTLS.UpsertCertificate(ref, []byte(cert), []byte(key))
	l.Info("Pushed certificate to CA store")

	return nil
}
