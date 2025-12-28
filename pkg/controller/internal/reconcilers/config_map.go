package reconcilers

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrConfigMapReconcilerSetupFailed = errors.New("reconciler/configmaps: failed to setup reconciler")
	errConfigMapCACertKeyMissing      = errors.New(`reconciler/configmaps: expected key "ca.crt" is missing`)
)

type ConfigMapReconciler struct {
	c       client.Client
	log     logr.Logger
	manager tls.Manager
}

// NewConfigMapReconciler returns a reconciler that watches for changes to
// [corev1.ConfigMap] objects that may contain CA certificate objects. It is
// similar in functionality to the [SecretReconciler].
func NewConfigMapReconciler(client client.Client, log logr.Logger, manager tls.Manager) *ConfigMapReconciler {
	return &ConfigMapReconciler{c: client, log: log, manager: manager}
}

func (r *ConfigMapReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("configmap", req.NamespacedName)
	l.Info("Reconciling ConfigMap object...")

	ref := tls.CACertificateRef{
		Namespace: req.Namespace,
		Name:      req.Name,
		// TODO: should see if we can define types for this
		Kind:  "ConfigMap",
		Group: "core",
	}
	if !r.manager.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as ConfigMap is not watched")
		return ctrl.Result{}, nil
	}

	var cm corev1.ConfigMap
	if err := r.c.Get(ctx, req.NamespacedName, &cm); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch ConfigMap")
			return ctrl.Result{}, err
		}
		l.Info("Deleting ConfigMap")
		r.manager.DeleteCertificate(ref)
		return ctrl.Result{}, nil
	}

	cert, exists := cm.Data["ca.crt"]
	if !exists {
		l.Error(errConfigMapCACertKeyMissing, "Unable to extract CA cert from ConfigMap")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return ctrl.Result{}, nil
	}

	b64 := make([]byte, base64.StdEncoding.EncodedLen(len(cert)))
	base64.StdEncoding.Encode(b64, []byte(cert))
	r.manager.UpsertCertificate(ref, b64)
	l.Info("Pushed certificate to CA store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller
func (r *ConfigMapReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&corev1.ConfigMap{}).Complete(r); err != nil {
		return errors.Join(ErrConfigMapReconcilerSetupFailed, err)
	}
	return nil
}
