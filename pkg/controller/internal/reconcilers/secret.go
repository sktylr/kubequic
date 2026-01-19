package reconcilers

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrSecretReconcilerSetupFailed = errors.New("reconciler/secrets: failed to setup reconciler")
	errSecretCACertKeyMissing      = errors.New(`reconciler/secrets: expected key "ca.crt" is missing`)
	errSecretTLSCertKeyMissing     = errors.New(`reconciler/secrets: expected key "tls.crt" is missing`)
	errSecretTLSKeyKeyMissing      = errors.New(`reconciler/secrets: expected key "tls.key" is missing`)
	errObjectIsNotBackendTLSPolicy = errors.New("reconciler/secrets: object is not a BackendTLSPolicy")
	errObjectIsNotGateway          = errors.New("reconciler/secrets: object is not a Gateway")
)

type secretReconciler struct {
	c           client.Client
	log         logr.Logger
	backendTLS  tls.BackendManager
	frontendTLS tls.FrontendManager
}

// newSecretReconciler returns a reconciler that watches for changes to
// [corev1.Secret] objects. Each object is checked to determine whether it is a
// secret that we are interested in. If it is, we attempt to extract the
// content from the `ca.crt` key. The value is expected to be a bas64 encoded
// PEM encoded CA certificate. We then reconcile changes with our internal TLS
// store, potentially triggering other events.
func newSecretReconciler(client client.Client, log logr.Logger, backendTLS tls.BackendManager, frontendTLS tls.FrontendManager) *secretReconciler {
	return &secretReconciler{c: client, log: log, backendTLS: backendTLS, frontendTLS: frontendTLS}
}

func (r *secretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("secret", req.NamespacedName)
	l.Info("Reconciling Secret object...")

	if err := r.reconcileBackendCertificate(ctx, l, req.NamespacedName); err != nil {
		return ctrl.Result{}, err
	}
	err := r.reconcileFrontendCertificate(ctx, l, req.NamespacedName)

	return ctrl.Result{}, err
}

func (r *secretReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := ctrl.NewControllerManagedBy(mgr).
		For(&corev1.Secret{}).
		Watches(&gwv1.BackendTLSPolicy{}, handler.EnqueueRequestsFromMapFunc(r.certificateRefsForBackendPolicy)).
		Watches(&gwv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.certificateRefsForGateway)).
		Complete(r)
	if err != nil {
		return errors.Join(ErrSecretReconcilerSetupFailed, err)
	}
	return nil
}

// reconcileBackendCertificate attempts to reconcile the given certificate as a
// backend certificate, exiting early if the certificate is not watched by the
// backend manager.
func (r *secretReconciler) reconcileBackendCertificate(ctx context.Context, l logr.Logger, nn types.NamespacedName) error {
	ref := tls.CACertificateRef{
		Namespace: nn.Namespace,
		Name:      nn.Name,
		// TODO: should see if we can define types for this
		Kind: "Secret",
	}
	if !r.backendTLS.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as Secret is not watched for backend")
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

// reconcileFrontendCertificate attempts to reconcile the given certificate as
// a frontend certificate.
func (r *secretReconciler) reconcileFrontendCertificate(ctx context.Context, l logr.Logger, nn types.NamespacedName) error {
	ref := tls.CertificateRef{
		Namespace: nn.Namespace,
		Name:      nn.Name,
		// TODO: should see if we can define types for this
		Kind: "Secret",
	}
	if !r.frontendTLS.IsWatchedCertificateRef(ref) {
		l.Info("Skipping as Secret is not watched for frontend")
		return nil
	}

	var cm corev1.Secret
	if err := r.c.Get(ctx, nn, &cm); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch Secret")
			return err
		}
		l.Info("Deleting Secret")
		r.frontendTLS.DeleteCertificate(ref)
		return nil
	}

	cert, exists := cm.Data["tls.crt"]
	if !exists {
		l.Error(errSecretTLSCertKeyMissing, "Unable to extract TLS cert from Secret")
		// Although this is an error state, we return no error since this is
		// not a state the system can recover from naturally. It will require
		// manual intervention to store the data under the "ca.crt" key, which
		// itself would trigger another reconciliation.
		return nil
	}
	key, exists := cm.Data["tls.key"]
	if !exists {
		l.Error(errSecretTLSKeyKeyMissing, "Unable to extract private key from Secret")
		return nil
	}

	r.frontendTLS.UpsertCertificate(ref, []byte(cert), []byte(key))
	l.Info("Pushed certificate to CA store")

	return nil
}

// certificateRefsForBackendPolicy finds all certificate references in the
// given [gwv1.BackendTLSPolicy] and enqueues a request for the
// [secretReconciler] to reconcile. This fan-out query means that every time a
// policy is updated or created, we also reconcile the referenced certificates.
// We only enqueue requests for certificates if the policy is not using system
// certificates and the certificate refs are for [corev1.Secret] objects.
func (r *secretReconciler) certificateRefsForBackendPolicy(_ context.Context, o client.Object) []ctrl.Request {
	l := r.log.WithValues("namespace", o.GetNamespace(), "name", o.GetName())
	pol, ok := o.(*gwv1.BackendTLSPolicy)
	if !ok {
		l.Error(fmt.Errorf("%w, type=%T", errObjectIsNotBackendTLSPolicy, o), "Object has unexpected type")
		return []ctrl.Request{}
	}

	if pol.Spec.Validation.WellKnownCACertificates != nil &&
		*(pol.Spec.Validation.WellKnownCACertificates) == gwv1.WellKnownCACertificatesSystem {
		l.Info("Policy is using system certificates, skipping fan-out query")
		return []ctrl.Request{}
	}

	reqs := make([]ctrl.Request, 0, len(pol.Spec.Validation.CACertificateRefs))
	for _, ref := range pol.Spec.Validation.CACertificateRefs {
		if ref.Kind != "Secret" || (ref.Group != "" && ref.Group != "core") {
			continue
		}
		req := ctrl.Request{
			NamespacedName: types.NamespacedName{
				Name:      string(ref.Name),
				Namespace: pol.Namespace,
			},
		}
		l.Info("Adding CACertificate to BackendTLSPolicy fan-out query", "req", req)
		reqs = append(reqs, req)
	}

	return reqs
}

// certificateRefsForGateway finds the references for all certificates stored
// in [corev1.Secret]s that are under valid listeners for the given
// [corev1.Gateway].
func (r *secretReconciler) certificateRefsForGateway(_ context.Context, o client.Object) []ctrl.Request {
	l := r.log.WithValues("namespace", o.GetNamespace(), "name", o.GetName())
	gw, ok := o.(*gwv1.Gateway)
	if !ok {
		l.Error(fmt.Errorf("%w, type=%T", errObjectIsNotGateway, o), "Object has unexpected type")
		return []ctrl.Request{}
	}

	gwcRef := tls.GatewayClassRef(gw.Spec.GatewayClassName)
	if r.frontendTLS.GetGatewayClassStatus(gwcRef) == tls.GatewayClassStatusUnmanaged {
		return []ctrl.Request{}
	}

	reqs := make([]ctrl.Request, 0, len(gw.Spec.Listeners))
	for _, ln := range gw.Spec.Listeners {
		if ln.Protocol != gwv1.HTTPSProtocolType || ln.TLS == nil || *ln.TLS.Mode != gwv1.TLSModeTerminate {
			continue
		}
		for _, ref := range ln.TLS.CertificateRefs {
			if ref.Kind == nil ||
				*ref.Kind != "Secret" ||
				(ref.Group != nil && *ref.Group != "" && *ref.Group != "core") {
				continue
			}
			var ns string
			if ref.Namespace != nil {
				ns = string(*ref.Namespace)
			}
			if ns == "" {
				ns = gw.Namespace
			}
			req := ctrl.Request{
				NamespacedName: types.NamespacedName{
					Name:      string(ref.Name),
					Namespace: ns,
				},
			}
			l.Info("Adding Certificate to Gateway fan-out query", "req", req)
			reqs = append(reqs, req)
		}
	}

	return reqs
}
