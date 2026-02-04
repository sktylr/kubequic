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

	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var (
	ErrSecretReconcilerSetupFailed = errors.New("reconciler/secrets: failed to setup reconciler")
	errObjectIsNotBackendTLSPolicy = errors.New("reconciler/secrets: object is not a BackendTLSPolicy")
	errObjectIsNotGateway          = errors.New("reconciler/secrets: object is not a Gateway")
)

type secretReconciler struct {
	c       client.Client
	log     logr.Logger
	certMgr tls.CertificateManager
	gwMgr   gateway.GatewayManager
}

// newSecretReconciler returns a reconciler that watches for changes to
// [corev1.Secret] objects. Each object is checked to determine whether it is a
// secret that we are interested in. If it is, we attempt to extract the
// relevant content depending on whether the Secret represents a leaf or CA
// certificate. We then reconcile the changes internally, potentially issuing
// an updated config to the data plane.
func newSecretReconciler(client client.Client, log logr.Logger, certMgr tls.CertificateManager, gwMgr gateway.GatewayManager) *secretReconciler {
	return &secretReconciler{c: client, log: log, certMgr: certMgr, gwMgr: gwMgr}
}

func (r *secretReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("secret", req.NamespacedName)
	l.Info("Reconciling Secret object...")

	ref := tls.CertificateRef{
		Namespace: req.Namespace,
		Name:      req.Name,
		// TODO: should see if we can define types for this
		Kind: "Secret",
	}
	if !r.certMgr.IsWatchedCertificate(ref) {
		l.Info("Skipping as Secret is not watched")
		return ctrl.Result{}, nil
	}

	if err := r.certMgr.ReconcileCertificate(ctx, ref); err != nil {
		if !isCertificateErrorTransient(err) {
			l.Error(err, "Encountered non-transient error while reconcile Secret")
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}

	return ctrl.Result{}, nil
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
		if ref.Kind != "Secret" || !isGroupCore(ref.Group) {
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

	gwcRef := gateway.GatewayClassRef(gw.Spec.GatewayClassName)
	if r.gwMgr.GetGatewayClassStatus(gwcRef) == gateway.GatewayClassStatusUnmanaged {
		return []ctrl.Request{}
	}

	reqs := make([]ctrl.Request, 0, len(gw.Spec.Listeners))
	for _, ln := range gw.Spec.Listeners {
		if ln.Protocol != gwv1.HTTPSProtocolType || ln.TLS == nil || *ln.TLS.Mode != gwv1.TLSModeTerminate {
			continue
		}
		for _, ref := range ln.TLS.CertificateRefs {
			req := r.requestFromCertificate(ref, gw.Namespace)
			if req != nil {
				l.Info("Adding Certificate to Gateway fan-out query", "req", *req)
				reqs = append(reqs, *req)
			}
		}
	}

	if gw.Spec.TLS != nil && gw.Spec.TLS.Backend != nil && gw.Spec.TLS.Backend.ClientCertificateRef != nil {
		req := r.requestFromCertificate(*gw.Spec.TLS.Backend.ClientCertificateRef, gw.Namespace)
		if req != nil {
			l.Info("Adding client Certificate to Gateway fan-out query", "req", *req)
			reqs = append(reqs, *req)
		}
	}

	return reqs
}

// requestFromCertificate constructs a [ctrl.Request] from the given secret
// object reference. If no request can be constructed (e.g. due to poorly
// formed references), we return nil.
func (r *secretReconciler) requestFromCertificate(ref gwv1.SecretObjectReference, ns string) *ctrl.Request {
	if ref.Kind == nil ||
		*ref.Kind != "Secret" ||
		(ref.Group != nil && !isGroupCore(*ref.Group)) {
		return nil
	}
	if ref.Namespace != nil && *ref.Namespace != "" {
		ns = string(*ref.Namespace)
	}
	return &ctrl.Request{
		NamespacedName: types.NamespacedName{
			Name:      string(ref.Name),
			Namespace: ns,
		},
	}
}

// isCertificateErrorTransient indicates whether the given error returned from
// [tls.CertificateManager.ReconcileCertificate] is deemed to be recoverable
// with time (i.e. it is transient). Some errors, such as malformed input, can
// only be recovered if the Kubernetes object itself updates, which would
// trigger a new reconciliation event.
func isCertificateErrorTransient(err error) bool {
	return !errors.Is(err, tls.ErrCertificateDeleted) &&
		!errors.Is(err, tls.ErrCertificateKeyMissing) &&
		!errors.Is(err, tls.ErrUnrecognisedCertificateKind)
}
