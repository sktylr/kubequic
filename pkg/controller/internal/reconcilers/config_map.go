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

	"github.com/sktylr/kubequic/pkg/controller/internal/certs"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrConfigMapReconcilerSetupFailed = errors.New("reconciler/configmaps: failed to setup reconciler")

type configMapReconciler struct {
	c           client.Client
	log         logr.Logger
	certMgr     certs.CertificateManager
	frontendTLS tls.FrontendManager
}

// newConfigMapReconciler returns a reconciler that watches for changes to
// [corev1.ConfigMap] objects that may contain CA or leaf certificate objects.
// It is similar in functionality to the [secretReconciler].
func newConfigMapReconciler(client client.Client, log logr.Logger, certMgr certs.CertificateManager, frontendTLS tls.FrontendManager) *configMapReconciler {
	return &configMapReconciler{c: client, log: log, certMgr: certMgr, frontendTLS: frontendTLS}
}

func (r *configMapReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("configmap", req.NamespacedName)
	l.Info("Reconciling ConfigMap object...")

	ref := certs.CertificateRef{
		Namespace: req.Namespace,
		Name:      req.Name,
		// TODO: should see if we can define types for this
		Kind: "ConfigMap",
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

func (r *configMapReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := ctrl.NewControllerManagedBy(mgr).
		For(&corev1.ConfigMap{}).
		Watches(&gwv1.BackendTLSPolicy{}, handler.EnqueueRequestsFromMapFunc(r.certificateRefsForBackendPolicy)).
		Watches(&gwv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.certificateRefsForGateway)).
		Complete(r)
	if err != nil {
		return errors.Join(ErrConfigMapReconcilerSetupFailed, err)
	}
	return nil
}

// certificateRefsForBackendPolicy finds all certificate references in the
// given [gwv1.BackendTLSPolicy] and enqueues a request for the
// [configMapReconciler] to reconcile. This fan-out query means that every time
// a policy is updated or created, we also reconcile the referenced
// certificates. We only enqueue requests for certificates if the policy is not
// using system certificates and the certificate refs are for
// [corev1.ConfigMap] objects.
func (r *configMapReconciler) certificateRefsForBackendPolicy(_ context.Context, o client.Object) []ctrl.Request {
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
		if ref.Kind != "ConfigMap" || (ref.Group != "" && ref.Group != "core") {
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
// in [corev1.ConfigMap]s that are under valid listeners for the given
// [corev1.Gateway].
func (r *configMapReconciler) certificateRefsForGateway(_ context.Context, o client.Object) []ctrl.Request {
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
				*ref.Kind != "ConfigMap" ||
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
