package reconcilers

import (
	"context"
	"errors"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrBackendTLSPolicyReconcilerFailed = errors.New("reconcilers/tls: backend tls policy reconciler setup failed")

// BackendTLSPolicyReconciler reconciles changes to [gwv1.BackendTLSPolicy]
// objects.
type BackendTLSPolicyReconciler struct {
	c      client.Client
	log    logr.Logger
	tlsMgr tls.BackendManager
}

func NewBackendTLSPolicyReconciler(client client.Client, log logr.Logger, tlsMgr tls.BackendManager) *BackendTLSPolicyReconciler {
	return &BackendTLSPolicyReconciler{c: client, log: log, tlsMgr: tlsMgr}
}

// Reconcile reconciles changes made to BackendTLSPolicy objects and is invoked
// by controller-runtime automatically whenever these changes occur. It reads
// the BackendTLSPolicy and correspondingly updates the controller's config,
// which may potentially push changes to the data plane.
func (r *BackendTLSPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("backendtlspolicy", req.NamespacedName)
	var tlsPol gwv1.BackendTLSPolicy

	l.Info("Reconciling BackendTLSPolicy object...")
	if err := r.c.Get(ctx, req.NamespacedName, &tlsPol); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "unable to fetch BackendTLSPolicy")
			return ctrl.Result{}, err
		}
		l.Info("deleting BackendTLSPolicy")
		r.tlsMgr.DeleteBackendPolicy(tls.BackendTLSPolicyName{Namespace: req.Namespace, Name: req.Name})
		return ctrl.Result{}, nil
	}

	usingSystem := tlsPol.Spec.Validation.WellKnownCACertificates != nil &&
		*(tlsPol.Spec.Validation.WellKnownCACertificates) == gwv1.WellKnownCACertificatesSystem
	tlsRef := tls.BackendTLSPolicy{
		CreatedAt:             tlsPol.CreationTimestamp.Time,
		TargetRefs:            sets.NewSimpleSet[tls.TargetRef](),
		CACertificates:        sets.NewSimpleSet[tls.CACertificateRef](),
		UseSystemCertificates: usingSystem,
		SubjectAltNames:       sets.NewSimpleSet[string](),
		Hostname:              string(tlsPol.Spec.Validation.Hostname),
	}

	// Target refs are currently restricted to only 1, however we can support
	// multiple. Typically policies will only have 1 target ref, however in
	// some cases (e.g. having a blue/green deployment split where the TLS
	// identities of two services are the same), we might want to attach
	// multiple services to a single policy.
	for _, target := range tlsPol.Spec.TargetRefs {
		ref := tls.TargetRef{
			Namespace: tlsPol.Namespace,
			Name:      string(target.Name),
			Kind:      string(target.Kind),
			Group:     string(target.Group),
		}
		if target.SectionName != nil {
			ref.SectionName = string(*target.SectionName)
		}
		tlsRef.TargetRefs.Add(ref)
	}

	if !usingSystem {
		for _, caCertRef := range tlsPol.Spec.Validation.CACertificateRefs {
			tlsRef.CACertificates.Add(tls.CACertificateRef{
				Namespace: tlsPol.Namespace,
				Name:      string(caCertRef.Name),
				Kind:      string(caCertRef.Kind),
				Group:     string(caCertRef.Group),
			})
		}
	}

	for _, san := range tlsPol.Spec.Validation.SubjectAltNames {
		switch san.Type {
		case gwv1.HostnameSubjectAltNameType:
			tlsRef.SubjectAltNames.Add(string(san.Hostname))
		case gwv1.URISubjectAltNameType:
			tlsRef.SubjectAltNames.Add(string(san.URI))
		}
	}

	r.tlsMgr.UpsertBackendPolicy(tls.BackendTLSPolicyName{Namespace: req.Namespace, Name: req.Name}, tlsRef)
	l.Info("Pushed change to CA store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *BackendTLSPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&gwv1.BackendTLSPolicy{}).Complete(r); err != nil {
		return errors.Join(ErrBackendTLSPolicyReconcilerFailed, err)
	}
	return nil
}
