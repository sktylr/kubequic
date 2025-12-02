package reconcilers

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

var ErrBackendTLSPolicyReconcilerFailed = errors.New("backend tls policy reconciler failed")

// BackendTLSPolicyReconciler reconciles changes to [gwv1.BackendTLSPolicy]
// objects.
type BackendTLSPolicyReconciler struct {
	c     client.Client
	log   logr.Logger
	store *tls.CACertificateStore
}

func NewBackendTLSPolicyReconciler(client client.Client, log logr.Logger, store *tls.CACertificateStore) *BackendTLSPolicyReconciler {
	return &BackendTLSPolicyReconciler{c: client, log: log, store: store}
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
		l.Error(err, "unable to fetch BackendTLSPolicy")
		// TODO: need to properly handle deletions here
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	tlsRef := tls.BackendTLS{
		CACertificates:  sets.NewSet[tls.CACertificateRef](),
		SubjectAltNames: sets.NewSet[string](),
		Hostname:        string(tlsPol.Spec.Validation.Hostname),
	}
	for _, caCertRef := range tlsPol.Spec.Validation.CACertificateRefs {
		tlsRef.CACertificates.Add(tls.CACertificateRef{
			Namespace: tlsPol.Namespace,
			Name:      string(caCertRef.Name),
			Kind:      string(caCertRef.Kind),
			Group:     string(caCertRef.Group),
		})
	}

	for _, san := range tlsPol.Spec.Validation.SubjectAltNames {
		switch san.Type {
		case gwv1.HostnameSubjectAltNameType:
			tlsRef.SubjectAltNames.Add(string(san.Hostname))
		case gwv1.URISubjectAltNameType:
			tlsRef.SubjectAltNames.Add(string(san.URI))
		}
	}

	// TODO: this is nonsense right now, it would have to be unpacked from the target ref
	r.store.UpsertBackend(req.Namespace, req.Name, tlsRef)
	l.Info("Pushed change to CA store")

	return ctrl.Result{}, nil
}

// SetupWithManager wires up the controller.
func (r *BackendTLSPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := ctrl.NewControllerManagedBy(mgr).For(&gwv1.BackendTLSPolicy{}).Complete(r); err != nil {
		return fmt.Errorf("%w: %v", ErrBackendTLSPolicyReconcilerFailed, err)
	}
	return nil
}
