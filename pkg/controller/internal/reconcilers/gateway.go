package reconcilers

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

const gatewayClassName = "spec.gatewayClassName"

var (
	ErrGatewayReconcilerSetupFailed = errors.New("reconcilers/gateway: failed to setup reconciler")
	errUnexpectedGatewayClassStatus = errors.New("reconcilers/gateway: unexpected gateway class status")
	errObjectIsNotGatewayClass      = errors.New("reconcilers/gateway: object is not a GatewayClass")
)

type gatewayReconciler struct {
	c       client.Client
	log     logr.Logger
	manager gateway.GatewayManager
}

// newGatewayReconciler returns a new reconciler that reconciles changes to
// [gwv1.Gateway] objects. These objects contain information regarding the
// interfaces the data plane should expect to receive traffic on.
func newGatewayReconciler(c client.Client, log logr.Logger, manager gateway.GatewayManager) *gatewayReconciler {
	return &gatewayReconciler{c: c, log: log, manager: manager}
}

func (r *gatewayReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("gateway", req.NamespacedName)
	l.Info("Reconciling Gateway object...")
	ref := gateway.GatewayRef{Namespace: req.Namespace, Name: req.Name}

	var gw gwv1.Gateway
	if err := r.c.Get(ctx, req.NamespacedName, &gw); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch Gateway")
			return ctrl.Result{}, err
		}
		l.Info("Deleting Gateway")
		r.manager.DeleteGateway(ref)
		return ctrl.Result{}, nil
	}

	// The GatewayClassReconciler has a Watch statement that sets up a fan-out
	// query that reconciles a class' gateways once the class is reconciled.
	// Therefore, we only want to proceed if the class is known to be managed.
	// In we are in the other scenarios and the gateway ultimately is worth
	// reconciling, it will be re-enqueued once the owning class is finished
	// reconciling.
	gwcRef := gateway.GatewayClassRef(string(gw.Spec.GatewayClassName))
	switch r.manager.GetGatewayClassStatus(gwcRef) {
	case gateway.GatewayClassStatusUnknown:
		// During startup, we can encounter a race condition where the Gateway
		// reconciler is ready before the GatewayClass reconciler. The parent
		// GatewayClass may not have reconciled at this point and the fan-out
		// query does not trigger at start up. If the parent class does exist,
		// we want to wait for the reconciler to catch up.
		var gwc gwv1.GatewayClass
		if err := r.c.Get(ctx, types.NamespacedName{Name: string(gw.Spec.GatewayClassName)}, &gwc); err != nil {
			if client.IgnoreNotFound(err) != nil {
				l.Error(err, "Parent state is unknown, failed to fetch")
				return ctrl.Result{}, err
			}
			l.Error(err, "Parent does not exist")
			return ctrl.Result{}, nil
		}
		// The parent class exists in the cache, so we need to wait for the
		// parent to reconcile and retry here.
		l.Info("Parent state was unknown but exists, retrying")
		return ctrl.Result{RequeueAfter: time.Second}, nil
	case gateway.GatewayClassStatusUnmanaged:
		l.Info("Parent is unmanaged, skipping reconciliation")
		return ctrl.Result{}, nil
	case gateway.GatewayClassStatusManaged:
		l.Info("Parent is managed, proceeding with reconciliation")
	default:
		l.Error(errUnexpectedGatewayClassStatus, "Unexpected gateway class status", "gwc", gwcRef)
		return ctrl.Result{}, errUnexpectedGatewayClassStatus
	}

	toStore := gateway.Gateway{
		CreatedAt: gw.CreationTimestamp.Time,
		Class:     gwcRef,
		Listeners: make(map[gateway.ListenerRef]gateway.Listener, len(gw.Spec.Listeners)),
	}
	for _, ln := range gw.Spec.Listeners {
		if ln.Protocol != gwv1.HTTPSProtocolType {
			// TODO: will need better validation here!
			continue
		}
		if ln.TLS == nil || *ln.TLS.Mode != gwv1.TLSModeTerminate {
			// TODO: will need better validation here!
			continue
		}
		// #nosec G115 - UDP and TCP port numbers are both restricted to a
		// maximum value of 2^16 - 1, which fits into an unsigned 16-bit
		// integer.
		lnRef := gateway.ListenerRef{Hostname: gateway.Hostname(*ln.Hostname), Port: uint16(ln.Port)}
		certs := sets.NewSimpleSet[tls.CertificateRef]()
		for _, cr := range ln.TLS.CertificateRefs {
			// TODO: would need to handle reference grants here for cross-namespace access!
			var ns string
			if cr.Namespace != nil {
				ns = string(*cr.Namespace)
			}
			if ns == "" {
				ns = gw.Namespace
			}
			certs.Add(tls.CertificateRef{
				Namespace: ns,
				Name:      string(cr.Name),
				Kind:      string(*cr.Kind),
				Group:     string(*cr.Group),
			})
		}
		toStore.Listeners[lnRef] = gateway.Listener{Certificates: certs}
	}

	if gw.Spec.TLS != nil && gw.Spec.TLS.Backend != nil && gw.Spec.TLS.Backend.ClientCertificateRef != nil {
		cert := gw.Spec.TLS.Backend.ClientCertificateRef
		ns := gw.Namespace
		if cert.Namespace != nil && *cert.Namespace != "" {
			ns = string(*cert.Namespace)
		}
		toStore.InternalClientCertificate = &tls.CertificateRef{
			Name:      string(cert.Name),
			Namespace: ns,
		}
		if cert.Kind != nil {
			toStore.InternalClientCertificate.Kind = string(*cert.Kind)
		}
		if cert.Group != nil {
			toStore.InternalClientCertificate.Group = string(*cert.Group)
		}
	}

	r.manager.UpsertGateway(ref, toStore)
	l.Info("Pushed Gateway to store")

	return ctrl.Result{}, nil
}

func (r *gatewayReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&gwv1.Gateway{},
		gatewayClassName,
		func(o client.Object) []string {
			gw := o.(*gwv1.Gateway)
			return []string{string(gw.Spec.GatewayClassName)}
		},
	)

	if err == nil {
		err = ctrl.NewControllerManagedBy(mgr).
			For(&gwv1.Gateway{}).
			Watches(&gwv1.GatewayClass{}, handler.EnqueueRequestsFromMapFunc(r.gatewaysForClass)).
			Complete(r)
	}

	if err != nil {
		return errors.Join(ErrGatewayReconcilerSetupFailed, err)
	}
	return nil
}

// gatewaysForClass returns a list of reconciliation requests for each of the
// [gwv1.Gateway] objects "owned" by a single [gwv1.GatewayClass].
func (r *gatewayReconciler) gatewaysForClass(ctx context.Context, o client.Object) []ctrl.Request {
	gwc, ok := o.(*gwv1.GatewayClass)
	if !ok {
		// This is highly unexpected but we log just in case.
		r.log.Error(fmt.Errorf("%w: type=%T", errObjectIsNotGatewayClass, o), "Object has unexpected type")
		return nil
	}

	var gws gwv1.GatewayList
	if err := r.c.List(ctx, &gws, client.MatchingFields{
		gatewayClassName: gwc.Name,
	}); err != nil {
		r.log.Error(err, "Failed to list gateways for class")
		return nil
	}

	reqs := make([]ctrl.Request, 0, len(gws.Items))
	for _, gw := range gws.Items {
		req := ctrl.Request{
			NamespacedName: types.NamespacedName{
				Namespace: gw.Namespace,
				Name:      gw.Name,
			},
		}
		r.log.Info("Adding Gateway to GatewayClass fan-out query", "gw", req.NamespacedName)
		reqs = append(reqs, req)
	}

	return reqs
}
