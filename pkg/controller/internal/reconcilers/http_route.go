package reconcilers

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
)

const httpRouteGatewayIndex = "httproute.gateway"

var (
	ErrHTTPRouteReconcilerSetupFailed = errors.New("reconcilers/route: failed to setup reconciler")
	errUnrecognisedBackendKind        = errors.New("reconcilers/route: unrecognised BackendRef Kind")
	errUnrecognisedBackendGroup       = errors.New("reconcilers/route: unrecognised BackendRef Group")
	errExpectedPortNumberForService   = errors.New("reconcilers/route: expected port number for BackendRef")
)

type httpRouteReconciler struct {
	c     client.Client
	log   logr.Logger
	gwMgr gateway.GatewayManager
}

// newHTTPRouteReconciler constructs a reconciler that tracks changes to
// [gwv1.HTTPRoute] objects so the data plane can route requests correctly.
func newHTTPRouteReconciler(c client.Client, log logr.Logger, gwMgr gateway.GatewayManager) *httpRouteReconciler {
	return &httpRouteReconciler{c: c, log: log, gwMgr: gwMgr}
}

func (r *httpRouteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	l := r.log.WithValues("httproute", req.NamespacedName)
	var hr gwv1.HTTPRoute

	l.Info("Reconciling HTTPRoute object...")
	if err := r.c.Get(ctx, req.NamespacedName, &hr); err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch HTTPRoute")
			return ctrl.Result{}, err
		}
		l.Info("Deleting HTTPRoute")
		r.gwMgr.DeleteRoute(gateway.RouteRef{Name: req.Name, Namespace: req.Namespace})
		return ctrl.Result{}, nil
	}

	route := gateway.Route{
		CreatedAt:  hr.CreationTimestamp.Time,
		Hostnames:  sets.NewSimpleSet[gateway.Hostname](),
		Rules:      make([]gateway.RouteRule, 0, len(hr.Spec.Rules)),
		ParentRefs: sets.NewSimpleSet[gateway.RouteParentRef](),
	}

	for _, hn := range hr.Spec.Hostnames {
		route.Hostnames.Add(gateway.Hostname(hn))
	}

	for _, parent := range hr.Spec.ParentRefs {
		pr := buildParentRef(parent, hr.Namespace)
		route.ParentRefs.Add(pr)
	}

	for _, rule := range hr.Spec.Rules {
		toStore, err := buildInternalRule(req, rule, l)
		if err != nil {
			l.Error(err, "Failed to build internal rule")
		} else {
			route.Rules = append(route.Rules, toStore)
		}
	}

	r.gwMgr.UpsertRoute(gateway.RouteRef{Name: req.Name, Namespace: req.Namespace}, route)
	l.Info("Pushed HTTPRoute to store")

	return ctrl.Result{}, nil
}

func (r *httpRouteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&gwv1.HTTPRoute{},
		httpRouteGatewayIndex,
		func(o client.Object) []string {
			route := o.(*gwv1.HTTPRoute)
			keys := sets.NewSimpleSet[string]()

			for _, parent := range route.Spec.ParentRefs {
				ref := buildParentRef(parent, route.Namespace)
				if ref.Kind == "Gateway" && ref.Group == "gateway.networking.k8s.io" {
					keys.Add(ref.Namespace + "/" + ref.Name)
				}
			}

			return keys.ToSlice()
		},
	)

	if err == nil {
		err = ctrl.NewControllerManagedBy(mgr).
			For(&gwv1.HTTPRoute{}).
			Watches(&gwv1.Gateway{}, handler.EnqueueRequestsFromMapFunc(r.routesForGateway)).
			Complete(r)
	}

	if err != nil {
		return errors.Join(ErrHTTPRouteReconcilerSetupFailed, err)
	}
	return nil
}

// routesForGateway returns a list of [ctrl.Request] to be enqueued to the
// reconciler. These requests reference HTTPRoute objects that reference the
// provided gateway and are used to trigger a fan-out query whenever the parent
// Gateway object is modified.
func (r *httpRouteReconciler) routesForGateway(ctx context.Context, o client.Object) []ctrl.Request {
	gw, ok := o.(*gwv1.Gateway)
	if !ok {
		r.log.Error(fmt.Errorf("%w: type=%T", errObjectIsNotGateway, o), "Object has unexpected type")
		return nil
	}

	var routes gwv1.HTTPRouteList
	if err := r.c.List(
		ctx,
		&routes,
		client.MatchingFields{
			httpRouteGatewayIndex: gw.Namespace + "/" + gw.Name,
		},
	); err != nil {
		r.log.Error(err, "Error while querying cached routes")
		return nil
	}

	reqs := sets.NewSimpleSet[ctrl.Request]()
	for _, route := range routes.Items {
		req := ctrl.Request{
			NamespacedName: types.NamespacedName{
				Name:      route.Name,
				Namespace: route.Namespace,
			},
		}
		r.log.Info("Adding HTTPRoute to Gateway fan-out query", "gw", req.NamespacedName)
		reqs.Add(req)
	}

	return reqs.ToSlice()
}

// buildParentRef constructs a [gateway.RouteParentRef] from the given
// [gwv1.ParentReference]. Where the namespace is undefined, the fallback
// namespace provided is used.
func buildParentRef(parent gwv1.ParentReference, defaultNs string) gateway.RouteParentRef {
	pr := gateway.RouteParentRef{Name: string(parent.Name), Kind: "Gateway", Group: "gateway.networking.k8s.io"}
	if parent.Namespace == nil || *parent.Namespace == "" {
		pr.Namespace = defaultNs
	} else {
		pr.Namespace = string(*parent.Namespace)
	}
	if parent.Kind != nil {
		pr.Kind = string(*parent.Kind)
	}
	if parent.Group != nil {
		pr.Group = string(*parent.Group)
	}
	return pr
}

// buildInternalRule translates a [gwv1.HTTPRouteRule] into an equivalent
// [gateway.RouteRule], returning an error if the result does not make sense
// semantically.
func buildInternalRule(req ctrl.Request, rule gwv1.HTTPRouteRule, l logr.Logger) (gateway.RouteRule, error) {
	matches := make([]gateway.RuleMatch, 0, len(rule.Matches))
	for _, match := range rule.Matches {
		m, err := constructRuleMatch(match)
		if err != nil {
			l.Error(err, "Failed to extract match rules")
		} else {
			matches = append(matches, m)
		}
	}
	backends := sets.NewSimpleSet[gateway.RuleBackendRef]()
	for _, be := range rule.BackendRefs {
		ref, err := constructRuleBackend(req, be)
		if err != nil {
			l.Error(err, "Failed to extract backend target")
		} else {
			backends.Add(ref)
		}
	}

	if len(matches) == 0 || backends.Size() == 0 {
		return gateway.RouteRule{}, errors.New("reconcilers/route: route has no rules or backends")
	}
	return gateway.RouteRule{BackendRefs: backends, Matches: matches}, nil
}

// constructRuleMatch builds a [gateway.RuleMatch] from the given
// [gwv1.HTTPRouteMatch], returning an error if the match is poorly formed.
func constructRuleMatch(match gwv1.HTTPRouteMatch) (gateway.RuleMatch, error) {
	if match.Path == nil {
		return gateway.RuleMatch{Path: gateway.PathRuleMatch{Prefix: "/"}}, nil
	}
	if match.Path.Value != nil {
		if match.Path.Type == nil || *match.Path.Type == gwv1.PathMatchPathPrefix {
			return gateway.RuleMatch{Path: gateway.PathRuleMatch{Prefix: *match.Path.Value}}, nil
		} else if *match.Path.Type == gwv1.PathMatchExact {
			return gateway.RuleMatch{Path: gateway.PathRuleMatch{Exact: *match.Path.Value}}, nil
		} else if *match.Path.Type == gwv1.PathMatchRegularExpression {
			if _, err := regexp.Compile(*match.Path.Value); err != nil {
				return gateway.RuleMatch{}, fmt.Errorf("%w: regex is poorly formed", err)
			}
			return gateway.RuleMatch{Path: gateway.PathRuleMatch{Regex: *match.Path.Value}}, nil
		}
	}
	return gateway.RuleMatch{}, errors.New("reconcilers/route: poorly formed HTTPRouteMatch")
}

// constructRuleBackend constructs a [gateway.RuleBackendRef] from the given
// [gwv1.HTTPBackendRef], returning an error if the ref is poorly formed.
func constructRuleBackend(req ctrl.Request, beRef gwv1.HTTPBackendRef) (gateway.RuleBackendRef, error) {
	ref := gateway.RuleBackendRef{Name: string(beRef.Name), Namespace: req.Namespace, Weight: 1, Kind: "Service"}
	if beRef.Group != nil {
		if *beRef.Group != "core" && *beRef.Group != "" {
			return gateway.RuleBackendRef{}, fmt.Errorf("%w: Group=%s", errUnrecognisedBackendGroup, *beRef.Group)
		}
		ref.Group = string(*beRef.Group)
	}
	if beRef.Kind != nil {
		if *beRef.Kind != "Service" {
			return gateway.RuleBackendRef{}, fmt.Errorf("%w: Kind=%s", errUnrecognisedBackendKind, *beRef.Kind)
		}
		ref.Kind = string(*beRef.Kind)
	}
	if beRef.Port == nil {
		return gateway.RuleBackendRef{}, errExpectedPortNumberForService
	} else {
		// #nosec G115: UDP and TCP ports are bounded to 0 -> 65535, which is
		// exactly covered by an unsigned 16-bit integer.
		ref.Port = uint16(*beRef.Port)
	}
	if beRef.Weight != nil {
		ref.Weight = *beRef.Weight
	}
	if ref.Weight == 0 {
		return gateway.RuleBackendRef{}, errors.New("reconcilers/route: backend has 0 weight")
	}
	if beRef.Namespace != nil && *beRef.Namespace != "" {
		ref.Namespace = string(*beRef.Namespace)
	}
	return ref, nil
}
