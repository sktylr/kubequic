package reconcilers

import (
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/sktylr/kubequic/internal/sets"
	ptu "github.com/sktylr/kubequic/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestHTTPRouteReconcilerReconcile(t *testing.T) {
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "route-1", Namespace: "ns"}}
	now := time.Date(2026, time.January, 1, 2, 3, 4, 0, time.UTC)
	tests := []struct {
		name        string
		route       *gwv1.HTTPRoute
		wantUpserts []testutil.UpsertRouteArgs
		wantDeletes []gateway.RouteRef
	}{
		{
			name:        "object not existing triggers a deletion",
			route:       nil,
			wantUpserts: []testutil.UpsertRouteArgs{},
			wantDeletes: []gateway.RouteRef{{Name: req.Name, Namespace: req.Namespace}},
		},
		{
			name: "object is pushed to gateway manager when it exists",
			route: &gwv1.HTTPRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:              req.Name,
					Namespace:         req.Namespace,
					CreationTimestamp: metav1.NewTime(now),
				},
				Spec: gwv1.HTTPRouteSpec{
					CommonRouteSpec: gwv1.CommonRouteSpec{
						ParentRefs: []gwv1.ParentReference{
							// Nil namespace should fall back to the route's
							// namespace.
							{
								Name: "gw-1",
							},
							// Explicitly empty namespace falls back to route's
							// namespace.
							{
								Name:      "gw-2",
								Namespace: ptu.Ptr(gwv1.Namespace("")),
							},
							{
								Name:      "gw-3",
								Namespace: ptu.Ptr(gwv1.Namespace("ns-2")),
								Kind:      ptu.Ptr(gwv1.Kind("Gateway")),
							},
							{
								Name:  "gw-4",
								Kind:  ptu.Ptr(gwv1.Kind("OtherKind")),
								Group: ptu.Ptr(gwv1.Group("other-group")),
							},
						},
					},
					Hostnames: []gwv1.Hostname{"*.foo.example.com", "*.example.bar", "test.example.net"},
					Rules: []gwv1.HTTPRouteRule{
						{
							Matches: []gwv1.HTTPRouteMatch{
								{
									// nil Path defaults to a prefix rule over
									// "/".
									Path: nil,
								},
								{
									Path: &gwv1.HTTPPathMatch{
										Type:  ptu.Ptr(gwv1.PathMatchExact),
										Value: ptu.Ptr("/foo/bar"),
									},
								},
								{
									// nil Type defaults to Prefix.
									Path: &gwv1.HTTPPathMatch{
										Value: ptu.Ptr("/foo/bar/baz"),
									},
								},
								{
									Path: &gwv1.HTTPPathMatch{
										Value: ptu.Ptr(`^/foo/\d+/[0-9a-zA-Z]{4,}/xyz$`),
										Type:  ptu.Ptr(gwv1.PathMatchRegularExpression),
									},
								},
								{
									// Invalid regex sequences are skipped.
									Path: &gwv1.HTTPPathMatch{
										Value: ptu.Ptr(`^/foo\`),
										Type:  ptu.Ptr(gwv1.PathMatchRegularExpression),
									},
								},
							},
							BackendRefs: []gwv1.HTTPBackendRef{
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-1",
											Kind: ptu.Ptr(gwv1.Kind("Service")),
											Port: ptu.Ptr(gwv1.PortNumber(8443)),
										},
									},
								},
							},
						},
						{
							Matches: []gwv1.HTTPRouteMatch{
								{
									Path: &gwv1.HTTPPathMatch{
										Type:  ptu.Ptr(gwv1.PathMatchPathPrefix),
										Value: ptu.Ptr("/foo"),
									},
								},
							},
							BackendRefs: []gwv1.HTTPBackendRef{
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-2",
											Port: ptu.Ptr(gwv1.PortNumber(80)),
										},
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-3",
											Port: ptu.Ptr(gwv1.PortNumber(81)),
										},
										Weight: ptu.Ptr(int32(2)),
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-4",
											Kind: ptu.Ptr(gwv1.Kind("Service")),
											Port: ptu.Ptr(gwv1.PortNumber(443)),
										},
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "not-a-service",
											Kind: ptu.Ptr(gwv1.Kind("Non-Service")),
										},
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name:  "not-a-core-service",
											Kind:  ptu.Ptr(gwv1.Kind("Service")),
											Group: ptu.Ptr(gwv1.Group("non-core")),
										},
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name:      "svc-5",
											Namespace: ptu.Ptr(gwv1.Namespace("ns-2")),
											Port:      ptu.Ptr(gwv1.PortNumber(53)),
										},
									},
								},
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-11",
											// Due to not having a port, this
											// won't be selected.
											Port: nil,
										},
									},
								},
							},
						},
						{
							Matches: []gwv1.HTTPRouteMatch{
								{
									Path: &gwv1.HTTPPathMatch{
										Type:  ptu.Ptr(gwv1.PathMatchPathPrefix),
										Value: ptu.Ptr("/ignore/this/entry"),
									},
								},
							},
							BackendRefs: []gwv1.HTTPBackendRef{
								{
									BackendRef: gwv1.BackendRef{
										BackendObjectReference: gwv1.BackendObjectReference{
											Name: "svc-10",
										},
										Weight: ptu.Ptr(int32(0)),
									},
								},
							},
						},
					},
				},
			},
			wantUpserts: []testutil.UpsertRouteArgs{
				{
					Ref: gateway.RouteRef{Name: req.Name, Namespace: req.Namespace},
					Route: gateway.Route{
						CreatedAt: now,
						Hostnames: sets.NewSimpleSetOf(
							gateway.Hostname("*.foo.example.com"),
							gateway.Hostname("*.example.bar"),
							gateway.Hostname("test.example.net"),
						),
						ParentRefs: sets.NewSimpleSetOf(
							gateway.RouteParentRef{Name: "gw-1", Namespace: req.Namespace, Kind: "Gateway", Group: "gateway.networking.k8s.io"},
							gateway.RouteParentRef{Name: "gw-2", Namespace: req.Namespace, Kind: "Gateway", Group: "gateway.networking.k8s.io"},
							gateway.RouteParentRef{Name: "gw-3", Namespace: "ns-2", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
							gateway.RouteParentRef{Name: "gw-4", Namespace: req.Namespace, Kind: "OtherKind", Group: "other-group"},
						),
						Rules: []gateway.RouteRule{
							{
								Matches: []gateway.RuleMatch{
									{
										Path: gateway.PathRuleMatch{Prefix: "/"},
									},
									{
										Path: gateway.PathRuleMatch{Exact: "/foo/bar"},
									},
									{
										Path: gateway.PathRuleMatch{Prefix: "/foo/bar/baz"},
									},
									{
										Path: gateway.PathRuleMatch{Regex: `^/foo/\d+/[0-9a-zA-Z]{4,}/xyz$`},
									},
								},
								BackendRefs: sets.NewSimpleSetOf(
									gateway.RuleBackendRef{Name: "svc-1", Namespace: req.Namespace, Kind: "Service", Weight: 1, Port: 8443},
								),
							},
							{
								Matches: []gateway.RuleMatch{
									{
										Path: gateway.PathRuleMatch{Prefix: "/foo"},
									},
								},
								BackendRefs: sets.NewSimpleSetOf(
									gateway.RuleBackendRef{Name: "svc-2", Namespace: req.Namespace, Kind: "Service", Weight: 1, Port: 80},
									gateway.RuleBackendRef{Name: "svc-3", Namespace: req.Namespace, Kind: "Service", Weight: 2, Port: 81},
									gateway.RuleBackendRef{Name: "svc-4", Namespace: req.Namespace, Kind: "Service", Weight: 1, Port: 443},
									gateway.RuleBackendRef{Name: "svc-5", Namespace: "ns-2", Kind: "Service", Weight: 1, Port: 53},
								),
							},
						},
					},
				},
			},
		},
	}
	scheme := runtime.NewScheme()
	gwv1.Install(scheme)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gwMgr := testutil.NewFakeGatewayManager().(*testutil.FakeGatewayManager)
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.route != nil {
				builder.WithObjects(tc.route)
			}
			r := newHTTPRouteReconciler(builder.Build(), logr.Discard(), gwMgr)

			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconciliation failed: %+v", err)
			}
			if tc.wantUpserts != nil {
				if !slices.EqualFunc(gwMgr.UpsertRouteArgs, tc.wantUpserts, func(a, b testutil.UpsertRouteArgs) bool {
					return a.Ref == b.Ref &&
						a.Route.CreatedAt.Equal(b.Route.CreatedAt) &&
						sets.Equal(a.Route.Hostnames, b.Route.Hostnames) &&
						sets.Equal(a.Route.ParentRefs, b.Route.ParentRefs) &&
						slices.EqualFunc(a.Route.Rules, b.Route.Rules, func(a, b gateway.RouteRule) bool {
							return sets.Equal(a.BackendRefs, b.BackendRefs) &&
								slices.Equal(a.Matches, b.Matches)
						})
				}) {
					t.Fatalf(`upsert calls = %+v, wanted %+v`, gwMgr.UpsertRouteArgs, tc.wantUpserts)
				}
			}
			if tc.wantDeletes != nil {
				if !slices.Equal(gwMgr.DeleteRouteArgs, tc.wantDeletes) {
					t.Fatalf(`delete calls = %+v, wanted %+v`, gwMgr.DeleteRouteArgs, tc.wantDeletes)
				}
			}
		})
	}
}
