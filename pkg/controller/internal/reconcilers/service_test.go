package reconcilers

import (
	"maps"
	"slices"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestServiceReconcilerReconcile(t *testing.T) {
	tests := []struct {
		name            string
		isWatched       []bool
		service         *corev1.Service
		wantUpsertCalls []testutil.UpsertServicePortsArgs
		wantDeleteCalls []testutil.DeleteServiceArgs
	}{
		{
			name:      "service not watched",
			isWatched: []bool{false},
		},
		{
			name:            "service not found",
			isWatched:       []bool{true},
			wantDeleteCalls: []testutil.DeleteServiceArgs{{Namespace: "default", Name: "svc"}},
		},
		{
			name:      "valid reconciliation",
			isWatched: []bool{true},
			service: &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "svc",
					Namespace: "default",
				},
				Spec: corev1.ServiceSpec{
					Ports: []corev1.ServicePort{
						{
							Name: "https",
							Port: 443,
						},
						{
							Name: "http",
							Port: 80,
						},
						{
							Name: "proxy",
							Port: 8080,
						},
					},
				},
			},
			wantUpsertCalls: []testutil.UpsertServicePortsArgs{
				{
					Name: tls.ServiceName{
						Namespace: "default",
						Name:      "svc",
					},
					Ports: map[string]uint16{
						"https": 443,
						"http":  80,
						"proxy": 8080,
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			tlsMgr := testutil.NewFakeBackendTLSManager().(*testutil.FakeBackendTLSManager)
			tlsMgr.IsWatchedServiceResponses = tc.isWatched
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.service != nil {
				builder.WithObjects(tc.service)
			}
			r := newServiceReconciler(builder.Build(), logr.Discard(), tlsMgr)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "svc", Namespace: "default"}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if tc.wantUpsertCalls != nil {
				if !slices.EqualFunc(tlsMgr.UpsertServicePortsCalls, tc.wantUpsertCalls, func(a, b testutil.UpsertServicePortsArgs) bool {
					return a.Name == b.Name && maps.Equal(a.Ports, b.Ports)
				}) {
					t.Fatalf(`upsert calls = %+v, wanted %+v`, tlsMgr.UpsertServicePortsCalls, tc.wantUpsertCalls)
				}
			}
			if tc.wantDeleteCalls != nil {
				if !slices.Equal(tlsMgr.DeleteServiceCalls, tc.wantDeleteCalls) {
					t.Fatalf(`delete calls = %+v, wanted %+v`, tlsMgr.DeleteServiceCalls, tc.wantDeleteCalls)
				}
			}
		})
	}
}

func TestServiceReconciler_servicesForBackendPolicy(t *testing.T) {
	tests := []struct {
		name string
		pol  client.Object
		want []ctrl.Request
	}{
		{
			name: "no requests enqueued when object is not BackendTLSPolicy",
			pol:  &corev1.Secret{},
			want: []ctrl.Request{},
		},
		{
			name: "enqueues any refs for services",
			pol: &gwv1.BackendTLSPolicy{
				ObjectMeta: v1.ObjectMeta{
					Name:      "pol1",
					Namespace: "namespace",
				},
				Spec: gwv1.BackendTLSPolicySpec{
					TargetRefs: []gwv1.LocalPolicyTargetReferenceWithSectionName{
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "svc-1",
								Kind:  "Service",
								Group: "",
							},
						},
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "svc-2",
								Kind:  "Service",
								Group: "core",
							},
						},
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "ignore-me-1",
								Kind:  "Service",
								Group: "not-core",
							},
						},
						{
							LocalPolicyTargetReference: gwv1.LocalPolicyTargetReference{
								Name:  "ignore-me-2",
								Kind:  "NotService",
								Group: "core",
							},
						},
					},
				},
			},
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "svc-1",
						Namespace: "namespace",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "svc-2",
						Namespace: "namespace",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &serviceReconciler{}
			reqs := r.servicesForBackendPolicy(t.Context(), tc.pol)
			if !slices.Equal(reqs, tc.want) {
				t.Errorf("requests = %+v, wanted %+v", reqs, tc.want)
			}
		})
	}
}
