package reconcilers

import (
	"maps"
	"slices"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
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
					DeleteServiceArgs: testutil.DeleteServiceArgs{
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
			r := NewServiceReconciler(builder.Build(), logr.Discard(), tlsMgr)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "svc", Namespace: "default"}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if tc.wantUpsertCalls != nil {
				if !slices.EqualFunc(tlsMgr.UpsertServicePortsCalls, tc.wantUpsertCalls, func(a, b testutil.UpsertServicePortsArgs) bool {
					return a.Name == b.Name &&
						a.Namespace == b.Namespace &&
						maps.Equal(a.Ports, b.Ports)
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
