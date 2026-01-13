package reconcilers

import (
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestGatewayClassReconcilerReconcile(t *testing.T) {
	tests := []struct {
		name            string
		gwc             *gwv1.GatewayClass
		wantUpsertCalls []testutil.UpsertGatewayClassArgs
		wantDeleteCalls []tls.GatewayClassRef
	}{
		{
			name:            "deletes when not found",
			wantDeleteCalls: []tls.GatewayClassRef{"gwc"},
		},
		{
			name: "valid reconciliation",
			gwc: &gwv1.GatewayClass{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "gwc",
					Namespace:         "default",
					CreationTimestamp: metav1.Date(2026, time.January, 10, 11, 12, 13, 0, time.UTC),
				},
				Spec: gwv1.GatewayClassSpec{
					ControllerName: "test-controller",
				},
			},
			wantUpsertCalls: []testutil.UpsertGatewayClassArgs{
				{
					Ref: tls.GatewayClassRef("gwc"),
					GatewayClass: tls.GatewayClass{
						// Note: object meta strips the nanoseconds value!
						CreatedAt:      time.Date(2026, time.January, 10, 11, 12, 13, 0, time.UTC),
						ControllerName: "test-controller",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			if err := gwv1.Install(scheme); err != nil {
				t.Fatalf("Failed to install gwv1 to scheme: %+v", err)
			}
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.gwc != nil {
				builder.WithObjects(tc.gwc)
			}
			frontendTLS := testutil.NewFakeFrontendTLSManager().(*testutil.FakeFrontendTLSManager)
			r := newGatewayClassReconciler(builder.Build(), logr.Discard(), frontendTLS)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "gwc", Namespace: "default"}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconcile failed: %+v", err)
			}
			if !slices.EqualFunc(frontendTLS.UpsertGatewayClassArgs, tc.wantUpsertCalls, func(a, b testutil.UpsertGatewayClassArgs) bool {
				return a.Ref == b.Ref && a.GatewayClass.CreatedAt.Equal(b.GatewayClass.CreatedAt)
			}) {
				t.Errorf("upserts = %+v, wanted %+v", frontendTLS.UpsertGatewayClassArgs, tc.wantUpsertCalls)
			}
			if !slices.Equal(frontendTLS.DeleteGatewayClassArgs, tc.wantDeleteCalls) {
				t.Errorf("deletes = %+v, wanted %+v", frontendTLS.DeleteGatewayClassArgs, tc.wantDeleteCalls)
			}
		})
	}
}
