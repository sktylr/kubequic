package reconcilers

import (
	"bytes"
	"encoding/base64"
	"slices"
	"testing"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	v1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestConfigMapReconcilerReconcile(t *testing.T) {
	tests := []struct {
		name            string
		cm              *corev1.ConfigMap
		isWatched       []bool
		wantUpsertCalls []testutil.UpsertCertificateArgs
		wantDeleteCalls []tls.CACertificateRef
	}{

		{
			name:      "configmap not watched",
			isWatched: []bool{false},
		},
		{
			name:            "configmap not found",
			isWatched:       []bool{true},
			wantDeleteCalls: []tls.CACertificateRef{{Namespace: "default", Name: "foo", Kind: "ConfigMap", Group: "core"}},
		},
		{
			name: "secret missing `ca.crt`",
			cm: &corev1.ConfigMap{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string]string{
					"bad-key": "value",
				},
			},
			isWatched: []bool{true},
		},
		{
			name: "valid reconciliation",
			cm: &corev1.ConfigMap{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string]string{
					"ca.crt": "secret certificate",
				},
			},
			isWatched: []bool{true},
			wantUpsertCalls: []testutil.UpsertCertificateArgs{
				{
					Ref: tls.CACertificateRef{
						Name:      "foo",
						Namespace: "default",
						Kind:      "ConfigMap",
						Group:     "core",
					},
					Raw: []byte(base64.StdEncoding.EncodeToString([]byte("secret certificate"))),
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			tlsMgr := testutil.NewFakeTLSManager().(*testutil.FakeTLSManager)
			tlsMgr.IsWatchedCertificateResponses = tc.isWatched
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.cm != nil {
				builder.WithObjects(tc.cm)
			}
			cl := builder.Build()
			r := NewConfigMapReconciler(cl, logr.Discard(), tlsMgr)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "foo", Namespace: "default"}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if tc.wantUpsertCalls != nil {
				if !slices.EqualFunc(tlsMgr.UpsertCertificateCalls, tc.wantUpsertCalls, func(a, b testutil.UpsertCertificateArgs) bool {
					return a.Ref == b.Ref && bytes.Equal(a.Raw, b.Raw)
				}) {
					t.Fatalf(`upsert calls = %+v, wanted %+v`, tlsMgr.UpsertCertificateCalls, tc.wantUpsertCalls)
				}
			}
			if tc.wantDeleteCalls != nil {
				if !slices.Equal(tlsMgr.DeleteCertificateCalls, tc.wantDeleteCalls) {
					t.Fatalf(`delete calls = %+v, wanted %+v`, tlsMgr.DeleteCertificateCalls, tc.wantDeleteCalls)
				}
			}
		})
	}
}
