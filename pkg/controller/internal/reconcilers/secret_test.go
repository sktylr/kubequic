package reconcilers

import (
	"bytes"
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

func TestSecretReconcilerReconcile(t *testing.T) {
	tests := []struct {
		name                    string
		secret                  *corev1.Secret
		isBackendWatched        []bool
		wantBackendUpsertCalls  []testutil.UpsertCACertificateArgs
		wantBackendDeleteCalls  []tls.CACertificateRef
		isFrontendWatched       []bool
		wantFrontendUpsertCalls []testutil.UpsertLeafCertificateArgs
		wantFrontendDeleteCalls []tls.CertificateRef
	}{

		{
			name:             "backend: secret not watched",
			isBackendWatched: []bool{false},
		},
		{
			name:                   "backend: secret not found",
			isBackendWatched:       []bool{true},
			wantBackendDeleteCalls: []tls.CACertificateRef{{Namespace: "default", Name: "foo", Kind: "Secret"}},
		},
		{
			name: "backend: secret missing `ca.crt`",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{},
			},
			isBackendWatched: []bool{true},
		},
		{
			name: "backend: valid reconciliation",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"ca.crt": []byte("secret certificate"),
				},
			},
			isBackendWatched: []bool{true},
			wantBackendUpsertCalls: []testutil.UpsertCACertificateArgs{
				{
					Ref: tls.CACertificateRef{
						Name:      "foo",
						Namespace: "default",
						Kind:      "Secret",
					},
					Raw: []byte("secret certificate"),
				},
			},
		},

		{
			name:              "frontend: secret not watched",
			isFrontendWatched: []bool{false},
		},
		{
			name:                    "frontend: secret not found",
			isFrontendWatched:       []bool{true},
			wantFrontendDeleteCalls: []tls.CertificateRef{{Namespace: "default", Name: "foo", Kind: "Secret"}},
		},
		{
			name: "frontend: secret missing `tls.crt`",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"bad-key": []byte("value"),
				},
			},
			isFrontendWatched: []bool{true},
		},
		{
			name: "frontend: secret missing `tls.key`",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"tls.crt": []byte("secret certificate"),
				},
			},
			isFrontendWatched: []bool{true},
		},
		{
			name: "frontend: valid reconciliation",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"tls.crt": []byte("secret certificate"),
					"tls.key": []byte("secret key"),
				},
			},
			isFrontendWatched: []bool{true},
			wantFrontendUpsertCalls: []testutil.UpsertLeafCertificateArgs{
				{
					Ref: tls.CACertificateRef{
						Name:      "foo",
						Namespace: "default",
						Kind:      "Secret",
					},
					Cert: []byte("secret certificate"),
					Key:  []byte("secret key"),
				},
			},
		},
		// The following tests confirm that an action or failure on one side
		// (i.e. backend vs frontend) does not result in the other side not
		// being able to operate.
		{
			name:                    "deletion propagated to both TLS managers",
			isFrontendWatched:       []bool{true},
			isBackendWatched:        []bool{true},
			wantFrontendDeleteCalls: []tls.CertificateRef{{Namespace: "default", Name: "foo", Kind: "Secret"}},
			wantBackendDeleteCalls:  []tls.CACertificateRef{{Namespace: "default", Name: "foo", Kind: "Secret"}},
		},
		{
			name: "missing backend key does not impact frontend reconciliation",
			secret: &corev1.Secret{
				ObjectMeta: v1.ObjectMeta{
					Name:      "foo",
					Namespace: "default",
				},
				Data: map[string][]byte{
					"tls.crt": []byte("secret certificate"),
					"tls.key": []byte("secret key"),
				},
			},
			isFrontendWatched: []bool{true},
			wantFrontendUpsertCalls: []testutil.UpsertLeafCertificateArgs{
				{
					Ref: tls.CACertificateRef{
						Name:      "foo",
						Namespace: "default",
						Kind:      "Secret",
					},
					Cert: []byte("secret certificate"),
					Key:  []byte("secret key"),
				},
			},
			isBackendWatched: []bool{true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			backendTLS := testutil.NewFakeBackendTLSManager().(*testutil.FakeBackendTLSManager)
			backendTLS.IsWatchedCertificateResponses = tc.isBackendWatched
			frontendTLS := testutil.NewFakeFrontendTLSManager().(*testutil.FakeFrontendTLSManager)
			frontendTLS.IsWatchedCertificateResponses = tc.isFrontendWatched
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.secret != nil {
				builder.WithObjects(tc.secret)
			}
			cl := builder.Build()
			r := NewSecretReconciler(cl, logr.Discard(), backendTLS, frontendTLS)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "foo", Namespace: "default"}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if tc.wantBackendUpsertCalls != nil {
				if !slices.EqualFunc(backendTLS.UpsertCertificateCalls, tc.wantBackendUpsertCalls, func(a, b testutil.UpsertCACertificateArgs) bool {
					return a.Ref == b.Ref && bytes.Equal(a.Raw, b.Raw)
				}) {
					t.Fatalf(`backend upsert calls = %+v, wanted %+v`, backendTLS.UpsertCertificateCalls, tc.wantBackendUpsertCalls)
				}
			}
			if tc.wantBackendDeleteCalls != nil {
				if !slices.Equal(backendTLS.DeleteCertificateCalls, tc.wantBackendDeleteCalls) {
					t.Fatalf(`backend delete calls = %+v, wanted %+v`, backendTLS.DeleteCertificateCalls, tc.wantBackendDeleteCalls)
				}
			}
			if tc.wantFrontendUpsertCalls != nil {
				if !slices.EqualFunc(frontendTLS.UpsertCertificateArgs, tc.wantFrontendUpsertCalls, func(a, b testutil.UpsertLeafCertificateArgs) bool {
					return a.Ref == b.Ref && bytes.Equal(a.Cert, b.Cert) && bytes.Equal(a.Key, b.Key)
				}) {
					t.Fatalf(`frontend upsert calls = %+v, wanted %+v`, frontendTLS.UpsertCertificateArgs, tc.wantFrontendUpsertCalls)
				}
			}
			if tc.wantFrontendDeleteCalls != nil {
				if !slices.Equal(frontendTLS.DeleteCertificateArgs, tc.wantFrontendDeleteCalls) {
					t.Fatalf(`frontend delete calls = %+v, wanted %+v`, frontendTLS.DeleteCertificateArgs, tc.wantFrontendDeleteCalls)
				}
			}
		})
	}
}
