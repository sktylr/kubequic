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
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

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
			r := newSecretReconciler(cl, logr.Discard(), backendTLS, frontendTLS)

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

func TestSecretReconciler_certificateRefsForBackendPolicy(t *testing.T) {
	system := gwv1.WellKnownCACertificatesSystem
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
			name: "using system certs does not enqueue requests",
			pol: &gwv1.BackendTLSPolicy{
				Spec: gwv1.BackendTLSPolicySpec{
					Validation: gwv1.BackendTLSPolicyValidation{
						WellKnownCACertificates: &system,
						// Even if we attach CA certificate refs we should not
						// enqueue anything.
						CACertificateRefs: []gwv1.LocalObjectReference{
							{
								Name:  "secret-1",
								Kind:  "Secret",
								Group: "core",
							},
						},
					},
				},
			},
			want: []ctrl.Request{},
		},
		{
			name: "using CA certs enqueues any refs for secrets",
			pol: &gwv1.BackendTLSPolicy{
				ObjectMeta: v1.ObjectMeta{
					Name:      "pol1",
					Namespace: "namespace",
				},
				Spec: gwv1.BackendTLSPolicySpec{
					Validation: gwv1.BackendTLSPolicyValidation{
						CACertificateRefs: []gwv1.LocalObjectReference{
							{
								Name:  "secret-1",
								Kind:  "Secret",
								Group: "core",
							},
							{
								Name:  "cm-1",
								Kind:  "ConfigMap",
								Group: "core",
							},
							{
								Name:  "secret-2",
								Kind:  "Secret",
								Group: "",
							},
							{
								Name:  "secret-3",
								Kind:  "Secret",
								Group: "non-core",
							},
						},
					},
				},
			},
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "secret-1",
						Namespace: "namespace",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "secret-2",
						Namespace: "namespace",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &secretReconciler{}
			reqs := r.certificateRefsForBackendPolicy(t.Context(), tc.pol)
			if !slices.Equal(reqs, tc.want) {
				t.Errorf("requests = %+v, wanted %+v", reqs, tc.want)
			}
		})
	}
}

func TestSecretReconciler_certificateRefsForGateway(t *testing.T) {
	tests := []struct {
		name   string
		pol    client.Object
		status tls.GatewayClassStatus
		want   []ctrl.Request
	}{
		{
			name: "no requests enqueued when object is not Gateway",
			pol:  &corev1.Secret{},
			want: []ctrl.Request{},
		},
		{
			name: "no requests enqueued when object is owned by unmanaged gatewayclass",
			pol: &gwv1.Gateway{
				ObjectMeta: v1.ObjectMeta{
					Name:      "gw1",
					Namespace: "namespace",
				},
				Spec: gwv1.GatewaySpec{
					GatewayClassName: "parent-class",
					Listeners: []gwv1.Listener{
						{
							Name:     "listener is valid but parent class is unmanaged",
							Protocol: gwv1.HTTPSProtocolType,
							TLS: &gwv1.ListenerTLSConfig{
								Mode: ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name: "secret-1",
										Kind: ptr(gwv1.Kind("Secret")),
									},
								},
							},
						},
					},
				},
			},
			status: tls.GatewayClassStatusUnmanaged,
		},
		{
			name: "enqueues any refs for secrets on listeners supporting edge-terminating HTTPS",
			pol: &gwv1.Gateway{
				ObjectMeta: v1.ObjectMeta{
					Name:      "gw1",
					Namespace: "namespace",
				},
				Spec: gwv1.GatewaySpec{
					Listeners: []gwv1.Listener{
						{
							Name:     "non-http is ignored",
							Protocol: gwv1.HTTPProtocolType,
							TLS: &gwv1.ListenerTLSConfig{
								Mode: ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me",
										Kind:  ptr(gwv1.Kind("Secret")),
										Group: ptr(gwv1.Group("core")),
									},
								},
							},
						},
						{
							Name:     "https but passthrough so ignored",
							Protocol: gwv1.HTTPSProtocolType,
							TLS: &gwv1.ListenerTLSConfig{
								Mode: ptr(gwv1.TLSModePassthrough),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me-2",
										Kind:  ptr(gwv1.Kind("Secret")),
										Group: ptr(gwv1.Group("core")),
									},
								},
							},
						},
						{
							Name:     "https but no TLS config so ignored",
							Protocol: gwv1.HTTPSProtocolType,
							TLS:      nil,
						},
						{
							Name:     "terminating https is accepted",
							Protocol: gwv1.HTTPSProtocolType,
							TLS: &gwv1.ListenerTLSConfig{
								Mode: ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me-3",
										Kind:  ptr(gwv1.Kind("Secret")),
										Group: ptr(gwv1.Group("non-core")),
									},
									{
										Name:  "cm-1",
										Kind:  ptr(gwv1.Kind("ConfigMap")),
										Group: ptr(gwv1.Group("")),
									},
									{
										Name:      "secret-1",
										Kind:      ptr(gwv1.Kind("Secret")),
										Group:     ptr(gwv1.Group("")),
										Namespace: ptr(gwv1.Namespace("ns")),
									},
									{
										Name:      "secret-2",
										Kind:      ptr(gwv1.Kind("Secret")),
										Group:     ptr(gwv1.Group("core")),
										Namespace: ptr(gwv1.Namespace("")),
									},
									{
										Name: "secret-3",
										Kind: ptr(gwv1.Kind("Secret")),
									},
								},
							},
						},
					},
				},
			},
			status: tls.GatewayClassStatusManaged,
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "secret-1",
						Namespace: "ns",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "secret-2",
						Namespace: "namespace",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "secret-3",
						Namespace: "namespace",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			frontendMgr := testutil.NewFakeFrontendTLSManager().(*testutil.FakeFrontendTLSManager)
			frontendMgr.GetGatewayClassStatusResponses = append(frontendMgr.GetGatewayClassStatusResponses, tc.status)
			r := &secretReconciler{frontendTLS: frontendMgr}
			reqs := r.certificateRefsForGateway(t.Context(), tc.pol)
			if !slices.Equal(reqs, tc.want) {
				t.Errorf("requests = %+v, wanted %+v", reqs, tc.want)
			}
		})
	}
}

func ptr[V any](v V) *V {
	return &v
}
