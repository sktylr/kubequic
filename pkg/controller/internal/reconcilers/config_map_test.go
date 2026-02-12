package reconcilers

import (
	"bytes"
	"errors"
	"fmt"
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

	"github.com/sktylr/kubequic/internal/testdata"
	ptu "github.com/sktylr/kubequic/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestConfigMapReconcilerReconcile(t *testing.T) {
	om := v1.ObjectMeta{Namespace: "ns", Name: "cm-1"}
	ref := tls.CertificateRef{Namespace: om.Namespace, Name: om.Name, Kind: "ConfigMap", Group: "core"}
	tests := []struct {
		name            string
		setup           func(m tls.CertificateManager)
		cm              *corev1.ConfigMap
		wantLeaves      map[tls.CertificateRef]tls.LeafCertificate
		wantAuthorities map[tls.CertificateRef]tls.CACertificate
	}{
		{
			name:            "skips when not watched",
			setup:           func(m tls.CertificateManager) {},
			wantLeaves:      map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "deletes leaf certificate when not found",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			wantLeaves:      map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "deletes CA certificate when not found",
			setup: func(m tls.CertificateManager) {
				m.EnsureCACertificate(ref)
			},
			wantLeaves:      map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "does not modify state if `ca.crt` is missing for CA certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureCACertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data:       map[string]string{},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{
				ref: {},
			},
		},
		{
			name: "does not modify state if `ca.crt` is malformed for CA certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureCACertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"ca.crt": "this should not be accepted",
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{
				ref: {},
			},
		},
		{
			name: "does not modify state if `ca.crt` is a leaf for CA certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureCACertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"ca.crt": string(testdata.LeafCertificatePEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{
				ref: {},
			},
		},
		{
			name: "successful CA certificate reconciliation",
			setup: func(m tls.CertificateManager) {
				m.EnsureCACertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"ca.crt": string(testdata.CACertificatePEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{
				ref: {Cert: testdata.CACertificateBase64},
			},
		},
		{
			name: "does not modify state if `tls.crt` is missing for leaf certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"tls.key": string(testdata.LeafPrivateKeyPEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{
				ref: {},
			},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "does not modify state if `tls.key` is missing for leaf certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"tls.crt": string(testdata.LeafCertificatePEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{
				ref: {},
			},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "does not modify state if `tls.crt` is malformed for leaf certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"tls.crt": "this is malformed",
					"tls.key": string(testdata.LeafPrivateKeyPEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{
				ref: {},
			},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "does not modify state if `tls.crt` is a CA for leaf certificate",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"tls.crt": string(testdata.CACertificatePEM),
					"tls.key": string(testdata.LeafPrivateKeyPEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{
				ref: {},
			},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
		{
			name: "successful leaf certificate reconciliation",
			setup: func(m tls.CertificateManager) {
				m.EnsureLeafCertificate(ref)
			},
			cm: &corev1.ConfigMap{
				ObjectMeta: om,
				Data: map[string]string{
					"tls.crt": string(testdata.LeafCertificatePEM),
					"tls.key": string(testdata.LeafPrivateKeyPEM),
				},
			},
			wantLeaves: map[tls.CertificateRef]tls.LeafCertificate{
				ref: {Cert: testdata.LeafCertificateBase64, Key: testdata.LeafPrivateKeyBase64},
			},
			wantAuthorities: map[tls.CertificateRef]tls.CACertificate{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			builder := fake.NewClientBuilder().WithScheme(scheme)
			if tc.cm != nil {
				builder.WithObjects(tc.cm)
			}
			cl := builder.Build()
			certMgr := tls.NewCertificateManager(cl, logr.Discard())
			tc.setup(certMgr)
			r := newConfigMapReconciler(cl, logr.Discard(), certMgr, testutil.NewFakeGatewayManager())

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: om.Name, Namespace: om.Namespace}}
			_, err := r.Reconcile(t.Context(), req)

			if err != nil {
				is := errors.Is(err, tls.ErrCertificateKeyMissing)
				fmt.Println(is)
				t.Fatalf("reconcile failed: %v", err)
			}
			leaves := certMgr.LeafCertificates()
			if uint(len(tc.wantLeaves)) != leaves.Size() {
				t.Errorf("leaves have size %d, wanted %d", leaves.Size(), len(tc.wantLeaves))
			}
			for ref, want := range tc.wantLeaves {
				got, ok := leaves.Get(ref)
				if !ok {
					t.Fatalf("wanted ref %+v to be present in leaves", ref)
				}
				if !bytes.Equal(got.Cert, want.Cert) || !bytes.Equal(got.Key, want.Key) {
					t.Errorf("cert = %+v, wanted %+v", got, want)
				}
			}
			authorities := certMgr.CACertificates()
			if uint(len(tc.wantAuthorities)) != authorities.Size() {
				t.Errorf("CA certs have size %d, wanted %d", authorities.Size(), len(tc.wantAuthorities))
			}
			for ref, want := range tc.wantAuthorities {
				got, ok := authorities.Get(ref)
				if !ok {
					t.Fatalf("wanted ref %+v to be present in authorities", ref)
				}
				if !bytes.Equal(got.Cert, want.Cert) {
					t.Errorf("cert = %+v, wanted %+v", got, want)
				}
			}
		})
	}
}

func TestConfigMapReconciler_certificateRefsForBackendPolicy(t *testing.T) {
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
								Kind:  "ConfigMap",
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
								Name:  "cm-1",
								Kind:  "ConfigMap",
								Group: "core",
							},
							{
								Name:  "secret-1",
								Kind:  "Secret",
								Group: "core",
							},
							{
								Name:  "cm-2",
								Kind:  "ConfigMap",
								Group: "",
							},
							{
								Name:  "cm-3",
								Kind:  "ConfigMap",
								Group: "non-core",
							},
						},
					},
				},
			},
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-1",
						Namespace: "namespace",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-2",
						Namespace: "namespace",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := &configMapReconciler{}
			reqs := r.certificateRefsForBackendPolicy(t.Context(), tc.pol)
			if !slices.Equal(reqs, tc.want) {
				t.Errorf("requests = %+v, wanted %+v", reqs, tc.want)
			}
		})
	}
}

func TestConfigMapReconciler_certificateRefsForGateway(t *testing.T) {
	tests := []struct {
		name   string
		pol    client.Object
		status gateway.GatewayClassStatus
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
								Mode: ptu.Ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name: "cm-1",
										Kind: ptu.Ptr(gwv1.Kind("ConfigMap")),
									},
								},
							},
						},
					},
				},
			},
			status: gateway.GatewayClassStatusUnmanaged,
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
								Mode: ptu.Ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me",
										Kind:  ptu.Ptr(gwv1.Kind("ConfigMap")),
										Group: ptu.Ptr(gwv1.Group("core")),
									},
								},
							},
						},
						{
							Name:     "https but passthrough so ignored",
							Protocol: gwv1.HTTPSProtocolType,
							TLS: &gwv1.ListenerTLSConfig{
								Mode: ptu.Ptr(gwv1.TLSModePassthrough),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me-2",
										Kind:  ptu.Ptr(gwv1.Kind("ConfigMap")),
										Group: ptu.Ptr(gwv1.Group("core")),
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
								Mode: ptu.Ptr(gwv1.TLSModeTerminate),
								CertificateRefs: []gwv1.SecretObjectReference{
									{
										Name:  "ignore-me-3",
										Kind:  ptu.Ptr(gwv1.Kind("ConfigMap")),
										Group: ptu.Ptr(gwv1.Group("non-core")),
									},
									{
										Name:  "secret-1",
										Kind:  ptu.Ptr(gwv1.Kind("Secret")),
										Group: ptu.Ptr(gwv1.Group("")),
									},
									{
										Name:      "cm-1",
										Kind:      ptu.Ptr(gwv1.Kind("ConfigMap")),
										Group:     ptu.Ptr(gwv1.Group("")),
										Namespace: ptu.Ptr(gwv1.Namespace("ns")),
									},
									{
										Name:      "cm-2",
										Kind:      ptu.Ptr(gwv1.Kind("ConfigMap")),
										Group:     ptu.Ptr(gwv1.Group("core")),
										Namespace: ptu.Ptr(gwv1.Namespace("")),
									},
									{
										Name: "cm-3",
										Kind: ptu.Ptr(gwv1.Kind("ConfigMap")),
									},
								},
							},
						},
					},
				},
			},
			status: gateway.GatewayClassStatusManaged,
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-1",
						Namespace: "ns",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-2",
						Namespace: "namespace",
					},
				},
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-3",
						Namespace: "namespace",
					},
				},
			},
		},
		{
			name: "enqueues client certificate if present",
			pol: &gwv1.Gateway{
				ObjectMeta: v1.ObjectMeta{
					Name:      "gw1",
					Namespace: "namespace",
				},
				Spec: gwv1.GatewaySpec{
					TLS: &gwv1.GatewayTLSConfig{
						Backend: &gwv1.GatewayBackendTLS{
							ClientCertificateRef: &gwv1.SecretObjectReference{
								Name:      "cm-1",
								Kind:      ptu.Ptr(gwv1.Kind("ConfigMap")),
								Group:     ptu.Ptr(gwv1.Group("core")),
								Namespace: ptu.Ptr(gwv1.Namespace("ns")),
							},
						},
					},
				},
			},
			status: gateway.GatewayClassStatusManaged,
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-1",
						Namespace: "ns",
					},
				},
			},
		},
		{
			name: "enqueues client certificate if present and falls back to gateway namespace",
			pol: &gwv1.Gateway{
				ObjectMeta: v1.ObjectMeta{
					Name:      "gw1",
					Namespace: "namespace",
				},
				Spec: gwv1.GatewaySpec{
					TLS: &gwv1.GatewayTLSConfig{
						Backend: &gwv1.GatewayBackendTLS{
							ClientCertificateRef: &gwv1.SecretObjectReference{
								Name:  "cm-2",
								Kind:  ptu.Ptr(gwv1.Kind("ConfigMap")),
								Group: ptu.Ptr(gwv1.Group("")),
							},
						},
					},
				},
			},
			status: gateway.GatewayClassStatusManaged,
			want: []ctrl.Request{
				{
					NamespacedName: types.NamespacedName{
						Name:      "cm-2",
						Namespace: "namespace",
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gwMgr := testutil.NewFakeGatewayManager().(*testutil.FakeGatewayManager)
			gwMgr.GetGatewayClassStatusResponses = append(gwMgr.GetGatewayClassStatusResponses, tc.status)
			r := &configMapReconciler{gwMgr: gwMgr}
			reqs := r.certificateRefsForGateway(t.Context(), tc.pol)
			if !slices.Equal(reqs, tc.want) {
				t.Errorf("requests = %+v, wanted %+v", reqs, tc.want)
			}
		})
	}
}
