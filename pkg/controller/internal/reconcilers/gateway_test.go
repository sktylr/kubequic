package reconcilers

import (
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/sktylr/kubequic/internal/sets"
	ptu "github.com/sktylr/kubequic/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestGatewayReconcilerReconcile(t *testing.T) {
	ref := gateway.GatewayRef{Name: "gw", Namespace: "default"}
	now := time.Date(2026, time.January, 10, 11, 12, 13, 0, time.UTC)
	hn := gwv1.Hostname("*.example.com")
	terminate, passthrough := gwv1.TLSModeTerminate, gwv1.TLSModePassthrough
	dfns := gwv1.Namespace("default")
	secretKind, cmKind := gwv1.Kind("Secret"), gwv1.Kind("ConfigMap")
	coreGroup := gwv1.Group("core")
	om := metav1.ObjectMeta{
		Name:              ref.Name,
		Namespace:         ref.Namespace,
		CreationTimestamp: metav1.NewTime(now),
	}
	tests := []struct {
		name          string
		client        func(b *fake.ClientBuilder) client.Client
		status        gateway.GatewayClassStatus
		wantResult    ctrl.Result
		wantUpserts   []testutil.UpsertGatewayArgs
		wantDeletions []gateway.GatewayRef
	}{
		{
			name:          "deletes on not found",
			client:        func(b *fake.ClientBuilder) client.Client { return b.Build() },
			wantDeletions: []gateway.GatewayRef{ref},
		},
		{
			name: "exits if parent class is unmanaged",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusUnmanaged,
		},
		{
			name: "exits if parent class is unknown",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusUnknown,
		},
		{
			name: "retries if parent class is unreconciled but exists",
			client: func(b *fake.ClientBuilder) client.Client {
				gw := gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
					},
				}
				gwc := gwv1.GatewayClass{
					ObjectMeta: metav1.ObjectMeta{
						Name: "gwc",
					},
				}
				return b.WithObjects(&gw, &gwc).Build()
			},
			status:     gateway.GatewayClassStatusUnknown,
			wantResult: ctrl.Result{RequeueAfter: time.Second},
		},
		{
			name: "upserts gateway if managed",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
						Listeners: []gwv1.Listener{
							{
								Protocol: gwv1.HTTPSProtocolType,
								Hostname: &hn,
								Port:     443,
								TLS: &gwv1.ListenerTLSConfig{
									Mode: &terminate,
									CertificateRefs: []gwv1.SecretObjectReference{
										{
											Namespace: &dfns,
											Name:      "tls-secret-1",
											Kind:      &cmKind,
											Group:     &coreGroup,
										},
										{
											Name:  "tls-secret-2",
											Kind:  &secretKind,
											Group: &coreGroup,
										},
									},
								},
							},
						},
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusManaged,
			wantUpserts: []testutil.UpsertGatewayArgs{
				{
					Ref: ref,
					Gateway: gateway.Gateway{
						CreatedAt: now,
						Class:     gateway.GatewayClassRef("gwc"),
						Listeners: map[gateway.ListenerRef]gateway.Listener{
							{Hostname: "*.example.com", Port: 443}: {
								Certificates: sets.NewSimpleSetOf(
									tls.CertificateRef{
										Namespace: "default",
										Name:      "tls-secret-1",
										Kind:      "ConfigMap",
										Group:     "core",
									},
									tls.CertificateRef{
										Namespace: "default",
										Name:      "tls-secret-2",
										Kind:      "Secret",
										Group:     "core",
									},
								),
							},
						},
					},
				},
			},
		},
		{
			name: "only accepts HTTPS listeners with TLS termination",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
						Listeners: []gwv1.Listener{
							{
								Protocol: gwv1.HTTPSProtocolType,
								Hostname: &hn,
								Port:     443,
								TLS: &gwv1.ListenerTLSConfig{
									Mode: &terminate,
									CertificateRefs: []gwv1.SecretObjectReference{
										{
											Namespace: &dfns,
											Name:      "tls-secret-1",
											Kind:      &cmKind,
											Group:     &coreGroup,
										},
										{
											Name:  "tls-secret-2",
											Kind:  &secretKind,
											Group: &coreGroup,
										},
									},
								},
							},
							{
								Protocol: gwv1.HTTPProtocolType,
								Hostname: &hn,
								Port:     80,
								TLS: &gwv1.ListenerTLSConfig{
									Mode: &terminate,
									CertificateRefs: []gwv1.SecretObjectReference{
										{
											Namespace: &dfns,
											Name:      "tls-secret-3",
											Kind:      &cmKind,
											Group:     &coreGroup,
										},
										{
											Name:  "tls-secret-4",
											Kind:  &secretKind,
											Group: &coreGroup,
										},
									},
								},
							},
							{
								Protocol: gwv1.HTTPSProtocolType,
								Hostname: &hn,
								Port:     8443,
								TLS: &gwv1.ListenerTLSConfig{
									Mode: &passthrough,
									CertificateRefs: []gwv1.SecretObjectReference{
										{
											Namespace: &dfns,
											Name:      "tls-secret-5",
											Kind:      &cmKind,
											Group:     &coreGroup,
										},
										{
											Name:  "tls-secret-6",
											Kind:  &secretKind,
											Group: &coreGroup,
										},
									},
								},
							},
						},
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusManaged,
			wantUpserts: []testutil.UpsertGatewayArgs{
				{
					Ref: ref,
					Gateway: gateway.Gateway{
						CreatedAt: now,
						Class:     gateway.GatewayClassRef("gwc"),
						Listeners: map[gateway.ListenerRef]gateway.Listener{
							{Hostname: "*.example.com", Port: 443}: {
								Certificates: sets.NewSimpleSetOf(
									tls.CertificateRef{
										Namespace: "default",
										Name:      "tls-secret-1",
										Kind:      "ConfigMap",
										Group:     "core",
									},
									tls.CertificateRef{
										Namespace: "default",
										Name:      "tls-secret-2",
										Kind:      "Secret",
										Group:     "core",
									},
								),
							},
						},
					},
				},
			},
		},
		{
			name: "includes client certificate if present",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
						TLS: &gwv1.GatewayTLSConfig{
							Backend: &gwv1.GatewayBackendTLS{
								ClientCertificateRef: &gwv1.SecretObjectReference{
									Namespace: ptu.Ptr(gwv1.Namespace("ns")),
									Name:      "tls-secret-1",
									Kind:      &secretKind,
								},
							},
						},
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusManaged,
			wantUpserts: []testutil.UpsertGatewayArgs{
				{
					Ref: ref,
					Gateway: gateway.Gateway{
						CreatedAt: now,
						Class:     gateway.GatewayClassRef("gwc"),
						InternalClientCertificate: &tls.CertificateRef{
							Namespace: "ns",
							Name:      "tls-secret-1",
							Kind:      "Secret",
							Group:     "",
						},
					},
				},
			},
		},
		{
			name: "client certificate takes gateway namespace if not provided",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&gwv1.Gateway{
					ObjectMeta: om,
					Spec: gwv1.GatewaySpec{
						GatewayClassName: "gwc",
						TLS: &gwv1.GatewayTLSConfig{
							Backend: &gwv1.GatewayBackendTLS{
								ClientCertificateRef: &gwv1.SecretObjectReference{
									Name:  "tls-secret-1",
									Kind:  &secretKind,
									Group: &coreGroup,
								},
							},
						},
					},
				}).Build()
			},
			status: gateway.GatewayClassStatusManaged,
			wantUpserts: []testutil.UpsertGatewayArgs{
				{
					Ref: ref,
					Gateway: gateway.Gateway{
						CreatedAt: now,
						Class:     gateway.GatewayClassRef("gwc"),
						InternalClientCertificate: &tls.CertificateRef{
							Namespace: "default",
							Name:      "tls-secret-1",
							Kind:      "Secret",
							Group:     "core",
						},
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
			gwMgr := testutil.NewFakeGatewayManager().(*testutil.FakeGatewayManager)
			gwMgr.GetGatewayClassStatusResponses = []gateway.GatewayClassStatus{tc.status}
			cl := tc.client(fake.NewClientBuilder().WithScheme(scheme))
			r := newGatewayReconciler(cl, logr.Discard(), gwMgr)

			req := ctrl.Request{NamespacedName: types.NamespacedName{Name: ref.Name, Namespace: ref.Namespace}}
			res, err := r.Reconcile(t.Context(), req)

			if err != nil {
				t.Fatalf("err = %+v, wanted nil", err)
			}
			if res != tc.wantResult {
				t.Errorf("res = %+v, wanted %+v", res, tc.wantResult)
			}
			if !slices.EqualFunc(gwMgr.UpsertGatewayArgs, tc.wantUpserts, func(a, b testutil.UpsertGatewayArgs) bool {
				return a.Ref == b.Ref &&
					a.Gateway.CreatedAt.Equal(b.Gateway.CreatedAt) &&
					a.Gateway.Class == b.Gateway.Class &&
					((a.Gateway.InternalClientCertificate == nil && b.Gateway.InternalClientCertificate == nil) ||
						*a.Gateway.InternalClientCertificate == *b.Gateway.InternalClientCertificate) &&
					maps.EqualFunc(a.Gateway.Listeners, b.Gateway.Listeners, func(a, b gateway.Listener) bool {
						return sets.Equal(a.Certificates, b.Certificates)
					})
			}) {
				t.Errorf("upserts = %+v, wanted %+v", gwMgr.UpsertGatewayArgs, tc.wantUpserts)
			}
			if !slices.Equal(gwMgr.DeleteGatewayArgs, tc.wantDeletions) {
				t.Errorf("deletes = %+v, wanted %+v", gwMgr.DeleteGatewayArgs, tc.wantDeletions)
			}
		})
	}
}
